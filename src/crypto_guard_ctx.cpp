#include "crypto_guard_ctx.h"

#include <openssl/err.h>
#include <openssl/evp.h>

#include <array>
#include <cstddef>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace CryptoGuard {

namespace {

std::string GetOpenSslError() {
    std::string message;
    unsigned long code = 0;
    while ((code = ERR_get_error()) != 0) {
        std::array<char, 256> buffer{};
        ERR_error_string_n(code, buffer.data(), buffer.size());
        if (!message.empty()) {
            message += "; ";
        }
        message += buffer.data();
    }
    return message.empty() ? "unknown OpenSSL error" : message;
}

[[noreturn]] void ThrowOpenSslError(const std::string &context) {
    throw std::runtime_error{context + ": " + GetOpenSslError()};
}

constexpr std::size_t kBufferSize = 4096;

using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

void CheckStreams(const std::iostream &inStream, const std::iostream *outStream, const std::string &context) {
    if (!inStream.good()) {
        throw std::runtime_error{context + ": input stream is not in a good state"};
    }
    if (outStream != nullptr && !outStream->good()) {
        throw std::runtime_error{context + ": output stream is not in a good state"};
    }
}

}  // namespace

class CryptoGuardCtx::PImpl {
public:
    struct AesCipherParams {
        static const size_t KEY_SIZE = 32;             // AES-256 key size
        static const size_t IV_SIZE = 16;              // AES block size (IV length)
        const EVP_CIPHER *cipher = EVP_aes_256_cbc();  // Cipher algorithm

        int encrypt = 0;                            // 1 for encryption, 0 for decryption
        std::array<unsigned char, KEY_SIZE> key{};  // Encryption key
        std::array<unsigned char, IV_SIZE> iv{};    // Initialization vector
    };

    PImpl() { OpenSSL_add_all_algorithms(); }
    ~PImpl() { EVP_cleanup(); }

    static AesCipherParams CreateChiperParamsFromPassword(std::string_view password);

    void EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password);

    void DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password);

    std::string CalculateChecksum(std::iostream &inStream);

private:
    void CryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password, bool encrypt);
};

CryptoGuardCtx::PImpl::AesCipherParams
CryptoGuardCtx::PImpl::CreateChiperParamsFromPassword(std::string_view password) {
    AesCipherParams params;
    constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

    const int result = EVP_BytesToKey(params.cipher, EVP_sha256(), salt.data(),
                                      reinterpret_cast<const unsigned char *>(password.data()),
                                      static_cast<int>(password.size()), 1, params.key.data(), params.iv.data());

    if (result == 0) {
        ThrowOpenSslError("Failed to create a key from password");
    }

    return params;
}

void CryptoGuardCtx::PImpl::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    CryptFile(inStream, outStream, password, true);
}

void CryptoGuardCtx::PImpl::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    CryptFile(inStream, outStream, password, false);
}

std::string CryptoGuardCtx::PImpl::CalculateChecksum(std::iostream &inStream) {
    const std::string context = "Checksum calculation failed";

    CheckStreams(inStream, nullptr, context);

    MdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) {
        ThrowOpenSslError(context + ": failed to create digest context");
    }

    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        ThrowOpenSslError(context + ": failed to initialize SHA-256");
    }

    std::vector<unsigned char> buffer(kBufferSize);
    while (inStream.good()) {
        inStream.read(reinterpret_cast<char *>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize bytesRead = inStream.gcount();
        if (bytesRead <= 0) {
            break;
        }

        if (EVP_DigestUpdate(ctx.get(), buffer.data(), static_cast<std::size_t>(bytesRead)) != 1) {
            ThrowOpenSslError(context + ": failed to update digest");
        }
    }

    if (!inStream.eof()) {
        throw std::runtime_error{context + ": failed to read from input stream"};
    }

    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digestLength = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &digestLength) != 1) {
        ThrowOpenSslError(context + ": failed to finalize digest");
    }

    std::ostringstream result;
    result << std::hex << std::setfill('0');
    for (unsigned int i = 0; i < digestLength; ++i) {
        result << std::setw(2) << static_cast<unsigned int>(digest[i]);
    }
    return result.str();
}

void CryptoGuardCtx::PImpl::CryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password,
                                      bool encrypt) {
    const std::string context = encrypt ? "Encryption failed" : "Decryption failed";

    CheckStreams(inStream, &outStream, context);

    auto params = CreateChiperParamsFromPassword(password);
    params.encrypt = encrypt ? 1 : 0;

    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        ThrowOpenSslError(context + ": failed to create cipher context");
    }

    if (EVP_CipherInit_ex(ctx.get(), params.cipher, nullptr, params.key.data(), params.iv.data(), params.encrypt) !=
        1) {
        ThrowOpenSslError(context + ": failed to initialize cipher");
    }

    std::vector<unsigned char> inBuf(kBufferSize);
    std::vector<unsigned char> outBuf(kBufferSize + EVP_MAX_BLOCK_LENGTH);
    int outLen = 0;

    while (inStream.good()) {
        inStream.read(reinterpret_cast<char *>(inBuf.data()), static_cast<std::streamsize>(inBuf.size()));
        const std::streamsize bytesRead = inStream.gcount();
        if (bytesRead <= 0) {
            break;
        }

        if (EVP_CipherUpdate(ctx.get(), outBuf.data(), &outLen, inBuf.data(), static_cast<int>(bytesRead)) != 1) {
            ThrowOpenSslError(context + ": failed to process data");
        }

        outStream.write(reinterpret_cast<const char *>(outBuf.data()), outLen);
        if (!outStream.good()) {
            throw std::runtime_error{context + ": failed to write to output stream"};
        }
    }

    if (!inStream.eof()) {
        throw std::runtime_error{context + ": failed to read from input stream"};
    }

    if (EVP_CipherFinal_ex(ctx.get(), outBuf.data(), &outLen) != 1) {
        ThrowOpenSslError(context + ": failed to finalize cipher");
    }

    outStream.write(reinterpret_cast<const char *>(outBuf.data()), outLen);
    if (!outStream.good()) {
        throw std::runtime_error{context + ": failed to write final block to output stream"};
    }
}

CryptoGuardCtx::CryptoGuardCtx() : pImpl_(std::make_unique<PImpl>()) {}

CryptoGuardCtx::~CryptoGuardCtx() = default;

CryptoGuardCtx::CryptoGuardCtx(CryptoGuardCtx &&) noexcept = default;

CryptoGuardCtx &CryptoGuardCtx::operator=(CryptoGuardCtx &&) noexcept = default;

void CryptoGuardCtx::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    pImpl_->EncryptFile(inStream, outStream, password);
}

void CryptoGuardCtx::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    pImpl_->DecryptFile(inStream, outStream, password);
}

std::string CryptoGuardCtx::CalculateChecksum(std::iostream &inStream) { return pImpl_->CalculateChecksum(inStream); }

}  // namespace CryptoGuard
