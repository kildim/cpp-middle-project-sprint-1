#include "crypto_guard_ctx.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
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
constexpr std::size_t kKeySize = 32;   // AES-256 key size
constexpr std::size_t kSaltSize = 16;  // PBKDF2 salt size
constexpr std::size_t kIvSize = 12;    // GCM nonce size
constexpr std::size_t kTagSize = 16;   // GCM authentication tag size
constexpr int kPbkdf2Iterations = 100'000;

// Файл начинается с магии и версии формата, затем идут соль и IV.
constexpr std::array<unsigned char, 4> kMagic = {'C', 'G', 'v', '1'};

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

template <std::size_t N>
std::array<unsigned char, N> GenerateRandomBytes(const std::string &context) {
    std::array<unsigned char, N> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
        ThrowOpenSslError(context + ": failed to generate random bytes");
    }
    return bytes;
}

std::array<unsigned char, kKeySize>
DeriveKey(std::string_view password, const std::array<unsigned char, kSaltSize> &salt, const std::string &context) {
    std::array<unsigned char, kKeySize> key{};
    if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()), salt.data(),
                          static_cast<int>(salt.size()), kPbkdf2Iterations, EVP_sha256(), static_cast<int>(key.size()),
                          key.data()) != 1) {
        ThrowOpenSslError(context + ": failed to derive key from password");
    }
    return key;
}

CipherCtxPtr CreateGcmCtx(const std::array<unsigned char, kKeySize> &key, const std::array<unsigned char, kIvSize> &iv,
                          bool encrypt, const std::string &context) {
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        ThrowOpenSslError(context + ": failed to create cipher context");
    }

    if (EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr, encrypt ? 1 : 0) != 1) {
        ThrowOpenSslError(context + ": failed to initialize cipher");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kIvSize), nullptr) != 1) {
        ThrowOpenSslError(context + ": failed to set GCM IV length");
    }
    if (EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data(), encrypt ? 1 : 0) != 1) {
        ThrowOpenSslError(context + ": failed to set cipher key and IV");
    }
    return ctx;
}

void WriteHeader(std::iostream &outStream, const std::array<unsigned char, kSaltSize> &salt,
                 const std::array<unsigned char, kIvSize> &iv, const std::string &context) {
    outStream.write(reinterpret_cast<const char *>(kMagic.data()), static_cast<std::streamsize>(kMagic.size()));
    outStream.write(reinterpret_cast<const char *>(salt.data()), static_cast<std::streamsize>(salt.size()));
    outStream.write(reinterpret_cast<const char *>(iv.data()), static_cast<std::streamsize>(iv.size()));
    if (!outStream.good()) {
        throw std::runtime_error{context + ": failed to write file header"};
    }
}

struct FileHeader {
    std::array<unsigned char, kSaltSize> salt{};
    std::array<unsigned char, kIvSize> iv{};
};

FileHeader ReadHeader(std::iostream &inStream, const std::string &context) {
    std::array<unsigned char, kMagic.size()> magic{};
    inStream.read(reinterpret_cast<char *>(magic.data()), static_cast<std::streamsize>(magic.size()));
    if (inStream.gcount() != static_cast<std::streamsize>(magic.size()) || magic != kMagic) {
        throw std::runtime_error{context + ": input is not a valid CryptoGuard file"};
    }

    FileHeader header;
    inStream.read(reinterpret_cast<char *>(header.salt.data()), static_cast<std::streamsize>(header.salt.size()));
    inStream.read(reinterpret_cast<char *>(header.iv.data()), static_cast<std::streamsize>(header.iv.size()));
    if (!inStream.good()) {
        throw std::runtime_error{context + ": file header is truncated"};
    }
    return header;
}

}  // namespace

class CryptoGuardCtx::PImpl {
public:
    void EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password);

    void DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password);

    std::string CalculateChecksum(std::iostream &inStream);
};

void CryptoGuardCtx::PImpl::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    const std::string context = "Encryption failed";

    CheckStreams(inStream, &outStream, context);
    if (password.empty()) {
        throw std::runtime_error{context + ": password must not be empty"};
    }

    const auto salt = GenerateRandomBytes<kSaltSize>(context);
    const auto iv = GenerateRandomBytes<kIvSize>(context);
    const auto key = DeriveKey(password, salt, context);
    auto ctx = CreateGcmCtx(key, iv, true, context);

    WriteHeader(outStream, salt, iv, context);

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
    if (outLen > 0) {
        outStream.write(reinterpret_cast<const char *>(outBuf.data()), outLen);
        if (!outStream.good()) {
            throw std::runtime_error{context + ": failed to write final block to output stream"};
        }
    }

    std::array<unsigned char, kTagSize> tag{};
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()), tag.data()) != 1) {
        ThrowOpenSslError(context + ": failed to obtain authentication tag");
    }

    outStream.write(reinterpret_cast<const char *>(tag.data()), static_cast<std::streamsize>(tag.size()));
    if (!outStream.good()) {
        throw std::runtime_error{context + ": failed to write authentication tag"};
    }
}

void CryptoGuardCtx::PImpl::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    const std::string context = "Decryption failed";

    CheckStreams(inStream, &outStream, context);
    if (password.empty()) {
        throw std::runtime_error{context + ": password must not be empty"};
    }

    const auto header = ReadHeader(inStream, context);
    const auto key = DeriveKey(password, header.salt, context);
    auto ctx = CreateGcmCtx(key, header.iv, false, context);

    std::vector<unsigned char> inBuf(kBufferSize);
    std::vector<unsigned char> outBuf(kBufferSize + EVP_MAX_BLOCK_LENGTH);
    // Последние kTagSize байт входного потока — это тег аутентификации.
    std::vector<unsigned char> pending;
    pending.reserve(kBufferSize + kTagSize);
    // Открытый текст накапливаем в памяти и отдаём в поток только после проверки тега,
    // чтобы при неверном пароле не записать в выход частичный «мусор».
    std::string plaintext;
    int outLen = 0;

    while (inStream.good()) {
        inStream.read(reinterpret_cast<char *>(inBuf.data()), static_cast<std::streamsize>(inBuf.size()));
        const std::streamsize bytesRead = inStream.gcount();
        if (bytesRead <= 0) {
            break;
        }

        pending.insert(pending.end(), inBuf.begin(), inBuf.begin() + bytesRead);
        if (pending.size() > kTagSize) {
            const auto processLen = pending.size() - kTagSize;
            if (EVP_CipherUpdate(ctx.get(), outBuf.data(), &outLen, pending.data(), static_cast<int>(processLen)) !=
                1) {
                ThrowOpenSslError(context + ": failed to process data");
            }
            plaintext.append(reinterpret_cast<const char *>(outBuf.data()), static_cast<std::size_t>(outLen));
            pending.erase(pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(processLen));
        }
    }

    if (!inStream.eof()) {
        throw std::runtime_error{context + ": failed to read from input stream"};
    }
    if (pending.size() != kTagSize) {
        throw std::runtime_error{context + ": input file is truncated"};
    }

    std::array<unsigned char, kTagSize> tag{};
    std::copy(pending.begin(), pending.end(), tag.begin());
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), tag.data()) != 1) {
        ThrowOpenSslError(context + ": failed to set authentication tag");
    }

    if (EVP_CipherFinal_ex(ctx.get(), outBuf.data(), &outLen) != 1) {
        throw std::runtime_error{context + ": authentication failed (wrong password or corrupted data)"};
    }
    plaintext.append(reinterpret_cast<const char *>(outBuf.data()), static_cast<std::size_t>(outLen));

    outStream.write(plaintext.data(), static_cast<std::streamsize>(plaintext.size()));
    if (!outStream.good()) {
        throw std::runtime_error{context + ": failed to write to output stream"};
    }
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
