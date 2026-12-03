#include "crypto_guard_ctx.h"

#include <openssl/err.h>
#include <openssl/evp.h>

#include <array>
#include <memory>
#include <stdexcept>
#include <string>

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

    void EncryptFile(std::iostream & /*inStream*/, std::iostream & /*outStream*/, std::string_view /*password*/) {}

    void DecryptFile(std::iostream & /*inStream*/, std::iostream & /*outStream*/, std::string_view /*password*/) {}

    std::string CalculateChecksum(std::iostream & /*inStream*/) { return {}; }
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
