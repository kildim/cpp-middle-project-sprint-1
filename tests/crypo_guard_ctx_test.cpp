#include "crypto_guard_ctx.h"

#include <gtest/gtest.h>

#include <sstream>
#include <stdexcept>
#include <string>

TEST(CryptoGuardCtx, EncryptChangesData) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream input{"01234567890123456789"};
    std::stringstream output;

    ASSERT_NO_THROW(ctx.EncryptFile(input, output, "secret"));

    EXPECT_FALSE(output.str().empty());
    EXPECT_NE(output.str(), "01234567890123456789");
}

TEST(CryptoGuardCtx, EncryptEmptyInputProducesPadding) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream input;
    std::stringstream output;

    ASSERT_NO_THROW(ctx.EncryptFile(input, output, "secret"));

    // Для пустого входа всё равно должен быть записан блок паддинга.
    EXPECT_FALSE(output.str().empty());
}

TEST(CryptoGuardCtx, EncryptWithBadInputStreamThrows) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream input{"data"};
    input.setstate(std::ios::badbit);
    std::stringstream output;

    ASSERT_THROW(ctx.EncryptFile(input, output, "secret"), std::runtime_error);
}

TEST(CryptoGuardCtx, EncryptWithBadOutputStreamThrows) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream input{"data"};
    std::stringstream output;
    output.setstate(std::ios::badbit);

    ASSERT_THROW(ctx.EncryptFile(input, output, "secret"), std::runtime_error);
}

TEST(CryptoGuardCtx, DecryptRestoresOriginalData) {
    CryptoGuard::CryptoGuardCtx ctx;
    const std::string original = "The quick brown fox jumps over the lazy dog";

    std::stringstream plain{original};
    std::stringstream encrypted;
    ctx.EncryptFile(plain, encrypted, "secret");

    std::stringstream decrypted;
    ASSERT_NO_THROW(ctx.DecryptFile(encrypted, decrypted, "secret"));
    EXPECT_EQ(decrypted.str(), original);
}

TEST(CryptoGuardCtx, DecryptEmptyInputRestoresEmptyData) {
    CryptoGuard::CryptoGuardCtx ctx;

    std::stringstream plain;
    std::stringstream encrypted;
    ctx.EncryptFile(plain, encrypted, "secret");

    std::stringstream decrypted;
    ASSERT_NO_THROW(ctx.DecryptFile(encrypted, decrypted, "secret"));
    EXPECT_TRUE(decrypted.str().empty());
}

TEST(CryptoGuardCtx, DecryptWithWrongPasswordThrows) {
    CryptoGuard::CryptoGuardCtx ctx;

    std::stringstream plain{"secret message"};
    std::stringstream encrypted;
    ctx.EncryptFile(plain, encrypted, "correct");

    std::stringstream decrypted;
    ASSERT_THROW(ctx.DecryptFile(encrypted, decrypted, "wrong"), std::runtime_error);
}

TEST(CryptoGuardCtx, DecryptWithBadInputStreamThrows) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream encrypted{"garbage"};
    encrypted.setstate(std::ios::badbit);
    std::stringstream decrypted;

    ASSERT_THROW(ctx.DecryptFile(encrypted, decrypted, "secret"), std::runtime_error);
}
