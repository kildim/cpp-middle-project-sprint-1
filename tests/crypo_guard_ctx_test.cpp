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

TEST(CryptoGuardCtx, ChecksumOfEmptyString) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream input;

    EXPECT_EQ(ctx.CalculateChecksum(input), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(CryptoGuardCtx, ChecksumOfHelloWorld) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream input{"hello world"};

    EXPECT_EQ(ctx.CalculateChecksum(input), "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
}

TEST(CryptoGuardCtx, ChecksumMatchesAfterEncryptDecryptRoundTrip) {
    CryptoGuard::CryptoGuardCtx ctx;
    const std::string original = "some important data";

    std::stringstream plain{original};
    const std::string checksumBefore = ctx.CalculateChecksum(plain);

    std::stringstream plainForEncryption{original};
    std::stringstream encrypted;
    ctx.EncryptFile(plainForEncryption, encrypted, "secret");

    std::stringstream decrypted;
    ctx.DecryptFile(encrypted, decrypted, "secret");

    EXPECT_EQ(ctx.CalculateChecksum(decrypted), checksumBefore);
}

TEST(CryptoGuardCtx, ChecksumWithBadInputStreamThrows) {
    CryptoGuard::CryptoGuardCtx ctx;
    std::stringstream input;
    input.setstate(std::ios::badbit);

    ASSERT_THROW(ctx.CalculateChecksum(input), std::runtime_error);
}
