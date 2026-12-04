#include "cmd_options.h"

#include <gtest/gtest.h>

#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using CryptoGuard::ProgramOptions;

// Вспомогательный класс, формирующий argv из набора строк.
class Argv {
public:
    explicit Argv(std::vector<std::string> args) : args_(std::move(args)) {
        argv_.reserve(args_.size());
        for (auto &arg : args_) {
            argv_.push_back(arg.data());
        }
    }

    int argc() const { return static_cast<int>(argv_.size()); }
    char **argv() { return argv_.data(); }

private:
    std::vector<std::string> args_;
    std::vector<char *> argv_;
};

}  // namespace

TEST(ProgramOptions, ParseEncryptCommand) {
    ProgramOptions options;
    Argv args{
        {"CryptoGuard", "--command", "encrypt", "--input", "in.txt", "--output", "out.txt", "--password", "secret"}};

    ASSERT_NO_THROW(options.Parse(args.argc(), args.argv()));

    EXPECT_EQ(options.GetCommand(), ProgramOptions::COMMAND_TYPE::ENCRYPT);
    EXPECT_EQ(options.GetInputFile(), "in.txt");
    EXPECT_EQ(options.GetOutputFile(), "out.txt");
    EXPECT_EQ(options.GetPassword(), "secret");
}

TEST(ProgramOptions, ParseDecryptCommand) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "--command", "decrypt", "--input", "encrypted.bin", "--output", "decrypted.txt",
               "--password", "secret"}};

    ASSERT_NO_THROW(options.Parse(args.argc(), args.argv()));

    EXPECT_EQ(options.GetCommand(), ProgramOptions::COMMAND_TYPE::DECRYPT);
    EXPECT_EQ(options.GetInputFile(), "encrypted.bin");
    EXPECT_EQ(options.GetOutputFile(), "decrypted.txt");
    EXPECT_EQ(options.GetPassword(), "secret");
}

TEST(ProgramOptions, ParseChecksumCommandWithoutOutputAndPassword) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "--command", "checksum", "--input", "data.bin"}};

    ASSERT_NO_THROW(options.Parse(args.argc(), args.argv()));

    EXPECT_EQ(options.GetCommand(), ProgramOptions::COMMAND_TYPE::CHECKSUM);
    EXPECT_EQ(options.GetInputFile(), "data.bin");
    EXPECT_TRUE(options.GetOutputFile().empty());
    EXPECT_TRUE(options.GetPassword().empty());
}

TEST(ProgramOptions, ParseShortOptions) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "-c", "encrypt", "-i", "in.txt", "-o", "out.txt", "-p", "secret"}};

    ASSERT_NO_THROW(options.Parse(args.argc(), args.argv()));

    EXPECT_EQ(options.GetCommand(), ProgramOptions::COMMAND_TYPE::ENCRYPT);
    EXPECT_EQ(options.GetInputFile(), "in.txt");
    EXPECT_EQ(options.GetOutputFile(), "out.txt");
    EXPECT_EQ(options.GetPassword(), "secret");
}

TEST(ProgramOptions, HelpPrintsOptionsAndDoesNotThrow) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "--help"}};

    std::ostringstream captured;
    std::streambuf *oldBuffer = std::cout.rdbuf(captured.rdbuf());

    EXPECT_NO_THROW(options.Parse(args.argc(), args.argv()));

    std::cout.rdbuf(oldBuffer);

    EXPECT_TRUE(options.IsHelpRequested());

    const std::string output = captured.str();
    EXPECT_NE(output.find("--command"), std::string::npos);
    EXPECT_NE(output.find("--input"), std::string::npos);
    EXPECT_NE(output.find("--output"), std::string::npos);
    EXPECT_NE(output.find("--password"), std::string::npos);
    EXPECT_NE(output.find("--help"), std::string::npos);
}

TEST(ProgramOptions, MissingCommandThrows) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "--input", "in.txt"}};

    EXPECT_THROW(options.Parse(args.argc(), args.argv()), std::runtime_error);
}

TEST(ProgramOptions, MissingInputThrows) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "--command", "checksum"}};

    EXPECT_THROW(options.Parse(args.argc(), args.argv()), std::runtime_error);
}

TEST(ProgramOptions, UnknownCommandThrows) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "--command", "sign", "--input", "in.txt"}};

    EXPECT_THROW(options.Parse(args.argc(), args.argv()), std::runtime_error);
}

TEST(ProgramOptions, MissingPasswordForEncryptThrows) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "--command", "encrypt", "--input", "in.txt", "--output", "out.txt"}};

    EXPECT_THROW(options.Parse(args.argc(), args.argv()), std::runtime_error);
}

TEST(ProgramOptions, MissingOutputForDecryptThrows) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "--command", "decrypt", "--input", "in.txt", "--password", "secret"}};

    EXPECT_THROW(options.Parse(args.argc(), args.argv()), std::runtime_error);
}

TEST(ProgramOptions, UnknownOptionThrows) {
    ProgramOptions options;
    Argv args{{"CryptoGuard", "--command", "checksum", "--input", "in.txt", "--unknown", "value"}};

    EXPECT_THROW(options.Parse(args.argc(), args.argv()), std::runtime_error);
}
