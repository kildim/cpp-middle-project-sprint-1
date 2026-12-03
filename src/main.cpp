#include "cmd_options.h"
#include "crypto_guard_ctx.h"

#include <filesystem>
#include <fstream>
#include <ios>
#include <iostream>
#include <print>
#include <stdexcept>
#include <string>
#include <system_error>

namespace {

std::fstream OpenFile(const std::string &path, std::ios::openmode mode, const std::string &description) {
    std::fstream file{path, mode};
    if (!file.is_open()) {
        throw std::runtime_error{"Failed to open " + description + " file: '" + path + "'"};
    }
    return file;
}

bool IsSameFile(const std::string &lhs, const std::string &rhs) {
    if (lhs == rhs) {
        return true;
    }

    std::error_code ec;
    const auto canonicalLhs = std::filesystem::weakly_canonical(lhs, ec);
    if (ec) {
        return false;
    }
    const auto canonicalRhs = std::filesystem::weakly_canonical(rhs, ec);
    if (ec) {
        return false;
    }
    return canonicalLhs == canonicalRhs;
}

void EnsureDistinctPaths(const std::string &input, const std::string &output) {
    if (IsSameFile(input, output)) {
        throw std::runtime_error{"Input and output files must be different"};
    }
}

}  // namespace

int main(int argc, char *argv[]) {
    try {
        CryptoGuard::ProgramOptions options;
        options.Parse(argc, argv);

        if (options.IsHelpRequested()) {
            return 0;
        }

        CryptoGuard::CryptoGuardCtx cryptoCtx;
        using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;

        switch (options.GetCommand()) {
        case COMMAND_TYPE::ENCRYPT: {
            EnsureDistinctPaths(options.GetInputFile(), options.GetOutputFile());
            auto inStream = OpenFile(options.GetInputFile(), std::ios::in | std::ios::binary, "input");
            auto outStream =
                OpenFile(options.GetOutputFile(), std::ios::out | std::ios::binary | std::ios::trunc, "output");
            cryptoCtx.EncryptFile(inStream, outStream, options.GetPassword());
            std::print("File encrypted successfully\n");
            break;
        }

        case COMMAND_TYPE::DECRYPT: {
            EnsureDistinctPaths(options.GetInputFile(), options.GetOutputFile());
            auto inStream = OpenFile(options.GetInputFile(), std::ios::in | std::ios::binary, "input");
            auto outStream =
                OpenFile(options.GetOutputFile(), std::ios::out | std::ios::binary | std::ios::trunc, "output");
            cryptoCtx.DecryptFile(inStream, outStream, options.GetPassword());
            std::print("File decrypted successfully\n");
            break;
        }

        case COMMAND_TYPE::CHECKSUM: {
            auto inStream = OpenFile(options.GetInputFile(), std::ios::in | std::ios::binary, "input");
            std::print("Checksum: {}\n", cryptoCtx.CalculateChecksum(inStream));
            break;
        }

        default:
            throw std::runtime_error{"Unsupported command"};
        }
    } catch (const std::exception &e) {
        std::print(std::cerr, "Error: {}\n", e.what());
        return 1;
    }

    return 0;
}
