#include "cmd_options.h"
#include "crypto_guard_ctx.h"

#include <fstream>
#include <ios>
#include <print>
#include <stdexcept>
#include <string>

namespace {

std::fstream OpenFile(const std::string &path, std::ios::openmode mode, const std::string &description) {
    std::fstream file{path, mode};
    if (!file.is_open()) {
        throw std::runtime_error{"Failed to open " + description + " file: '" + path + "'"};
    }
    return file;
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
            auto inStream = OpenFile(options.GetInputFile(), std::ios::in | std::ios::binary, "input");
            auto outStream =
                OpenFile(options.GetOutputFile(), std::ios::out | std::ios::binary | std::ios::trunc, "output");
            cryptoCtx.EncryptFile(inStream, outStream, options.GetPassword());
            std::print("File encoded successfully\n");
            break;
        }

        case COMMAND_TYPE::DECRYPT: {
            auto inStream = OpenFile(options.GetInputFile(), std::ios::in | std::ios::binary, "input");
            auto outStream =
                OpenFile(options.GetOutputFile(), std::ios::out | std::ios::binary | std::ios::trunc, "output");
            cryptoCtx.DecryptFile(inStream, outStream, options.GetPassword());
            std::print("File decoded successfully\n");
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
