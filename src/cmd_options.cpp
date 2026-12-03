#include "cmd_options.h"

#include <iostream>
#include <stdexcept>
#include <string>

namespace CryptoGuard {

namespace po = boost::program_options;

ProgramOptions::ProgramOptions() : desc_("Allowed options") {
    desc_.add_options()("help,h", "Show available options")("command,c", po::value<std::string>()->required(),
                                                            "Command to execute: encrypt, decrypt or checksum")(
        "input,i", po::value<std::string>()->required(), "Path to the input file")(
        "output,o", po::value<std::string>(), "Path to the output file")("password,p", po::value<std::string>(),
                                                                         "Password for encryption and decryption");
}

ProgramOptions::~ProgramOptions() = default;

void ProgramOptions::Parse(int argc, char *argv[]) {
    po::variables_map vm;

    try {
        po::store(po::parse_command_line(argc, argv, desc_), vm);
    } catch (const po::error &e) {
        throw std::runtime_error{std::string{"Failed to parse command line options: "} + e.what()};
    }

    // При запросе справки достаточно вывести опции и не требовать остальные аргументы.
    if (vm.count("help") != 0) {
        helpRequested_ = true;
        std::cout << desc_ << std::endl;
        return;
    }

    try {
        po::notify(vm);
    } catch (const po::error &e) {
        throw std::runtime_error{std::string{"Invalid command line options: "} + e.what()};
    }

    const std::string command = vm["command"].as<std::string>();
    const auto it = commandMapping_.find(command);
    if (it == commandMapping_.end()) {
        throw std::runtime_error{"Unknown command '" + command + "'. Available commands: encrypt, decrypt, checksum"};
    }
    command_ = it->second;

    inputFile_ = vm["input"].as<std::string>();

    if (command_ == COMMAND_TYPE::ENCRYPT || command_ == COMMAND_TYPE::DECRYPT) {
        if (vm.count("output") == 0) {
            throw std::runtime_error{"Option 'output' is required for command '" + command + "'"};
        }
        if (vm.count("password") == 0) {
            throw std::runtime_error{"Option 'password' is required for command '" + command + "'"};
        }
    }

    if (vm.count("output") != 0) {
        outputFile_ = vm["output"].as<std::string>();
    }
    if (vm.count("password") != 0) {
        password_ = vm["password"].as<std::string>();
    }

    if ((command_ == COMMAND_TYPE::ENCRYPT || command_ == COMMAND_TYPE::DECRYPT) && password_.empty()) {
        throw std::runtime_error{"Option 'password' must not be empty for command '" + command + "'"};
    }
}

}  // namespace CryptoGuard
