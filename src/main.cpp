#include "fl2png/commands.hpp"
#include "fl2png/error.hpp"
#include "fl2png/version.hpp"

#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

void print_version() {
    std::cout << fl2png::kAppName << " v" << fl2png::kVersionString << "\n";
}

void print_help() {
    std::cout
        << fl2png::kAppName << " v" << fl2png::kVersionString
        << " — File-to-PNG Steganography CLI\n\n"
        << "Usage:\n"
        << "  fl2png hide <file> <image.png> [options]\n"
        << "  fl2png extract <image.png> [options]\n"
        << "  fl2png info <image.png>\n"
        << "  fl2png verify <image.png> [--password <pass>]\n\n"
        << "Commands:\n"
        << "  hide       Embed an arbitrary file into a PNG image\n"
        << "  extract    Extract the embedded file from a PNG image\n"
        << "  info       Display PNG and embedded payload metadata\n"
        << "  verify     Verify PNG validity, chunk CRCs, and payload integrity\n\n"
        << "Options:\n"
        << "  -o, --output <path>     Specify output file (or directory for extract)\n"
        << "  -f, --force             Overwrite existing output file or embedded payload\n"
        << "  -c, --compress          Compress embedded data using zlib\n"
        << "      --password <pass>   Encrypt/decrypt embedded data using AES-256-GCM\n"
        << "  -v, --version           Show application version\n"
        << "  -h, --help              Show this help message\n";
}

struct ParsedArgs {
    std::string command;
    std::vector<std::string> positional;
    std::optional<std::filesystem::path> output;
    bool force = false;
    bool compress = false;
    std::optional<std::string> password;
    bool show_help = false;
    bool show_version = false;
};

ParsedArgs parse_args(int argc, char* argv[]) {
    ParsedArgs args;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            args.show_help = true;
            return args;
        }
        if (arg == "-v" || arg == "--version") {
            args.show_version = true;
            return args;
        }
        if (arg == "-f" || arg == "--force") {
            args.force = true;
            continue;
        }
        if (arg == "-c" || arg == "--compress") {
            args.compress = true;
            continue;
        }
        if (arg == "-o" || arg == "--output") {
            if (i + 1 >= argc) {
                throw fl2png::Fl2PngError(fl2png::ExitCode::UsageError, "Option " + std::string(arg) + " requires a path argument");
            }
            args.output = std::filesystem::path(argv[++i]);
            continue;
        }
        if (arg.starts_with("--output=")) {
            args.output = std::filesystem::path(std::string(arg.substr(9)));
            continue;
        }
        if (arg == "--password") {
            if (i + 1 >= argc) {
                throw fl2png::Fl2PngError(fl2png::ExitCode::UsageError, "Option --password requires a value");
            }
            args.password = std::string(argv[++i]);
            continue;
        }
        if (arg.starts_with("--password=")) {
            args.password = std::string(arg.substr(11));
            continue;
        }
        if (!arg.empty() && arg[0] == '-') {
            throw fl2png::Fl2PngError(fl2png::ExitCode::UsageError, "Unknown option: " + std::string(arg));
        }

        if (args.command.empty()) {
            args.command = std::string(arg);
        } else {
            args.positional.emplace_back(arg);
        }
    }
    return args;
}

} // namespace

int main(int argc, char* argv[]) {
    try {
        const ParsedArgs args = parse_args(argc, argv);

        if (args.show_version) {
            print_version();
            return static_cast<int>(fl2png::ExitCode::Success);
        }
        if (args.show_help || args.command.empty()) {
            print_help();
            return static_cast<int>(args.show_help ? fl2png::ExitCode::Success : fl2png::ExitCode::UsageError);
        }

        if (args.command == "hide") {
            if (args.positional.size() != 2) {
                throw fl2png::Fl2PngError(
                    fl2png::ExitCode::UsageError,
                    "Usage: fl2png hide <file> <image.png> [-o <output>] [-f] [-c] [--password <pass>]"
                );
            }
            fl2png::HideOptions opts;
            opts.input_file = args.positional[0];
            opts.input_png = args.positional[1];
            opts.output_png = args.output;
            opts.force = args.force;
            opts.compress = args.compress;
            opts.password = args.password;
            return static_cast<int>(fl2png::run_hide(opts));
        }

        if (args.command == "extract") {
            if (args.positional.size() != 1) {
                throw fl2png::Fl2PngError(
                    fl2png::ExitCode::UsageError,
                    "Usage: fl2png extract <image.png> [-o <output>] [-f] [--password <pass>]"
                );
            }
            fl2png::ExtractOptions opts;
            opts.input_png = args.positional[0];
            opts.output_path = args.output;
            opts.force = args.force;
            opts.password = args.password;
            return static_cast<int>(fl2png::run_extract(opts));
        }

        if (args.command == "info") {
            if (args.positional.size() != 1) {
                throw fl2png::Fl2PngError(
                    fl2png::ExitCode::UsageError,
                    "Usage: fl2png info <image.png>"
                );
            }
            fl2png::InfoOptions opts;
            opts.input_png = args.positional[0];
            return static_cast<int>(fl2png::run_info(opts));
        }

        if (args.command == "verify") {
            if (args.positional.size() != 1) {
                throw fl2png::Fl2PngError(
                    fl2png::ExitCode::UsageError,
                    "Usage: fl2png verify <image.png> [--password <pass>]"
                );
            }
            fl2png::VerifyOptions opts;
            opts.input_png = args.positional[0];
            opts.password = args.password;
            return static_cast<int>(fl2png::run_verify(opts));
        }

        throw fl2png::Fl2PngError(
            fl2png::ExitCode::UsageError,
            "Unknown command: '" + args.command + "'. Run 'fl2png --help' for usage."
        );
    } catch (const fl2png::Fl2PngError& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return static_cast<int>(ex.code());
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] Unexpected error: " << ex.what() << "\n";
        return static_cast<int>(fl2png::ExitCode::GeneralError);
    }
}
