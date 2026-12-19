#pragma once

#include "fl2png/error.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

namespace fl2png {

struct HideOptions {
    std::filesystem::path input_file;
    std::filesystem::path input_png;
    std::optional<std::filesystem::path> output_png;
    bool force = false;
    bool compress = false;
    std::optional<std::string> password;
};

struct ExtractOptions {
    std::filesystem::path input_png;
    std::optional<std::filesystem::path> output_path;
    bool force = false;
    std::optional<std::string> password;
};

struct InfoOptions {
    std::filesystem::path input_png;
};

struct VerifyOptions {
    std::filesystem::path input_png;
    std::optional<std::string> password;
};

[[nodiscard]] std::string format_bytes(uint64_t bytes);

ExitCode run_hide(const HideOptions& opts);
ExitCode run_extract(const ExtractOptions& opts);
ExitCode run_info(const InfoOptions& opts);
ExitCode run_verify(const VerifyOptions& opts);

} // namespace fl2png
