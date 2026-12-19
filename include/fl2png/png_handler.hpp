#pragma once

#include "fl2png/container.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace fl2png {

struct PngInfo {
    uint32_t width = 0;
    uint32_t height = 0;
    int bit_depth = 0;
    int color_type = 0;
    uint64_t file_size = 0;
    size_t total_chunks = 0;
    size_t embedded_chunks = 0;

    [[nodiscard]] std::string color_type_name() const;
};

struct PngReadResult {
    PngInfo info;
    std::vector<std::vector<uint8_t>> embedded_chunks;
};

// Validates a PNG file thoroughly:
// 1. Verifies PNG signature, all chunk bounds, ASCII chunk types, CRC-32 checksums, IHDR/IDAT/IEND structure.
// 2. Decodes the image using libpng to ensure it is a genuinely valid, viewable PNG.
// Returns PNG metadata and any embedded flTp chunks found.
[[nodiscard]] PngReadResult read_and_validate_png(const std::filesystem::path& png_path);

// Embeds flTp chunks into a validated PNG image (placed immediately before IEND),
// stripping any pre-existing flTp chunks. Writes atomically via a temporary file
// so the original image is never corrupted on failure.
void write_png_with_embedded_chunks(
    const std::filesystem::path& input_png,
    const std::filesystem::path& output_png,
    const std::vector<std::vector<uint8_t>>& embedded_chunks,
    const ProgressCallback& progress = nullptr
);

} // namespace fl2png
