#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace fl2png {

// Compresses input bytes using zlib (deflate with zlib wrapper).
[[nodiscard]] std::vector<uint8_t> compress_data(std::span<const uint8_t> input, int level = -1);

// Decompresses zlib-compressed bytes, enforcing an upper bound on output size
// to prevent decompression bombs / excessive memory allocation.
[[nodiscard]] std::vector<uint8_t> decompress_data(
    std::span<const uint8_t> input,
    uint64_t max_output_size
);

} // namespace fl2png
