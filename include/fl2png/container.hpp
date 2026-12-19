#pragma once

#include "fl2png/checksum.hpp"
#include "fl2png/crypto.hpp"
#include "fl2png/version.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace fl2png {

enum class ContainerFlags : uint16_t {
    None = 0,
    Compressed = 1U << 0,
    Encrypted = 1U << 1
};

[[nodiscard]] constexpr uint16_t flag_bits(ContainerFlags f) noexcept {
    return static_cast<uint16_t>(f);
}

[[nodiscard]] constexpr bool has_flag(uint16_t flags, ContainerFlags f) noexcept {
    return (flags & flag_bits(f)) != 0;
}

struct ContainerMetadata {
    uint16_t version = kFormatVersion;
    uint16_t flags = 0;
    uint32_t total_chunks = 0;
    uint64_t original_size = 0;
    uint64_t payload_size = 0;
    Sha256Digest sha256{};
    std::string filename;
    std::optional<CryptoParams> crypto;

    [[nodiscard]] bool is_compressed() const noexcept {
        return has_flag(flags, ContainerFlags::Compressed);
    }
    [[nodiscard]] bool is_encrypted() const noexcept {
        return has_flag(flags, ContainerFlags::Encrypted);
    }
};

struct PackOptions {
    bool compress = false;
    std::optional<std::string> password;
    uint32_t max_chunk_payload_size = kDefaultChunkPayloadSize;
};

struct PackedContainer {
    ContainerMetadata metadata;
    std::vector<std::vector<uint8_t>> chunks; // Chunk 0 = header, Chunks 1..N-1 = data
};

struct UnpackedContainer {
    ContainerMetadata metadata;
    std::vector<uint8_t> data;
};

using ProgressCallback = std::function<void(uint64_t current, uint64_t total)>;

// Sanitizes a filesystem path into a safe basename for storage in the container.
[[nodiscard]] std::string sanitize_filename(const std::filesystem::path& path);

// Strictly validates a filename extracted from an untrusted container to prevent path traversal.
void validate_extracted_filename(std::string_view filename);

// Packs raw file data into a sequence of flTp chunk payloads (header + data chunks).
[[nodiscard]] PackedContainer pack_container(
    std::string_view filename,
    std::span<const uint8_t> raw_data,
    const PackOptions& options = {},
    const ProgressCallback& progress = nullptr
);

// Parses and validates metadata from chunk 0 (header chunk) alone.
[[nodiscard]] ContainerMetadata parse_container_header(std::span<const uint8_t> header_chunk);

// Validates the full set of flTp chunks (header, sequence numbers, lengths) without decrypting.
[[nodiscard]] ContainerMetadata validate_container_chunks(
    const std::vector<std::vector<uint8_t>>& chunks
);

// Unpacks, decrypts (if encrypted), decompresses (if compressed), and verifies SHA-256.
[[nodiscard]] UnpackedContainer unpack_container(
    const std::vector<std::vector<uint8_t>>& chunks,
    const std::optional<std::string>& password = std::nullopt,
    const ProgressCallback& progress = nullptr
);

} // namespace fl2png
