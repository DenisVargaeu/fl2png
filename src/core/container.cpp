#include "fl2png/container.hpp"
#include "fl2png/compression.hpp"
#include "fl2png/error.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace fl2png {

namespace {

inline constexpr uint16_t kKnownFlagsMask =
    flag_bits(ContainerFlags::Compressed) | flag_bits(ContainerFlags::Encrypted);

inline constexpr size_t kCommonPrefixSize = 16; // magic(4) + version(2) + flags(2) + chunk_index(4) + total_chunks(4)
inline constexpr size_t kHeaderFixedSize = kCommonPrefixSize + 8 + 8 + 32 + 2; // 66 bytes
inline constexpr size_t kCryptoSectionSize = kSaltSize + kIvSize + kTagSize;   // 44 bytes
inline constexpr size_t kMaxFilenameLength = 255;

void append_u16_be(std::vector<uint8_t>& out, uint16_t val) {
    out.push_back(static_cast<uint8_t>((val >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(val & 0xFFU));
}

void append_u32_be(std::vector<uint8_t>& out, uint32_t val) {
    out.push_back(static_cast<uint8_t>((val >> 24U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((val >> 16U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((val >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(val & 0xFFU));
}

void append_u64_be(std::vector<uint8_t>& out, uint64_t val) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<uint8_t>((val >> static_cast<unsigned>(shift)) & 0xFFU));
    }
}

uint16_t read_u16_be(std::span<const uint8_t> data, size_t offset) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(data[offset]) << 8U) |
        static_cast<uint16_t>(data[offset + 1])
    );
}

uint32_t read_u32_be(std::span<const uint8_t> data, size_t offset) {
    return (static_cast<uint32_t>(data[offset]) << 24U) |
           (static_cast<uint32_t>(data[offset + 1]) << 16U) |
           (static_cast<uint32_t>(data[offset + 2]) << 8U) |
           static_cast<uint32_t>(data[offset + 3]);
}

uint64_t read_u64_be(std::span<const uint8_t> data, size_t offset) {
    uint64_t val = 0;
    for (size_t i = 0; i < 8; ++i) {
        val = (val << 8U) | static_cast<uint64_t>(data[offset + i]);
    }
    return val;
}

std::vector<uint8_t> build_aad(const ContainerMetadata& meta) {
    std::vector<uint8_t> aad;
    aad.reserve(4 + 2 + 2 + 8 + 8 + 32 + 2 + meta.filename.size());
    aad.insert(aad.end(), kContainerMagic.begin(), kContainerMagic.end());
    append_u16_be(aad, meta.version);
    append_u16_be(aad, meta.flags);
    append_u64_be(aad, meta.original_size);
    append_u64_be(aad, meta.payload_size);
    aad.insert(aad.end(), meta.sha256.begin(), meta.sha256.end());
    append_u16_be(aad, static_cast<uint16_t>(meta.filename.size()));
    aad.insert(aad.end(), meta.filename.begin(), meta.filename.end());
    return aad;
}

struct CommonPrefix {
    uint16_t version = 0;
    uint16_t flags = 0;
    uint32_t chunk_index = 0;
    uint32_t total_chunks = 0;
};

CommonPrefix parse_common_prefix(std::span<const uint8_t> chunk) {
    if (chunk.size() < kCommonPrefixSize) {
        throw Fl2PngError(ExitCode::IntegrityError, "Embedded chunk is truncated (smaller than common header)");
    }
    if (!std::equal(kContainerMagic.begin(), kContainerMagic.end(), chunk.begin())) {
        throw Fl2PngError(ExitCode::IntegrityError, "Invalid embedded chunk magic signature");
    }

    CommonPrefix prefix;
    prefix.version = read_u16_be(chunk, 4);
    prefix.flags = read_u16_be(chunk, 6);
    prefix.chunk_index = read_u32_be(chunk, 8);
    prefix.total_chunks = read_u32_be(chunk, 12);

    if (prefix.version != kFormatVersion) {
        throw Fl2PngError(
            ExitCode::IntegrityError,
            "Unsupported fl2png container format version: " + std::to_string(prefix.version)
        );
    }
    if ((prefix.flags & ~kKnownFlagsMask) != 0) {
        throw Fl2PngError(ExitCode::IntegrityError, "Unknown flags set in embedded container header");
    }
    if (prefix.total_chunks == 0) {
        throw Fl2PngError(ExitCode::IntegrityError, "Invalid total_chunks value (0) in embedded container");
    }
    if (prefix.chunk_index >= prefix.total_chunks) {
        throw Fl2PngError(ExitCode::IntegrityError, "Embedded chunk index out of range");
    }
    return prefix;
}

} // namespace

std::string sanitize_filename(const std::filesystem::path& path) {
    const std::string name = path.filename().string();
    validate_extracted_filename(name);
    return name;
}

void validate_extracted_filename(std::string_view filename) {
    if (filename.empty()) {
        throw Fl2PngError(ExitCode::SecurityError, "Embedded filename is empty");
    }
    if (filename.size() > kMaxFilenameLength) {
        throw Fl2PngError(ExitCode::SecurityError, "Embedded filename exceeds maximum length (255 bytes)");
    }
    if (filename == "." || filename == "..") {
        throw Fl2PngError(ExitCode::SecurityError, "Invalid embedded filename: path traversal detected");
    }
    for (char ch : filename) {
        const auto c = static_cast<unsigned char>(ch);
        if (c == '/' || c == '\\' || c == ':' || c == '\0' || c < 0x20 || c == 0x7F) {
            throw Fl2PngError(
                ExitCode::SecurityError,
                "Embedded filename contains forbidden characters or path separators"
            );
        }
    }
}

PackedContainer pack_container(
    std::string_view filename,
    std::span<const uint8_t> raw_data,
    const PackOptions& options,
    const ProgressCallback& progress
) {
    validate_extracted_filename(filename);

    if (raw_data.size() > kMaxPayloadSize) {
        throw Fl2PngError(ExitCode::SecurityError, "Input file exceeds maximum supported size");
    }
    if (options.max_chunk_payload_size == 0 ||
        options.max_chunk_payload_size > kMaxPngChunkLength - kCommonPrefixSize) {
        throw Fl2PngError(ExitCode::UsageError, "Invalid chunk payload size configuration");
    }

    ContainerMetadata meta;
    meta.version = kFormatVersion;
    meta.flags = 0;
    meta.original_size = static_cast<uint64_t>(raw_data.size());
    meta.filename = std::string(filename);
    meta.sha256 = sha256(raw_data);

    std::vector<uint8_t> processed;
    if (options.compress) {
        meta.flags |= flag_bits(ContainerFlags::Compressed);
        processed = compress_data(raw_data);
    } else {
        processed.assign(raw_data.begin(), raw_data.end());
    }

    if (processed.size() > kMaxPayloadSize) {
        throw Fl2PngError(ExitCode::SecurityError, "Processed payload exceeds maximum supported size");
    }

    meta.payload_size = static_cast<uint64_t>(processed.size());

    if (options.password.has_value()) {
        meta.flags |= flag_bits(ContainerFlags::Encrypted);
        const auto aad = build_aad(meta);
        auto encrypted = encrypt_data(processed, *options.password, aad);
        meta.crypto = encrypted.params;
        processed = std::move(encrypted.ciphertext);
        meta.payload_size = static_cast<uint64_t>(processed.size());
    }

    // Calculate number of data chunks needed.
    const uint64_t chunk_cap = static_cast<uint64_t>(options.max_chunk_payload_size);
    const uint64_t data_chunk_count = (meta.payload_size == 0)
        ? 0ULL
        : ((meta.payload_size + chunk_cap - 1ULL) / chunk_cap);

    if (data_chunk_count > static_cast<uint64_t>(std::numeric_limits<uint32_t>::max() - 1U)) {
        throw Fl2PngError(ExitCode::SecurityError, "Required chunk count overflows 32-bit limit");
    }
    meta.total_chunks = static_cast<uint32_t>(data_chunk_count + 1ULL);

    PackedContainer result;
    result.metadata = meta;
    result.chunks.reserve(meta.total_chunks);

    // Serialize Chunk 0 (Header Chunk).
    std::vector<uint8_t> header_chunk;
    header_chunk.reserve(
        kHeaderFixedSize + meta.filename.size() + (meta.is_encrypted() ? kCryptoSectionSize : 0)
    );
    header_chunk.insert(header_chunk.end(), kContainerMagic.begin(), kContainerMagic.end());
    append_u16_be(header_chunk, meta.version);
    append_u16_be(header_chunk, meta.flags);
    append_u32_be(header_chunk, 0U); // chunk_index = 0
    append_u32_be(header_chunk, meta.total_chunks);
    append_u64_be(header_chunk, meta.original_size);
    append_u64_be(header_chunk, meta.payload_size);
    header_chunk.insert(header_chunk.end(), meta.sha256.begin(), meta.sha256.end());
    append_u16_be(header_chunk, static_cast<uint16_t>(meta.filename.size()));
    header_chunk.insert(header_chunk.end(), meta.filename.begin(), meta.filename.end());

    if (meta.is_encrypted()) {
        header_chunk.insert(header_chunk.end(), meta.crypto->salt.begin(), meta.crypto->salt.end());
        header_chunk.insert(header_chunk.end(), meta.crypto->iv.begin(), meta.crypto->iv.end());
        header_chunk.insert(header_chunk.end(), meta.crypto->tag.begin(), meta.crypto->tag.end());
    }

    result.chunks.push_back(std::move(header_chunk));

    // Serialize Chunks 1..N-1 (Data Chunks).
    size_t offset = 0;
    uint32_t chunk_index = 1;
    while (offset < processed.size()) {
        const size_t slice_len = std::min(
            processed.size() - offset,
            static_cast<size_t>(options.max_chunk_payload_size)
        );
        std::vector<uint8_t> data_chunk;
        data_chunk.reserve(kCommonPrefixSize + slice_len);
        data_chunk.insert(data_chunk.end(), kContainerMagic.begin(), kContainerMagic.end());
        append_u16_be(data_chunk, meta.version);
        append_u16_be(data_chunk, meta.flags);
        append_u32_be(data_chunk, chunk_index);
        append_u32_be(data_chunk, meta.total_chunks);
        data_chunk.insert(
            data_chunk.end(),
            processed.begin() + static_cast<std::ptrdiff_t>(offset),
            processed.begin() + static_cast<std::ptrdiff_t>(offset + slice_len)
        );
        result.chunks.push_back(std::move(data_chunk));

        offset += slice_len;
        ++chunk_index;
        if (progress) {
            progress(static_cast<uint64_t>(offset), meta.payload_size);
        }
    }

    return result;
}

ContainerMetadata parse_container_header(std::span<const uint8_t> header_chunk) {
    const CommonPrefix prefix = parse_common_prefix(header_chunk);
    if (prefix.chunk_index != 0) {
        throw Fl2PngError(ExitCode::IntegrityError, "First embedded chunk is not header chunk (index 0)");
    }
    if (header_chunk.size() < kHeaderFixedSize) {
        throw Fl2PngError(ExitCode::IntegrityError, "Embedded header chunk is truncated");
    }

    ContainerMetadata meta;
    meta.version = prefix.version;
    meta.flags = prefix.flags;
    meta.total_chunks = prefix.total_chunks;
    meta.original_size = read_u64_be(header_chunk, 16);
    meta.payload_size = read_u64_be(header_chunk, 24);

    if (meta.original_size > kMaxPayloadSize || meta.payload_size > kMaxPayloadSize) {
        throw Fl2PngError(ExitCode::SecurityError, "Embedded metadata declares size exceeding safety limit");
    }

    std::copy_n(header_chunk.begin() + 32, meta.sha256.size(), meta.sha256.begin());
    const uint16_t filename_len = read_u16_be(header_chunk, 64);

    const size_t crypto_size = meta.is_encrypted() ? kCryptoSectionSize : 0;
    const size_t expected_size = kHeaderFixedSize + static_cast<size_t>(filename_len) + crypto_size;
    if (header_chunk.size() != expected_size) {
        throw Fl2PngError(ExitCode::IntegrityError, "Embedded header chunk length mismatch");
    }

    meta.filename.assign(
        reinterpret_cast<const char*>(header_chunk.data() + kHeaderFixedSize),
        static_cast<size_t>(filename_len)
    );
    validate_extracted_filename(meta.filename);

    if (meta.is_encrypted()) {
        CryptoParams crypto{};
        size_t pos = kHeaderFixedSize + static_cast<size_t>(filename_len);
        std::copy_n(header_chunk.begin() + static_cast<std::ptrdiff_t>(pos), kSaltSize, crypto.salt.begin());
        pos += kSaltSize;
        std::copy_n(header_chunk.begin() + static_cast<std::ptrdiff_t>(pos), kIvSize, crypto.iv.begin());
        pos += kIvSize;
        std::copy_n(header_chunk.begin() + static_cast<std::ptrdiff_t>(pos), kTagSize, crypto.tag.begin());
        meta.crypto = crypto;
    }

    return meta;
}

ContainerMetadata validate_container_chunks(const std::vector<std::vector<uint8_t>>& chunks) {
    if (chunks.empty()) {
        throw Fl2PngError(ExitCode::NoPayload, "No embedded fl2png data found in PNG");
    }

    ContainerMetadata meta = parse_container_header(chunks[0]);
    if (chunks.size() != static_cast<size_t>(meta.total_chunks)) {
        throw Fl2PngError(
            ExitCode::IntegrityError,
            "Incomplete embedded data: expected " + std::to_string(meta.total_chunks) +
                " chunk(s), found " + std::to_string(chunks.size())
        );
    }

    uint64_t accumulated = 0;
    for (size_t i = 1; i < chunks.size(); ++i) {
        const CommonPrefix prefix = parse_common_prefix(chunks[i]);
        if (prefix.chunk_index != static_cast<uint32_t>(i)) {
            throw Fl2PngError(ExitCode::IntegrityError, "Embedded chunks are out of order or corrupted");
        }
        if (prefix.total_chunks != meta.total_chunks || prefix.flags != meta.flags) {
            throw Fl2PngError(ExitCode::IntegrityError, "Inconsistent metadata across embedded chunks");
        }
        const uint64_t data_len = static_cast<uint64_t>(chunks[i].size() - kCommonPrefixSize);
        if (accumulated > kMaxPayloadSize || data_len > kMaxPayloadSize - accumulated) {
            throw Fl2PngError(ExitCode::SecurityError, "Embedded payload size overflow");
        }
        accumulated += data_len;
    }

    if (accumulated != meta.payload_size) {
        throw Fl2PngError(
            ExitCode::IntegrityError,
            "Embedded payload length mismatch: expected " + std::to_string(meta.payload_size) +
                " bytes, found " + std::to_string(accumulated)
        );
    }

    return meta;
}

UnpackedContainer unpack_container(
    const std::vector<std::vector<uint8_t>>& chunks,
    const std::optional<std::string>& password,
    const ProgressCallback& progress
) {
    ContainerMetadata meta = validate_container_chunks(chunks);

    if (meta.is_encrypted() && (!password.has_value() || password->empty())) {
        throw Fl2PngError(
            ExitCode::AuthError,
            "Embedded data is encrypted; please provide a password with --password"
        );
    }

    std::vector<uint8_t> payload;
    payload.reserve(static_cast<size_t>(meta.payload_size));
    for (size_t i = 1; i < chunks.size(); ++i) {
        const auto& chunk = chunks[i];
        payload.insert(
            payload.end(),
            chunk.begin() + static_cast<std::ptrdiff_t>(kCommonPrefixSize),
            chunk.end()
        );
        if (progress) {
            progress(static_cast<uint64_t>(payload.size()), meta.payload_size);
        }
    }

    if (meta.is_encrypted()) {
        const auto aad = build_aad(meta);
        payload = decrypt_data(payload, *meta.crypto, *password, aad);
    }

    if (meta.is_compressed()) {
        payload = decompress_data(payload, meta.original_size);
    }

    if (static_cast<uint64_t>(payload.size()) != meta.original_size) {
        throw Fl2PngError(
            ExitCode::IntegrityError,
            "Extracted data size mismatch: expected " + std::to_string(meta.original_size) +
                " bytes, got " + std::to_string(payload.size())
        );
    }

    const Sha256Digest actual_hash = sha256(payload);
    if (!constant_time_equal(actual_hash, meta.sha256)) {
        throw Fl2PngError(
            ExitCode::IntegrityError,
            "SHA-256 checksum verification failed: embedded data is corrupted"
        );
    }

    return UnpackedContainer{std::move(meta), std::move(payload)};
}

} // namespace fl2png
