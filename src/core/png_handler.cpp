#include "fl2png/png_handler.hpp"
#include "fl2png/error.hpp"
#include "fl2png/version.hpp"

#include <png.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <fstream>
#include <limits>
#include <memory>
#include <random>

namespace fl2png {

namespace {

inline constexpr std::array<uint8_t, 8> kPngSignature = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
};

inline constexpr std::array<uint8_t, 4> kChunkIHDR = {'I', 'H', 'D', 'R'};
inline constexpr std::array<uint8_t, 4> kChunkIDAT = {'I', 'D', 'A', 'T'};
inline constexpr std::array<uint8_t, 4> kChunkIEND = {'I', 'E', 'N', 'D'};

// Maximum total decoded image buffer allowed during libpng validation (256 MiB).
inline constexpr uint64_t kMaxDecodedImageBytes = 256ULL * 1024ULL * 1024ULL;

bool is_valid_chunk_type(const std::array<uint8_t, 4>& type) noexcept {
    for (uint8_t b : type) {
        const bool is_upper = (b >= 'A' && b <= 'Z');
        const bool is_lower = (b >= 'a' && b <= 'z');
        if (!is_upper && !is_lower) {
            return false;
        }
    }
    return true;
}

uint32_t read_u32_be(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24U) |
           (static_cast<uint32_t>(p[1]) << 16U) |
           (static_cast<uint32_t>(p[2]) << 8U) |
           static_cast<uint32_t>(p[3]);
}

void write_u32_be(std::ostream& out, uint32_t val) {
    const std::array<uint8_t, 4> buf = {
        static_cast<uint8_t>((val >> 24U) & 0xFFU),
        static_cast<uint8_t>((val >> 16U) & 0xFFU),
        static_cast<uint8_t>((val >> 8U) & 0xFFU),
        static_cast<uint8_t>(val & 0xFFU)
    };
    out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
}

uint32_t compute_chunk_crc(const std::array<uint8_t, 4>& type, std::span<const uint8_t> data) {
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, type.data(), static_cast<uInt>(type.size()));
    size_t offset = 0;
    constexpr size_t kMaxFeed = static_cast<size_t>(std::numeric_limits<uInt>::max());
    while (offset < data.size()) {
        const size_t step = std::min(data.size() - offset, kMaxFeed);
        crc = crc32(crc, data.data() + offset, static_cast<uInt>(step));
        offset += step;
    }
    return static_cast<uint32_t>(crc);
}

struct FileDeleter {
    void operator()(FILE* f) const noexcept {
        if (f) {
            std::fclose(f);
        }
    }
};
using UniqueFile = std::unique_ptr<FILE, FileDeleter>;

struct LibpngErrorState {
    std::string error_message;
};

void libpng_error_fn(png_structp png_ptr, png_const_charp error_msg) {
    auto* state = static_cast<LibpngErrorState*>(png_get_error_ptr(png_ptr));
    if (state && error_msg) {
        state->error_message = error_msg;
    }
    longjmp(png_jmpbuf(png_ptr), 1);
}

void libpng_warning_fn(png_structp /*png_ptr*/, png_const_charp /*warning_msg*/) {
    // Suppress non-fatal libpng warnings to keep CLI output clean.
}

void validate_with_libpng(const std::filesystem::path& png_path, PngInfo& info) {
    UniqueFile fp(std::fopen(png_path.c_str(), "rb"));
    if (!fp) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to open PNG file: " + png_path.string());
    }

    LibpngErrorState error_state;
    png_structp png_ptr = png_create_read_struct(
        PNG_LIBPNG_VER_STRING,
        &error_state,
        &libpng_error_fn,
        &libpng_warning_fn
    );
    if (!png_ptr) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to initialize libpng read struct");
    }

    png_infop info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr) {
        png_destroy_read_struct(&png_ptr, nullptr, nullptr);
        throw Fl2PngError(ExitCode::GeneralError, "Failed to initialize libpng info struct");
    }

    struct PngGuard {
        png_structp& p;
        png_infop& i;
        ~PngGuard() { png_destroy_read_struct(&p, &i, nullptr); }
    } guard{png_ptr, info_ptr};

    if (setjmp(png_jmpbuf(png_ptr)) != 0) {
        const std::string detail = error_state.error_message.empty()
            ? "unknown libpng decoding error"
            : error_state.error_message;
        throw Fl2PngError(ExitCode::InvalidPng, "Invalid PNG image: " + detail);
    }

    png_init_io(png_ptr, fp.get());
    // Ignore unknown chunks during libpng image validation (we validate them strictly ourselves).
    png_set_keep_unknown_chunks(png_ptr, PNG_HANDLE_CHUNK_NEVER, nullptr, 0);

    png_read_info(png_ptr, info_ptr);

    info.width = png_get_image_width(png_ptr, info_ptr);
    info.height = png_get_image_height(png_ptr, info_ptr);
    info.bit_depth = png_get_bit_depth(png_ptr, info_ptr);
    info.color_type = png_get_color_type(png_ptr, info_ptr);

    if (info.width == 0 || info.height == 0) {
        throw Fl2PngError(ExitCode::InvalidPng, "Invalid PNG dimensions (width or height is 0)");
    }

    const png_size_t rowbytes = png_get_rowbytes(png_ptr, info_ptr);
    if (rowbytes == 0) {
        throw Fl2PngError(ExitCode::InvalidPng, "Invalid PNG row size");
    }

    const uint64_t total_image_bytes =
        static_cast<uint64_t>(rowbytes) * static_cast<uint64_t>(info.height);
    if (total_image_bytes / static_cast<uint64_t>(info.height) != static_cast<uint64_t>(rowbytes) ||
        total_image_bytes > kMaxDecodedImageBytes) {
        throw Fl2PngError(ExitCode::SecurityError, "PNG image dimensions exceed safe decoding memory limit");
    }

    // Handle interlaced PNGs cleanly.
    const int num_passes = png_set_interlace_handling(png_ptr);
    std::vector<png_byte> row_buf(rowbytes);
    for (int pass = 0; pass < num_passes; ++pass) {
        for (uint32_t y = 0; y < info.height; ++y) {
            png_read_row(png_ptr, row_buf.data(), nullptr);
        }
    }

    png_read_end(png_ptr, info_ptr);
}

std::filesystem::path make_temp_path(const std::filesystem::path& target) {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint64_t> dist;

    const auto parent = target.has_parent_path() ? target.parent_path() : std::filesystem::path(".");
    const auto stem = target.filename().string();
    for (int attempt = 0; attempt < 32; ++attempt) {
        auto candidate = parent / (".fl2png_tmp_" + stem + "_" + std::to_string(dist(gen)));
        if (!std::filesystem::exists(candidate)) {
            return candidate;
        }
    }
    throw Fl2PngError(ExitCode::GeneralError, "Failed to allocate unique temporary filename");
}

} // namespace

std::string PngInfo::color_type_name() const {
    switch (color_type) {
        case PNG_COLOR_TYPE_GRAY:
            return "Grayscale";
        case PNG_COLOR_TYPE_RGB:
            return "RGB";
        case PNG_COLOR_TYPE_PALETTE:
            return "Indexed (Palette)";
        case PNG_COLOR_TYPE_GRAY_ALPHA:
            return "Grayscale + Alpha";
        case PNG_COLOR_TYPE_RGB_ALPHA:
            return "RGBA";
        default:
            return "Unknown (" + std::to_string(color_type) + ")";
    }
}

PngReadResult read_and_validate_png(const std::filesystem::path& png_path) {
    std::error_code ec;
    if (!std::filesystem::exists(png_path, ec) || !std::filesystem::is_regular_file(png_path, ec)) {
        throw Fl2PngError(ExitCode::GeneralError, "PNG file not found: " + png_path.string());
    }

    const uint64_t file_size = std::filesystem::file_size(png_path, ec);
    if (ec) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to determine PNG file size: " + png_path.string());
    }
    if (file_size < kPngSignature.size() + 12) {
        throw Fl2PngError(ExitCode::InvalidPng, "File is too small to be a valid PNG");
    }

    std::ifstream in(png_path, std::ios::binary);
    if (!in) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to open PNG file: " + png_path.string());
    }

    std::array<uint8_t, 8> sig{};
    in.read(reinterpret_cast<char*>(sig.data()), static_cast<std::streamsize>(sig.size()));
    if (!in || sig != kPngSignature) {
        throw Fl2PngError(ExitCode::InvalidPng, "File does not have a valid PNG signature");
    }

    PngReadResult result;
    result.info.file_size = file_size;

    uint64_t offset = kPngSignature.size();
    bool saw_ihdr = false;
    bool saw_idat = false;
    bool saw_iend = false;
    uint64_t total_embedded_bytes = 0;

    while (offset < file_size) {
        if (saw_iend) {
            throw Fl2PngError(ExitCode::InvalidPng, "Unexpected trailing data after IEND chunk");
        }
        if (file_size - offset < 12) {
            throw Fl2PngError(ExitCode::InvalidPng, "Truncated PNG chunk header");
        }

        std::array<uint8_t, 8> hdr{};
        in.read(reinterpret_cast<char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
        if (!in) {
            throw Fl2PngError(ExitCode::InvalidPng, "Unexpected EOF while reading PNG chunk header");
        }

        const uint32_t length = read_u32_be(hdr.data());
        std::array<uint8_t, 4> type = {hdr[4], hdr[5], hdr[6], hdr[7]};

        if (length > kMaxPngChunkLength) {
            throw Fl2PngError(ExitCode::InvalidPng, "PNG chunk length exceeds specification maximum (2^31 - 1)");
        }
        if (!is_valid_chunk_type(type)) {
            throw Fl2PngError(ExitCode::InvalidPng, "PNG chunk has invalid non-ASCII-letter type");
        }

        const uint64_t total_chunk_bytes = 12ULL + static_cast<uint64_t>(length);
        if (total_chunk_bytes > file_size - offset) {
            throw Fl2PngError(ExitCode::InvalidPng, "PNG chunk length extends past end of file");
        }

        if (result.info.total_chunks == 0 && type != kChunkIHDR) {
            throw Fl2PngError(ExitCode::InvalidPng, "First PNG chunk is not IHDR");
        }
        if (type == kChunkIHDR) {
            if (saw_ihdr || length != 13) {
                throw Fl2PngError(ExitCode::InvalidPng, "Invalid or duplicate IHDR chunk");
            }
            saw_ihdr = true;
        } else if (type == kChunkIDAT) {
            saw_idat = true;
        } else if (type == kChunkIEND) {
            if (length != 0) {
                throw Fl2PngError(ExitCode::InvalidPng, "IEND chunk must have length 0");
            }
            saw_iend = true;
        }

        const bool is_embedded = (type == kChunkType);
        uLong crc = crc32(0L, Z_NULL, 0);
        crc = crc32(crc, type.data(), static_cast<uInt>(type.size()));

        if (is_embedded) {
            if (total_embedded_bytes > kMaxPayloadSize ||
                static_cast<uint64_t>(length) > kMaxPayloadSize - total_embedded_bytes) {
                throw Fl2PngError(ExitCode::SecurityError, "Total embedded chunk size exceeds safety limit");
            }
            std::vector<uint8_t> data(length);
            if (length > 0) {
                in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(length));
                if (!in) {
                    throw Fl2PngError(ExitCode::InvalidPng, "Unexpected EOF while reading embedded chunk data");
                }
                crc = crc32(crc, data.data(), static_cast<uInt>(length));
            }
            total_embedded_bytes += static_cast<uint64_t>(length);
            result.embedded_chunks.push_back(std::move(data));
            result.info.embedded_chunks += 1;
        } else {
            // Stream chunk data to verify CRC without buffering large IDAT chunks in memory.
            std::array<uint8_t, 65536> buf{};
            uint32_t remaining = length;
            while (remaining > 0) {
                const uint32_t to_read = std::min<uint32_t>(remaining, static_cast<uint32_t>(buf.size()));
                in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(to_read));
                if (!in) {
                    throw Fl2PngError(ExitCode::InvalidPng, "Unexpected EOF while reading PNG chunk data");
                }
                crc = crc32(crc, buf.data(), static_cast<uInt>(to_read));
                remaining -= to_read;
            }
        }

        std::array<uint8_t, 4> crc_bytes{};
        in.read(reinterpret_cast<char*>(crc_bytes.data()), static_cast<std::streamsize>(crc_bytes.size()));
        if (!in) {
            throw Fl2PngError(ExitCode::InvalidPng, "Unexpected EOF while reading PNG chunk CRC");
        }
        const uint32_t stored_crc = read_u32_be(crc_bytes.data());
        if (static_cast<uint32_t>(crc) != stored_crc) {
            const std::string chunk_name(reinterpret_cast<const char*>(type.data()), 4);
            throw Fl2PngError(
                ExitCode::InvalidPng,
                "CRC-32 checksum mismatch in PNG chunk '" + chunk_name + "'"
            );
        }

        offset += total_chunk_bytes;
        result.info.total_chunks += 1;
    }

    if (!saw_ihdr || !saw_idat || !saw_iend) {
        throw Fl2PngError(ExitCode::InvalidPng, "PNG is missing required IHDR, IDAT, or IEND chunk");
    }

    in.close();

    // Perform full libpng decode validation to guarantee image viewability.
    validate_with_libpng(png_path, result.info);

    return result;
}

void write_png_with_embedded_chunks(
    const std::filesystem::path& input_png,
    const std::filesystem::path& output_png,
    const std::vector<std::vector<uint8_t>>& embedded_chunks,
    const ProgressCallback& progress
) {
    // Validate the input PNG first so we never process or propagate a corrupted PNG.
    const PngReadResult validated = read_and_validate_png(input_png);

    std::ifstream in(input_png, std::ios::binary);
    if (!in) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to open input PNG: " + input_png.string());
    }

    const std::filesystem::path temp_path = make_temp_path(output_png);

    struct TempCleanup {
        std::filesystem::path path;
        bool active = true;
        ~TempCleanup() {
            if (active) {
                std::error_code ec;
                std::filesystem::remove(path, ec);
            }
        }
    } cleanup{temp_path, true};

    {
        std::ofstream out(temp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            throw Fl2PngError(ExitCode::GeneralError, "Failed to create temporary output file: " + temp_path.string());
        }

        // Copy 8-byte PNG signature.
        std::array<uint8_t, 8> sig{};
        in.read(reinterpret_cast<char*>(sig.data()), static_cast<std::streamsize>(sig.size()));
        out.write(reinterpret_cast<const char*>(sig.data()), static_cast<std::streamsize>(sig.size()));

        uint64_t total_to_write = validated.info.file_size;
        for (const auto& chunk : embedded_chunks) {
            total_to_write += 12ULL + static_cast<uint64_t>(chunk.size());
        }
        uint64_t written = sig.size();

        std::array<uint8_t, 65536> buf{};

        while (true) {
            std::array<uint8_t, 8> hdr{};
            in.read(reinterpret_cast<char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
            if (!in) {
                throw Fl2PngError(ExitCode::InvalidPng, "Unexpected EOF while copying PNG chunks");
            }

            const uint32_t length = read_u32_be(hdr.data());
            const std::array<uint8_t, 4> type = {hdr[4], hdr[5], hdr[6], hdr[7]};

            if (type == kChunkType) {
                // Strip any pre-existing flTp chunks when re-embedding.
                in.seekg(static_cast<std::streamoff>(static_cast<uint64_t>(length) + 4ULL), std::ios::cur);
                continue;
            }

            if (type == kChunkIEND) {
                // Insert all new flTp chunks immediately before IEND.
                for (const auto& chunk_data : embedded_chunks) {
                    if (chunk_data.size() > kMaxPngChunkLength) {
                        throw Fl2PngError(ExitCode::SecurityError, "Embedded chunk exceeds PNG max chunk length");
                    }
                    const auto chunk_len = static_cast<uint32_t>(chunk_data.size());
                    const uint32_t crc = compute_chunk_crc(kChunkType, chunk_data);

                    write_u32_be(out, chunk_len);
                    out.write(reinterpret_cast<const char*>(kChunkType.data()), 4);
                    if (!chunk_data.empty()) {
                        out.write(
                            reinterpret_cast<const char*>(chunk_data.data()),
                            static_cast<std::streamsize>(chunk_data.size())
                        );
                    }
                    write_u32_be(out, crc);

                    written += 12ULL + static_cast<uint64_t>(chunk_len);
                    if (progress) {
                        progress(std::min(written, total_to_write), total_to_write);
                    }
                }

                // Write IEND chunk verbatim.
                out.write(reinterpret_cast<const char*>(hdr.data()), 8);
                std::array<uint8_t, 4> iend_crc{};
                in.read(reinterpret_cast<char*>(iend_crc.data()), 4);
                out.write(reinterpret_cast<const char*>(iend_crc.data()), 4);
                break;
            }

            // Copy original chunk verbatim.
            out.write(reinterpret_cast<const char*>(hdr.data()), 8);
            uint64_t remaining = static_cast<uint64_t>(length) + 4ULL; // data + CRC
            while (remaining > 0) {
                const auto step = static_cast<size_t>(
                    std::min<uint64_t>(remaining, static_cast<uint64_t>(buf.size()))
                );
                in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(step));
                out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(step));
                remaining -= step;
                written += step;
            }
            if (progress) {
                progress(std::min(written, total_to_write), total_to_write);
            }
        }

        out.flush();
        if (!out) {
            throw Fl2PngError(ExitCode::GeneralError, "I/O error while writing output PNG");
        }
    }

    in.close();

    // Verify the generated PNG is 100% valid before replacing the target.
    (void)read_and_validate_png(temp_path);

    std::error_code ec;
    std::filesystem::rename(temp_path, output_png, ec);
    if (ec) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to move output PNG into place: " + ec.message());
    }
    cleanup.active = false;
}

} // namespace fl2png
