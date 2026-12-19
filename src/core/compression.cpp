#include "fl2png/compression.hpp"
#include "fl2png/error.hpp"
#include "fl2png/version.hpp"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <limits>

namespace fl2png {

namespace {

class DeflateStream {
public:
    explicit DeflateStream(int level) {
        stream_.zalloc = Z_NULL;
        stream_.zfree = Z_NULL;
        stream_.opaque = Z_NULL;
        const int rc = deflateInit(&stream_, level);
        if (rc != Z_OK) {
            throw Fl2PngError(ExitCode::GeneralError, "Failed to initialize zlib deflate stream");
        }
        initialized_ = true;
    }

    ~DeflateStream() {
        if (initialized_) {
            deflateEnd(&stream_);
        }
    }

    DeflateStream(const DeflateStream&) = delete;
    DeflateStream& operator=(const DeflateStream&) = delete;

    z_stream& get() noexcept { return stream_; }

private:
    z_stream stream_{};
    bool initialized_ = false;
};

class InflateStream {
public:
    InflateStream() {
        stream_.zalloc = Z_NULL;
        stream_.zfree = Z_NULL;
        stream_.opaque = Z_NULL;
        const int rc = inflateInit(&stream_);
        if (rc != Z_OK) {
            throw Fl2PngError(ExitCode::GeneralError, "Failed to initialize zlib inflate stream");
        }
        initialized_ = true;
    }

    ~InflateStream() {
        if (initialized_) {
            inflateEnd(&stream_);
        }
    }

    InflateStream(const InflateStream&) = delete;
    InflateStream& operator=(const InflateStream&) = delete;

    z_stream& get() noexcept { return stream_; }

private:
    z_stream stream_{};
    bool initialized_ = false;
};

} // namespace

std::vector<uint8_t> compress_data(std::span<const uint8_t> input, int level) {
    const int zlib_level = (level < 0) ? Z_DEFAULT_COMPRESSION : level;
    DeflateStream deflate_stream(zlib_level);
    z_stream& strm = deflate_stream.get();

    std::vector<uint8_t> output;
    constexpr size_t kChunkSize = 65536;
    std::array<uint8_t, kChunkSize> out_buf{};

    size_t offset = 0;
    constexpr size_t kMaxFeed = static_cast<size_t>(std::numeric_limits<uInt>::max());

    while (true) {
        const size_t remaining = input.size() - offset;
        const size_t to_feed = std::min(remaining, kMaxFeed);
        const int flush = (offset + to_feed == input.size()) ? Z_FINISH : Z_NO_FLUSH;

        strm.next_in = (to_feed > 0) ? const_cast<Bytef*>(input.data() + offset) : Z_NULL;
        strm.avail_in = static_cast<uInt>(to_feed);
        offset += to_feed;

        int rc = Z_OK;
        do {
            strm.next_out = out_buf.data();
            strm.avail_out = static_cast<uInt>(out_buf.size());

            rc = deflate(&strm, flush);
            if (rc == Z_STREAM_ERROR) {
                throw Fl2PngError(ExitCode::GeneralError, "zlib deflate failed with stream error");
            }

            const size_t produced = out_buf.size() - static_cast<size_t>(strm.avail_out);
            if (produced > 0) {
                output.insert(output.end(), out_buf.begin(), out_buf.begin() + static_cast<std::ptrdiff_t>(produced));
            }
        } while (strm.avail_out == 0);

        if (flush == Z_FINISH) {
            if (rc != Z_STREAM_END) {
                throw Fl2PngError(ExitCode::GeneralError, "zlib deflate did not reach stream end");
            }
            break;
        }
    }

    return output;
}

std::vector<uint8_t> decompress_data(std::span<const uint8_t> input, uint64_t max_output_size) {
    if (max_output_size > kMaxPayloadSize) {
        throw Fl2PngError(ExitCode::SecurityError, "Declared decompressed size exceeds safety limit");
    }

    InflateStream inflate_stream;
    z_stream& strm = inflate_stream.get();

    std::vector<uint8_t> output;
    if (max_output_size > 0 && max_output_size <= 64ULL * 1024ULL * 1024ULL) {
        output.reserve(static_cast<size_t>(max_output_size));
    }

    constexpr size_t kChunkSize = 65536;
    std::array<uint8_t, kChunkSize> out_buf{};
    constexpr size_t kMaxFeed = static_cast<size_t>(std::numeric_limits<uInt>::max());

    size_t offset = 0;
    int rc = Z_OK;

    while (rc != Z_STREAM_END) {
        if (strm.avail_in == 0 && offset < input.size()) {
            const size_t remaining = input.size() - offset;
            const size_t to_feed = std::min(remaining, kMaxFeed);
            strm.next_in = const_cast<Bytef*>(input.data() + offset);
            strm.avail_in = static_cast<uInt>(to_feed);
            offset += to_feed;
        }

        strm.next_out = out_buf.data();
        strm.avail_out = static_cast<uInt>(out_buf.size());

        rc = inflate(&strm, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            throw Fl2PngError(ExitCode::IntegrityError, "Failed to decompress embedded data (corrupted zlib stream)");
        }

        const size_t produced = out_buf.size() - static_cast<size_t>(strm.avail_out);
        if (produced > 0) {
            if (output.size() > max_output_size || produced > max_output_size - output.size()) {
                throw Fl2PngError(ExitCode::SecurityError, "Decompressed data exceeds expected maximum size");
            }
            output.insert(output.end(), out_buf.begin(), out_buf.begin() + static_cast<std::ptrdiff_t>(produced));
        }

        if (rc != Z_STREAM_END && strm.avail_in == 0 && offset >= input.size() && produced == 0) {
            throw Fl2PngError(ExitCode::IntegrityError, "Truncated compressed stream");
        }
    }

    if (offset < input.size() || strm.avail_in != 0) {
        throw Fl2PngError(ExitCode::IntegrityError, "Unexpected trailing bytes after compressed stream");
    }

    return output;
}

} // namespace fl2png
