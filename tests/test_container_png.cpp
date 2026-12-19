#include "fl2png/container.hpp"
#include "fl2png/error.hpp"
#include "fl2png/png_handler.hpp"
#include "test_utils.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

using namespace fl2png;
using namespace fl2png::test;

TEST(ContainerTest, RejectsPathTraversalFilenames) {
    EXPECT_THROW(validate_extracted_filename(""), Fl2PngError);
    EXPECT_THROW(validate_extracted_filename("."), Fl2PngError);
    EXPECT_THROW(validate_extracted_filename(".."), Fl2PngError);
    EXPECT_THROW(validate_extracted_filename("../etc/passwd"), Fl2PngError);
    EXPECT_THROW(validate_extracted_filename("sub/file.txt"), Fl2PngError);
    EXPECT_THROW(validate_extracted_filename("sub\\file.txt"), Fl2PngError);
    EXPECT_THROW(validate_extracted_filename("C:evil.exe"), Fl2PngError);
    EXPECT_THROW(validate_extracted_filename(std::string(256, 'a')), Fl2PngError);
    EXPECT_NO_THROW(validate_extracted_filename("report_2026.pdf"));
}

TEST(ContainerTest, MultipleChunksPackAndUnpack) {
    // 100 KiB payload split across 16 KiB chunks => 1 header + 7 data chunks = 8 chunks.
    std::vector<uint8_t> data(100 * 1024);
    for (size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<uint8_t>((i * 37U + 13U) & 0xFFU);
    }

    PackOptions opts;
    opts.max_chunk_payload_size = 16 * 1024;
    const auto packed = pack_container("archive.bin", data, opts);
    EXPECT_EQ(packed.chunks.size(), 8U);
    EXPECT_EQ(packed.metadata.total_chunks, 8U);

    const auto unpacked = unpack_container(packed.chunks);
    EXPECT_EQ(unpacked.metadata.filename, "archive.bin");
    EXPECT_EQ(unpacked.data, data);
}

TEST(ContainerTest, DetectsCorruptedChecksumAndMissingOrReorderedChunks) {
    std::vector<uint8_t> data(4096, 0x5A);
    PackOptions opts;
    opts.max_chunk_payload_size = 1024;
    auto packed = pack_container("data.bin", data, opts);
    ASSERT_EQ(packed.chunks.size(), 5U);

    // Flip 1 bit in a data chunk -> SHA-256 mismatch.
    auto bad_hash_chunks = packed.chunks;
    bad_hash_chunks[2].back() ^= 0x01;
    EXPECT_THROW(
        {
            try {
                (void)unpack_container(bad_hash_chunks);
            } catch (const Fl2PngError& ex) {
                EXPECT_EQ(ex.code(), ExitCode::IntegrityError);
                throw;
            }
        },
        Fl2PngError
    );

    // Missing chunk.
    auto missing_chunks = packed.chunks;
    missing_chunks.pop_back();
    EXPECT_THROW((void)unpack_container(missing_chunks), Fl2PngError);

    // Swapped chunk order.
    auto swapped_chunks = packed.chunks;
    std::swap(swapped_chunks[1], swapped_chunks[2]);
    EXPECT_THROW((void)unpack_container(swapped_chunks), Fl2PngError);
}

TEST(PngHandlerTest, EmbedAndReadVariousFileTypesAndEmptyFile) {
    TempDir tmp;
    const auto base_png = create_sample_png(tmp.path() / "base.png", 40, 30);

    // 1. HTML file
    {
        const std::string html = "<!DOCTYPE html><html><body><h1>Hello fl2png!</h1></body></html>";
        const std::vector<uint8_t> raw(html.begin(), html.end());
        const auto packed = pack_container("index.html", raw);
        const auto out_png = tmp.path() / "html.png";
        write_png_with_embedded_chunks(base_png, out_png, packed.chunks);

        const auto read = read_and_validate_png(out_png);
        EXPECT_EQ(read.info.width, 40U);
        EXPECT_EQ(read.info.height, 30U);
        const auto unpacked = unpack_container(read.embedded_chunks);
        EXPECT_EQ(unpacked.metadata.filename, "index.html");
        EXPECT_EQ(unpacked.data, raw);
    }

    // 2. Simulated PDF binary header + content
    {
        const std::string pdf_str = "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n";
        const std::vector<uint8_t> raw(pdf_str.begin(), pdf_str.end());
        PackOptions opts;
        opts.compress = true;
        opts.password = "pdf-secret";
        const auto packed = pack_container("doc.pdf", raw, opts);
        const auto out_png = tmp.path() / "pdf.png";
        write_png_with_embedded_chunks(base_png, out_png, packed.chunks);

        const auto read = read_and_validate_png(out_png);
        const auto unpacked = unpack_container(read.embedded_chunks, "pdf-secret");
        EXPECT_EQ(unpacked.metadata.filename, "doc.pdf");
        EXPECT_EQ(unpacked.data, raw);
    }

    // 3. Empty file (0 bytes)
    {
        const std::vector<uint8_t> empty;
        const auto packed = pack_container("empty.txt", empty);
        EXPECT_EQ(packed.chunks.size(), 1U);
        const auto out_png = tmp.path() / "empty.png";
        write_png_with_embedded_chunks(base_png, out_png, packed.chunks);

        const auto read = read_and_validate_png(out_png);
        const auto unpacked = unpack_container(read.embedded_chunks);
        EXPECT_EQ(unpacked.metadata.filename, "empty.txt");
        EXPECT_TRUE(unpacked.data.empty());
    }
}

TEST(PngHandlerTest, LargeFileMultiChunkIntegrity) {
    TempDir tmp;
    const auto base_png = create_sample_png(tmp.path() / "base.png", 16, 16);

    // 3.5 MiB binary payload => 1 header + 4 data chunks at 1 MiB each.
    std::vector<uint8_t> large(3 * 1024 * 1024 + 512 * 1024);
    for (size_t i = 0; i < large.size(); ++i) {
        large[i] = static_cast<uint8_t>((i * 131U + (i >> 8U)) & 0xFFU);
    }

    const auto packed = pack_container("large.bin", large);
    EXPECT_EQ(packed.chunks.size(), 5U);

    const auto out_png = tmp.path() / "large_embedded.png";
    write_png_with_embedded_chunks(base_png, out_png, packed.chunks);

    const auto read = read_and_validate_png(out_png);
    EXPECT_EQ(read.embedded_chunks.size(), 5U);
    const auto unpacked = unpack_container(read.embedded_chunks);
    EXPECT_EQ(unpacked.data, large);
}

TEST(PngHandlerTest, RejectsCorruptedPngFiles) {
    TempDir tmp;
    const auto valid_png = create_sample_png(tmp.path() / "valid.png", 16, 16);
    const auto valid_bytes = read_bytes(valid_png);

    // 1. Bad signature
    {
        auto bytes = valid_bytes;
        bytes[0] = 0x00;
        const auto p = tmp.path() / "bad_sig.png";
        write_bytes(p, bytes);
        EXPECT_THROW((void)read_and_validate_png(p), Fl2PngError);
    }

    // 2. Truncated file
    {
        auto bytes = valid_bytes;
        bytes.resize(bytes.size() / 2);
        const auto p = tmp.path() / "truncated.png";
        write_bytes(p, bytes);
        EXPECT_THROW((void)read_and_validate_png(p), Fl2PngError);
    }

    // 3. Corrupted CRC in IHDR
    {
        auto bytes = valid_bytes;
        // IHDR: 8 (sig) + 4 (len) + 4 (type) + 13 (data) + 4 (crc) => crc is at bytes[29..32]
        bytes[30] ^= 0xFF;
        const auto p = tmp.path() / "bad_crc.png";
        write_bytes(p, bytes);
        EXPECT_THROW((void)read_and_validate_png(p), Fl2PngError);
    }

    // 4. Trailing garbage after IEND
    {
        auto bytes = valid_bytes;
        bytes.push_back(0xDE);
        bytes.push_back(0xAD);
        const auto p = tmp.path() / "trailing.png";
        write_bytes(p, bytes);
        EXPECT_THROW((void)read_and_validate_png(p), Fl2PngError);
    }
}
