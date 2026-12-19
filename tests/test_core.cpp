#include "fl2png/checksum.hpp"
#include "fl2png/compression.hpp"
#include "fl2png/crypto.hpp"
#include "fl2png/error.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

using namespace fl2png;

TEST(ChecksumTest, EmptyInputMatchesKnownSha256) {
    const auto digest = sha256({});
    EXPECT_EQ(
        to_hex(digest),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

TEST(ChecksumTest, KnownStringMatchesSha256) {
    const std::string msg = "hello fl2png";
    const auto digest = sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size())
    );
    Sha256Hasher streaming;
    streaming.update(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), 5));
    streaming.update(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data() + 5), msg.size() - 5));
    const auto stream_digest = streaming.finalize();

    EXPECT_TRUE(constant_time_equal(digest, stream_digest));
}

TEST(CompressionTest, RoundTripTextAndEmpty) {
    const std::vector<uint8_t> empty;
    const auto comp_empty = compress_data(empty);
    const auto decomp_empty = decompress_data(comp_empty, 0);
    EXPECT_TRUE(decomp_empty.empty());

    std::string text;
    for (int i = 0; i < 1000; ++i) {
        text += "fl2png compression test line " + std::to_string(i) + "\n";
    }
    const std::vector<uint8_t> raw(text.begin(), text.end());
    const auto compressed = compress_data(raw);
    EXPECT_LT(compressed.size(), raw.size());

    const auto decompressed = decompress_data(compressed, raw.size());
    EXPECT_EQ(decompressed, raw);
}

TEST(CompressionTest, RejectsDecompressionBombAndCorruptData) {
    std::vector<uint8_t> zeros(100000, 0x41);
    const auto compressed = compress_data(zeros);

    // Expect SecurityError when max_output_size is smaller than actual decompressed output.
    EXPECT_THROW(
        {
            try {
                (void)decompress_data(compressed, 1024);
            } catch (const Fl2PngError& ex) {
                EXPECT_EQ(ex.code(), ExitCode::SecurityError);
                throw;
            }
        },
        Fl2PngError
    );

    const std::vector<uint8_t> garbage = {0x00, 0x01, 0x02, 0xFF, 0xFE};
    EXPECT_THROW((void)decompress_data(garbage, 1024), Fl2PngError);
}

TEST(CryptoTest, RoundTripEncryptDecryptWithAad) {
    const std::vector<uint8_t> plaintext = {'S', 'e', 'c', 'r', 'e', 't', ' ', 'D', 'a', 't', 'a'};
    const std::vector<uint8_t> aad = {'H', 'E', 'A', 'D', 'E', 'R'};

    const auto enc = encrypt_data(plaintext, "correct-horse-battery-staple", aad);
    EXPECT_NE(enc.ciphertext, plaintext);

    const auto dec = decrypt_data(enc.ciphertext, enc.params, "correct-horse-battery-staple", aad);
    EXPECT_EQ(dec, plaintext);
}

TEST(CryptoTest, RejectsWrongPasswordAndTamperedDataOrAad) {
    const std::vector<uint8_t> plaintext = {1, 2, 3, 4, 5, 6, 7, 8};
    const std::vector<uint8_t> aad = {'M', 'E', 'T', 'A'};

    auto enc = encrypt_data(plaintext, "pass123", aad);

    // Wrong password
    EXPECT_THROW(
        {
            try {
                (void)decrypt_data(enc.ciphertext, enc.params, "wrong-pass", aad);
            } catch (const Fl2PngError& ex) {
                EXPECT_EQ(ex.code(), ExitCode::AuthError);
                throw;
            }
        },
        Fl2PngError
    );

    // Tampered ciphertext
    auto tampered_ct = enc.ciphertext;
    tampered_ct[0] ^= 0x01;
    EXPECT_THROW((void)decrypt_data(tampered_ct, enc.params, "pass123", aad), Fl2PngError);

    // Tampered AAD
    const std::vector<uint8_t> bad_aad = {'M', 'E', 'T', 'B'};
    EXPECT_THROW((void)decrypt_data(enc.ciphertext, enc.params, "pass123", bad_aad), Fl2PngError);
}

TEST(CryptoTest, EmptyPlaintextRoundTrip) {
    const std::vector<uint8_t> empty;
    const auto enc = encrypt_data(empty, "empty-pass");
    EXPECT_TRUE(enc.ciphertext.empty());
    const auto dec = decrypt_data(enc.ciphertext, enc.params, "empty-pass");
    EXPECT_TRUE(dec.empty());
}
