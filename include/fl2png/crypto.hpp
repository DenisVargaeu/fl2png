#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace fl2png {

inline constexpr size_t kSaltSize = 16;
inline constexpr size_t kIvSize = 12;
inline constexpr size_t kTagSize = 16;
inline constexpr size_t kKeySize = 32; // AES-256
inline constexpr int kPbkdf2Iterations = 600000;

struct CryptoParams {
    std::array<uint8_t, kSaltSize> salt{};
    std::array<uint8_t, kIvSize> iv{};
    std::array<uint8_t, kTagSize> tag{};
};

struct EncryptedPayload {
    CryptoParams params;
    std::vector<uint8_t> ciphertext;
};

// Encrypts plaintext using AES-256-GCM with a key derived via PBKDF2-HMAC-SHA256.
// Optional AAD (Additional Authenticated Data) is authenticated alongside the ciphertext.
[[nodiscard]] EncryptedPayload encrypt_data(
    std::span<const uint8_t> plaintext,
    std::string_view password,
    std::span<const uint8_t> aad = {}
);

// Decrypts and authenticates ciphertext using AES-256-GCM.
// Throws Fl2PngError(ExitCode::AuthError) if password is wrong or data/AAD was tampered.
[[nodiscard]] std::vector<uint8_t> decrypt_data(
    std::span<const uint8_t> ciphertext,
    const CryptoParams& params,
    std::string_view password,
    std::span<const uint8_t> aad = {}
);

} // namespace fl2png
