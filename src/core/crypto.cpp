#include "fl2png/crypto.hpp"
#include "fl2png/error.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <limits>
#include <memory>

namespace fl2png {

namespace {

using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

class SecureKey {
public:
    SecureKey() = default;
    ~SecureKey() {
        OPENSSL_cleanse(bytes_.data(), bytes_.size());
    }

    SecureKey(const SecureKey&) = delete;
    SecureKey& operator=(const SecureKey&) = delete;

    uint8_t* data() noexcept { return bytes_.data(); }
    [[nodiscard]] const uint8_t* data() const noexcept { return bytes_.data(); }
    [[nodiscard]] constexpr size_t size() const noexcept { return bytes_.size(); }

private:
    std::array<uint8_t, kKeySize> bytes_{};
};

void derive_key(std::string_view password, std::span<const uint8_t, kSaltSize> salt, SecureKey& key) {
    if (password.empty()) {
        throw Fl2PngError(ExitCode::UsageError, "Password must not be empty");
    }
    if (password.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        throw Fl2PngError(ExitCode::UsageError, "Password is too long");
    }

    const int rc = PKCS5_PBKDF2_HMAC(
        password.data(),
        static_cast<int>(password.size()),
        salt.data(),
        static_cast<int>(salt.size()),
        kPbkdf2Iterations,
        EVP_sha256(),
        static_cast<int>(key.size()),
        key.data()
    );
    if (rc != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "PBKDF2 key derivation failed");
    }
}

} // namespace

EncryptedPayload encrypt_data(
    std::span<const uint8_t> plaintext,
    std::string_view password,
    std::span<const uint8_t> aad
) {
    EncryptedPayload result;

    if (RAND_bytes(result.params.salt.data(), static_cast<int>(result.params.salt.size())) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to generate random salt");
    }
    if (RAND_bytes(result.params.iv.data(), static_cast<int>(result.params.iv.size())) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to generate random IV");
    }

    SecureKey key;
    derive_key(password, result.params.salt, key);

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to allocate EVP_CIPHER_CTX");
    }

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to initialize AES-256-GCM encryption");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(result.params.iv.size()), nullptr) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to set GCM IV length");
    }
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), result.params.iv.data()) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to set AES-256-GCM key and IV");
    }

    int out_len = 0;
    if (!aad.empty()) {
        if (aad.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw Fl2PngError(ExitCode::SecurityError, "AAD exceeds maximum size");
        }
        if (EVP_EncryptUpdate(ctx.get(), nullptr, &out_len, aad.data(), static_cast<int>(aad.size())) != 1) {
            throw Fl2PngError(ExitCode::GeneralError, "Failed to authenticate AAD");
        }
    }

    result.ciphertext.resize(plaintext.size());
    size_t offset = 0;
    constexpr size_t kMaxBlock = static_cast<size_t>(std::numeric_limits<int>::max() - 1024);

    while (offset < plaintext.size()) {
        const size_t chunk = std::min(plaintext.size() - offset, kMaxBlock);
        if (EVP_EncryptUpdate(
                ctx.get(),
                result.ciphertext.data() + offset,
                &out_len,
                plaintext.data() + offset,
                static_cast<int>(chunk)) != 1) {
            throw Fl2PngError(ExitCode::GeneralError, "AES-256-GCM encryption failed");
        }
        offset += chunk;
    }

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), nullptr, &final_len) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "AES-256-GCM encryption finalization failed");
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(result.params.tag.size()), result.params.tag.data()) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to retrieve GCM authentication tag");
    }

    return result;
}

std::vector<uint8_t> decrypt_data(
    std::span<const uint8_t> ciphertext,
    const CryptoParams& params,
    std::string_view password,
    std::span<const uint8_t> aad
) {
    SecureKey key;
    derive_key(password, params.salt, key);

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to allocate EVP_CIPHER_CTX");
    }

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to initialize AES-256-GCM decryption");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(params.iv.size()), nullptr) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to set GCM IV length");
    }
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), params.iv.data()) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to set AES-256-GCM key and IV");
    }

    int out_len = 0;
    if (!aad.empty()) {
        if (aad.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw Fl2PngError(ExitCode::SecurityError, "AAD exceeds maximum size");
        }
        if (EVP_DecryptUpdate(ctx.get(), nullptr, &out_len, aad.data(), static_cast<int>(aad.size())) != 1) {
            throw Fl2PngError(ExitCode::GeneralError, "Failed to process AAD");
        }
    }

    std::vector<uint8_t> plaintext(ciphertext.size());
    size_t offset = 0;
    constexpr size_t kMaxBlock = static_cast<size_t>(std::numeric_limits<int>::max() - 1024);

    while (offset < ciphertext.size()) {
        const size_t chunk = std::min(ciphertext.size() - offset, kMaxBlock);
        if (EVP_DecryptUpdate(
                ctx.get(),
                plaintext.data() + offset,
                &out_len,
                ciphertext.data() + offset,
                static_cast<int>(chunk)) != 1) {
            throw Fl2PngError(ExitCode::AuthError, "Decryption failed");
        }
        offset += chunk;
    }

    // Set expected GCM authentication tag before finalizing.
    auto tag_copy = params.tag;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag_copy.size()), tag_copy.data()) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to set GCM authentication tag");
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), nullptr, &final_len) != 1) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        throw Fl2PngError(ExitCode::AuthError, "Authentication failed: wrong password or corrupted/tampered data");
    }

    return plaintext;
}

} // namespace fl2png
