#include "fl2png/checksum.hpp"
#include "fl2png/error.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <array>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace fl2png {

struct Sha256Hasher::Impl {
    using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    EvpMdCtxPtr ctx{nullptr, &EVP_MD_CTX_free};
    bool finalized = false;
};

Sha256Hasher::Sha256Hasher() : impl_(std::make_unique<Impl>()) {
    impl_->ctx.reset(EVP_MD_CTX_new());
    if (!impl_->ctx) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to allocate OpenSSL EVP_MD_CTX");
    }
    if (EVP_DigestInit_ex(impl_->ctx.get(), EVP_sha256(), nullptr) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to initialize SHA-256 digest context");
    }
}

Sha256Hasher::~Sha256Hasher() = default;
Sha256Hasher::Sha256Hasher(Sha256Hasher&&) noexcept = default;
Sha256Hasher& Sha256Hasher::operator=(Sha256Hasher&&) noexcept = default;

void Sha256Hasher::update(std::span<const uint8_t> data) {
    if (impl_->finalized) {
        throw Fl2PngError(ExitCode::GeneralError, "Cannot update finalized SHA-256 hasher");
    }
    if (data.empty()) {
        return;
    }
    if (EVP_DigestUpdate(impl_->ctx.get(), data.data(), data.size()) != 1) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to update SHA-256 digest");
    }
}

Sha256Digest Sha256Hasher::finalize() {
    if (impl_->finalized) {
        throw Fl2PngError(ExitCode::GeneralError, "SHA-256 hasher already finalized");
    }
    Sha256Digest digest{};
    unsigned int out_len = 0;
    if (EVP_DigestFinal_ex(impl_->ctx.get(), digest.data(), &out_len) != 1 || out_len != digest.size()) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to finalize SHA-256 digest");
    }
    impl_->finalized = true;
    return digest;
}

Sha256Digest sha256(std::span<const uint8_t> data) {
    Sha256Hasher hasher;
    hasher.update(data);
    return hasher.finalize();
}

Sha256Digest sha256_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to open file for hashing: " + path.string());
    }

    Sha256Hasher hasher;
    std::array<uint8_t, 65536> buffer{};
    while (in) {
        in.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        const auto count = in.gcount();
        if (count > 0) {
            hasher.update(std::span<const uint8_t>(buffer.data(), static_cast<size_t>(count)));
        }
    }
    if (in.bad()) {
        throw Fl2PngError(ExitCode::GeneralError, "I/O error while hashing file: " + path.string());
    }
    return hasher.finalize();
}

std::string to_hex(std::span<const uint8_t> bytes) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : bytes) {
        oss << std::setw(2) << static_cast<unsigned int>(b);
    }
    return oss.str();
}

bool constant_time_equal(const Sha256Digest& a, const Sha256Digest& b) noexcept {
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

} // namespace fl2png
