#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string>

namespace fl2png {

using Sha256Digest = std::array<uint8_t, 32>;

class Sha256Hasher {
public:
    Sha256Hasher();
    ~Sha256Hasher();

    Sha256Hasher(const Sha256Hasher&) = delete;
    Sha256Hasher& operator=(const Sha256Hasher&) = delete;
    Sha256Hasher(Sha256Hasher&&) noexcept;
    Sha256Hasher& operator=(Sha256Hasher&&) noexcept;

    void update(std::span<const uint8_t> data);
    [[nodiscard]] Sha256Digest finalize();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

[[nodiscard]] Sha256Digest sha256(std::span<const uint8_t> data);
[[nodiscard]] Sha256Digest sha256_file(const std::filesystem::path& path);
[[nodiscard]] std::string to_hex(std::span<const uint8_t> bytes);
[[nodiscard]] bool constant_time_equal(const Sha256Digest& a, const Sha256Digest& b) noexcept;

} // namespace fl2png
