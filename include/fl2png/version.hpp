#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace fl2png {

inline constexpr int kVersionMajor = 1;
inline constexpr int kVersionMinor = 0;
inline constexpr int kVersionPatch = 0;
inline constexpr std::string_view kVersionString = "1.0.0";
inline constexpr std::string_view kAppName = "fl2png";

// PNG specification (ISO/IEC 15948) requires all 4 chunk type bytes to be ASCII
// letters (A-Z / a-z), with byte 0 lowercase (ancillary), byte 1 lowercase (private),
// byte 2 uppercase (reserved bit = 0), and byte 3 lowercase (safe-to-copy).
// We use "flTp" as the compliant PNG chunk type and "FL2P" as the container magic.
inline constexpr std::array<uint8_t, 4> kChunkType = {'f', 'l', 'T', 'p'};
inline constexpr std::array<uint8_t, 4> kContainerMagic = {'F', 'L', '2', 'P'};
inline constexpr uint16_t kFormatVersion = 1;

// Default maximum payload bytes per flTp data chunk (1 MiB).
inline constexpr uint32_t kDefaultChunkPayloadSize = 1024U * 1024U;

// Safety limit on embedded file/payload size (512 MiB) to guard against OOM/DoS.
inline constexpr uint64_t kMaxPayloadSize = 512ULL * 1024ULL * 1024ULL;

// Maximum allowed PNG chunk length per PNG specification (2^31 - 1).
inline constexpr uint32_t kMaxPngChunkLength = 0x7FFFFFFFU;

} // namespace fl2png
