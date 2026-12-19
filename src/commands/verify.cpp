#include "fl2png/commands.hpp"
#include "fl2png/checksum.hpp"
#include "fl2png/container.hpp"
#include "fl2png/png_handler.hpp"
#include "fl2png/version.hpp"

#include <iostream>

namespace fl2png {

ExitCode run_verify(const VerifyOptions& opts) {
    std::cout << kAppName << " v" << kVersionString << "\n\n";

    const PngReadResult png_data = read_and_validate_png(opts.input_png);
    std::cout << "[OK] PNG structure and all chunk CRCs valid\n";

    if (png_data.embedded_chunks.empty()) {
        throw Fl2PngError(ExitCode::NoPayload, "No embedded fl2png data found in: " + opts.input_png.string());
    }

    const ContainerMetadata meta = validate_container_chunks(png_data.embedded_chunks);
    std::cout << "[OK] Container structure valid (" << meta.total_chunks << " chunk"
              << (meta.total_chunks == 1 ? "" : "s") << ")\n";

    if (meta.is_encrypted() && !opts.password.has_value()) {
        std::cout << "[INFO] Payload is encrypted; pass --password to verify decryption and SHA-256 checksum\n\n";
        std::cout << "Status:   PARTIALLY VERIFIED (PNG + container structure valid)\n";
        std::cout << "Filename: " << meta.filename << "\n";
        return ExitCode::Success;
    }

    const UnpackedContainer unpacked = unpack_container(png_data.embedded_chunks, opts.password);
    if (unpacked.metadata.is_encrypted()) {
        std::cout << "[OK] AES-256-GCM authentication tag verified\n";
    }
    if (unpacked.metadata.is_compressed()) {
        std::cout << "[OK] Decompression integrity verified\n";
    }
    std::cout << "[OK] SHA-256 checksum matches (" << to_hex(unpacked.metadata.sha256) << ")\n\n";

    std::cout << "Status:   VALID\n";
    std::cout << "Filename: " << unpacked.metadata.filename << "\n";
    std::cout << "Size:     " << format_bytes(unpacked.metadata.original_size) << "\n";

    return ExitCode::Success;
}

} // namespace fl2png
