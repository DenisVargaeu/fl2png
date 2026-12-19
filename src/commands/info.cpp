#include "fl2png/commands.hpp"
#include "fl2png/checksum.hpp"
#include "fl2png/container.hpp"
#include "fl2png/png_handler.hpp"
#include "fl2png/version.hpp"

#include <iostream>

namespace fl2png {

ExitCode run_info(const InfoOptions& opts) {
    std::cout << kAppName << " v" << kVersionString << "\n\n";

    const PngReadResult png_data = read_and_validate_png(opts.input_png);

    std::cout << "PNG Image:\n";
    std::cout << "  Path:          " << opts.input_png.string() << "\n";
    std::cout << "  Dimensions:    " << png_data.info.width << "x" << png_data.info.height << "\n";
    std::cout << "  Color type:    " << png_data.info.color_type_name()
              << " (" << png_data.info.bit_depth << "-bit)\n";
    std::cout << "  PNG size:      " << format_bytes(png_data.info.file_size) << "\n";
    std::cout << "  Total chunks:  " << png_data.info.total_chunks << "\n\n";

    if (png_data.embedded_chunks.empty()) {
        std::cout << "Embedded Payload: None\n";
        return ExitCode::NoPayload;
    }

    const ContainerMetadata meta = validate_container_chunks(png_data.embedded_chunks);

    std::cout << "Embedded Payload:\n";
    std::cout << "  Format:        FL2P v" << meta.version << " (chunk type: flTp)\n";
    std::cout << "  Filename:      " << meta.filename << "\n";
    std::cout << "  Original size: " << format_bytes(meta.original_size) << "\n";
    std::cout << "  Stored size:   " << format_bytes(meta.payload_size) << "\n";
    std::cout << "  Chunks:        " << meta.total_chunks
              << " (1 header + " << (meta.total_chunks - 1) << " data)\n";
    std::cout << "  Compressed:    " << (meta.is_compressed() ? "Yes (zlib)" : "No") << "\n";
    std::cout << "  Encrypted:     " << (meta.is_encrypted() ? "Yes (AES-256-GCM)" : "No") << "\n";
    std::cout << "  SHA-256:       " << to_hex(meta.sha256) << "\n";

    return ExitCode::Success;
}

} // namespace fl2png
