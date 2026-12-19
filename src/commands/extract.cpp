#include "fl2png/commands.hpp"
#include "fl2png/checksum.hpp"
#include "fl2png/container.hpp"
#include "fl2png/png_handler.hpp"
#include "fl2png/version.hpp"

#include <fstream>
#include <iostream>

namespace fl2png {

ExitCode run_extract(const ExtractOptions& opts) {
    std::cout << kAppName << " v" << kVersionString << "\n\n";

    const PngReadResult png_data = read_and_validate_png(opts.input_png);
    if (png_data.embedded_chunks.empty()) {
        throw Fl2PngError(ExitCode::NoPayload, "No embedded fl2png data found in: " + opts.input_png.string());
    }
    std::cout << "[OK] PNG loaded and validated\n";

    const UnpackedContainer unpacked = unpack_container(png_data.embedded_chunks, opts.password);
    validate_extracted_filename(unpacked.metadata.filename);

    if (unpacked.metadata.is_encrypted()) {
        std::cout << "[OK] Data decrypted and authenticated (AES-256-GCM)\n";
    }
    if (unpacked.metadata.is_compressed()) {
        std::cout << "[OK] Data decompressed\n";
    }
    std::cout << "[OK] Integrity checksum verified (SHA-256)\n";

    // Determine output path safely.
    std::filesystem::path target_path;
    std::error_code ec;
    if (opts.output_path.has_value()) {
        if (std::filesystem::is_directory(*opts.output_path, ec)) {
            target_path = *opts.output_path / unpacked.metadata.filename;
        } else {
            target_path = *opts.output_path;
        }
    } else {
        target_path = std::filesystem::path(unpacked.metadata.filename);
    }

    if (std::filesystem::exists(target_path, ec) && !opts.force) {
        throw Fl2PngError(
            ExitCode::FileExists,
            "Output file already exists: " + target_path.string() + " (use --force to overwrite)"
        );
    }

    {
        std::ofstream out(target_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            throw Fl2PngError(ExitCode::GeneralError, "Failed to create output file: " + target_path.string());
        }
        if (!unpacked.data.empty()) {
            out.write(
                reinterpret_cast<const char*>(unpacked.data.data()),
                static_cast<std::streamsize>(unpacked.data.size())
            );
        }
        out.flush();
        if (!out) {
            throw Fl2PngError(ExitCode::GeneralError, "I/O error while writing extracted file: " + target_path.string());
        }
    }

    // Explicitly set non-executable permissions (0644) so extracted files are never executable.
    std::filesystem::permissions(
        target_path,
        std::filesystem::perms::owner_read |
            std::filesystem::perms::owner_write |
            std::filesystem::perms::group_read |
            std::filesystem::perms::others_read,
        std::filesystem::perm_options::replace,
        ec
    );

    std::cout << "[OK] File extracted\n\n";
    std::cout << "Output:   " << target_path.string() << "\n";
    std::cout << "Size:     " << format_bytes(unpacked.metadata.original_size) << "\n";
    std::cout << "SHA-256:  " << to_hex(unpacked.metadata.sha256) << "\n";

    return ExitCode::Success;
}

} // namespace fl2png
