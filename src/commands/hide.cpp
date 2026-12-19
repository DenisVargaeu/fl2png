#include "fl2png/commands.hpp"
#include "fl2png/checksum.hpp"
#include "fl2png/container.hpp"
#include "fl2png/png_handler.hpp"
#include "fl2png/version.hpp"

#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <unistd.h>
#endif

namespace fl2png {

namespace {

bool is_stderr_tty() noexcept {
#if defined(__unix__) || defined(__APPLE__)
    return isatty(fileno(stderr)) != 0;
#else
    return false;
#endif
}

std::vector<uint8_t> read_file_bytes(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) {
        throw Fl2PngError(ExitCode::GeneralError, "Input file not found: " + path.string());
    }

    const uint64_t size = std::filesystem::file_size(path, ec);
    if (ec) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to determine input file size: " + path.string());
    }
    if (size > kMaxPayloadSize) {
        throw Fl2PngError(
            ExitCode::SecurityError,
            "Input file exceeds maximum supported size (" + format_bytes(kMaxPayloadSize) + ")"
        );
    }

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw Fl2PngError(ExitCode::GeneralError, "Failed to open input file: " + path.string());
    }

    std::vector<uint8_t> data(static_cast<size_t>(size));
    if (size > 0) {
        in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(size));
        if (!in || static_cast<uint64_t>(in.gcount()) != size) {
            throw Fl2PngError(ExitCode::GeneralError, "Failed to read complete input file: " + path.string());
        }
    }
    return data;
}

ProgressCallback make_progress_printer(uint64_t threshold_bytes) {
    if (!is_stderr_tty()) {
        return nullptr;
    }
    return [threshold_bytes, last_pct = -1](uint64_t current, uint64_t total) mutable {
        if (total < threshold_bytes || total == 0) {
            return;
        }
        const int pct = static_cast<int>((current * 100ULL) / total);
        if (pct == last_pct) {
            return;
        }
        last_pct = pct;
        const int bars = pct / 4; // 25 chars wide
        std::cerr << "\r[";
        for (int i = 0; i < 25; ++i) {
            std::cerr << (i < bars ? '#' : '-');
        }
        std::cerr << "] " << std::setw(3) << pct << "%" << std::flush;
        if (pct >= 100) {
            std::cerr << "\r" << std::string(40, ' ') << "\r" << std::flush;
        }
    };
}

} // namespace

std::string format_bytes(uint64_t bytes) {
    static constexpr const char* kUnits[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double value = static_cast<double>(bytes);
    size_t unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    std::ostringstream oss;
    if (unit == 0) {
        oss << bytes << " B";
    } else {
        oss << std::fixed << std::setprecision(2) << value << " " << kUnits[unit]
            << " (" << bytes << " B)";
    }
    return oss.str();
}

ExitCode run_hide(const HideOptions& opts) {
    std::cout << kAppName << " v" << kVersionString << "\n\n";

    const std::filesystem::path output_path = opts.output_png.value_or(opts.input_png);
    const bool in_place = !opts.output_png.has_value();

    std::error_code ec;
    if (!in_place && std::filesystem::exists(output_path, ec) && !opts.force) {
        throw Fl2PngError(
            ExitCode::FileExists,
            "Output file already exists: " + output_path.string() + " (use --force to overwrite)"
        );
    }

    // 1. Validate and load PNG.
    const PngReadResult png_data = read_and_validate_png(opts.input_png);
    if (in_place && !png_data.embedded_chunks.empty() && !opts.force) {
        throw Fl2PngError(
            ExitCode::FileExists,
            "PNG already contains embedded fl2png data (use --force to replace or -o for a new file)"
        );
    }
    std::cout << "[OK] PNG loaded (" << png_data.info.width << "x" << png_data.info.height
              << ", " << png_data.info.color_type_name() << ")\n";

    // 2. Read input file & pack container.
    const std::string safe_name = sanitize_filename(opts.input_file);
    const std::vector<uint8_t> raw_data = read_file_bytes(opts.input_file);

    PackOptions pack_opts;
    pack_opts.compress = opts.compress;
    pack_opts.password = opts.password;

    const PackedContainer packed = pack_container(safe_name, raw_data, pack_opts);
    std::cout << "[OK] Integrity checksum generated (SHA-256: "
              << to_hex(packed.metadata.sha256).substr(0, 16) << "...)\n";

    if (opts.compress) {
        std::cout << "[OK] Data compressed (" << format_bytes(packed.metadata.original_size)
                  << " -> " << format_bytes(packed.metadata.payload_size) << ")\n";
    }
    if (opts.password.has_value()) {
        std::cout << "[OK] Data encrypted (AES-256-GCM)\n";
    }

    // 3. Embed chunks into PNG and verify output.
    constexpr uint64_t kProgressThreshold = 2ULL * 1024ULL * 1024ULL;
    auto progress = make_progress_printer(kProgressThreshold);
    write_png_with_embedded_chunks(opts.input_png, output_path, packed.chunks, progress);
    std::cout << "[OK] File embedded (" << packed.chunks.size() << " chunk"
              << (packed.chunks.size() == 1 ? "" : "s") << ")\n\n";

    const uint64_t final_png_size = std::filesystem::file_size(output_path, ec);

    std::cout << "Output:        " << output_path.string() << "\n";
    std::cout << "Filename:      " << packed.metadata.filename << "\n";
    std::cout << "Original size: " << format_bytes(packed.metadata.original_size) << "\n";
    std::cout << "PNG size:      " << format_bytes(final_png_size) << "\n";

    return ExitCode::Success;
}

} // namespace fl2png
