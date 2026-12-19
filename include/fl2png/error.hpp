#pragma once

#include <stdexcept>
#include <string>
#include <utility>

namespace fl2png {

enum class ExitCode : int {
    Success = 0,
    GeneralError = 1,
    UsageError = 2,
    InvalidPng = 3,
    NoPayload = 4,
    IntegrityError = 5,
    AuthError = 6,
    FileExists = 7,
    SecurityError = 8
};

class Fl2PngError : public std::runtime_error {
public:
    Fl2PngError(ExitCode code, std::string message)
        : std::runtime_error(std::move(message)), code_(code) {}

    [[nodiscard]] ExitCode code() const noexcept { return code_; }

private:
    ExitCode code_;
};

} // namespace fl2png
