cmake_minimum_required(VERSION 3.20)

project(fl2png
    VERSION 1.0.0
    DESCRIPTION "File-to-PNG steganography CLI tool"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(FL2PNG_BUILD_TESTS "Build unit and integration tests" ON)

find_package(PNG REQUIRED)
find_package(ZLIB REQUIRED)
find_package(OpenSSL REQUIRED)

# Core library (shared between CLI and tests)
add_library(fl2png_core STATIC
    src/core/checksum.cpp
    src/core/compression.cpp
    src/core/crypto.cpp
    src/core/container.cpp
    src/core/png_handler.cpp
    src/commands/hide.cpp
    src/commands/extract.cpp
    src/commands/info.cpp
    src/commands/verify.cpp
)

target_include_directories(fl2png_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

target_link_libraries(fl2png_core
    PUBLIC
        PNG::PNG
        ZLIB::ZLIB
        OpenSSL::Crypto
)

if(MSVC)
    target_compile_options(fl2png_core PRIVATE /W4 /WX)
else()
    target_compile_options(fl2png_core PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
    )
endif()

# CLI executable
add_executable(fl2png
    src/main.cpp
)

target_link_libraries(fl2png PRIVATE fl2png_core)

if(MSVC)
    target_compile_options(fl2png PRIVATE /W4)
else()
    target_compile_options(fl2png PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
    )
endif()

# Install rules
include(GNUInstallDirs)
install(TARGETS fl2png RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# Tests
if(FL2PNG_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
