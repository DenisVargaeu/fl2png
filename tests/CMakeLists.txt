find_package(GTest REQUIRED)

add_executable(fl2png_tests
    test_core.cpp
    test_container_png.cpp
    test_cli_integration.cpp
)

target_link_libraries(fl2png_tests
    PRIVATE
        fl2png_core
        GTest::gtest_main
)

target_compile_definitions(fl2png_tests
    PRIVATE
        FL2PNG_BINARY_PATH="$<TARGET_FILE:fl2png>"
)

include(GoogleTest)
gtest_discover_tests(fl2png_tests)
