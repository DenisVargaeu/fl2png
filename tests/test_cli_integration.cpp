#include "fl2png/commands.hpp"
#include "fl2png/error.hpp"
#include "test_utils.hpp"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <vector>

using namespace fl2png;
using namespace fl2png::test;

TEST(CliCommandsTest, FullHideInfoVerifyExtractWorkflow) {
    TempDir tmp;
    const auto png = create_sample_png(tmp.path() / "photo.png", 64, 48);
    const auto src_txt = tmp.path() / "notes.txt";
    const std::string content = "Line 1: hello world\nLine 2: fl2png end-to-end test!\n";
    write_bytes(src_txt, std::vector<uint8_t>(content.begin(), content.end()));

    const auto out_png = tmp.path() / "photo_hidden.png";

    // Hide with compression + encryption
    HideOptions hide_opts;
    hide_opts.input_file = src_txt;
    hide_opts.input_png = png;
    hide_opts.output_png = out_png;
    hide_opts.compress = true;
    hide_opts.password = "s3cr3t!";
    EXPECT_EQ(run_hide(hide_opts), ExitCode::Success);

    // Info
    InfoOptions info_opts;
    info_opts.input_png = out_png;
    EXPECT_EQ(run_info(info_opts), ExitCode::Success);

    // Verify without password (partial verification succeeds)
    VerifyOptions verify_no_pw;
    verify_no_pw.input_png = out_png;
    EXPECT_EQ(run_verify(verify_no_pw), ExitCode::Success);

    // Verify with correct password
    VerifyOptions verify_pw;
    verify_pw.input_png = out_png;
    verify_pw.password = "s3cr3t!";
    EXPECT_EQ(run_verify(verify_pw), ExitCode::Success);

    // Verify with wrong password fails with AuthError
    VerifyOptions verify_bad_pw;
    verify_bad_pw.input_png = out_png;
    verify_bad_pw.password = "wrong";
    EXPECT_THROW(
        {
            try {
                (void)run_verify(verify_bad_pw);
            } catch (const Fl2PngError& ex) {
                EXPECT_EQ(ex.code(), ExitCode::AuthError);
                throw;
            }
        },
        Fl2PngError
    );

    // Extract to directory
    const auto extract_dir = tmp.path() / "extracted";
    std::filesystem::create_directory(extract_dir);

    ExtractOptions extract_opts;
    extract_opts.input_png = out_png;
    extract_opts.output_path = extract_dir;
    extract_opts.password = "s3cr3t!";
    EXPECT_EQ(run_extract(extract_opts), ExitCode::Success);

    const auto extracted_file = extract_dir / "notes.txt";
    ASSERT_TRUE(std::filesystem::exists(extracted_file));
    EXPECT_EQ(read_bytes(extracted_file), read_bytes(src_txt));

    // Overwrite protection without --force
    EXPECT_THROW(
        {
            try {
                (void)run_extract(extract_opts);
            } catch (const Fl2PngError& ex) {
                EXPECT_EQ(ex.code(), ExitCode::FileExists);
                throw;
            }
        },
        Fl2PngError
    );

    // Succeeds with --force
    extract_opts.force = true;
    EXPECT_EQ(run_extract(extract_opts), ExitCode::Success);

    // Verify extracted file is not executable
    const auto perms = std::filesystem::status(extracted_file).permissions();
    EXPECT_EQ(perms & std::filesystem::perms::owner_exec, std::filesystem::perms::none);
    EXPECT_EQ(perms & std::filesystem::perms::group_exec, std::filesystem::perms::none);
    EXPECT_EQ(perms & std::filesystem::perms::others_exec, std::filesystem::perms::none);
}

TEST(CliCommandsTest, InPlaceHideAndReEmbedProtection) {
    TempDir tmp;
    const auto png = create_sample_png(tmp.path() / "inplace.png", 20, 20);
    const auto file1 = tmp.path() / "a.html";
    write_bytes(file1, {'<', 'p', '>', 'A', '<', '/', 'p', '>'});

    HideOptions hide_opts;
    hide_opts.input_file = file1;
    hide_opts.input_png = png;
    EXPECT_EQ(run_hide(hide_opts), ExitCode::Success);

    // Second in-place hide without --force must fail with FileExists
    EXPECT_THROW(
        {
            try {
                (void)run_hide(hide_opts);
            } catch (const Fl2PngError& ex) {
                EXPECT_EQ(ex.code(), ExitCode::FileExists);
                throw;
            }
        },
        Fl2PngError
    );

    // Succeeds with --force
    hide_opts.force = true;
    EXPECT_EQ(run_hide(hide_opts), ExitCode::Success);
}
