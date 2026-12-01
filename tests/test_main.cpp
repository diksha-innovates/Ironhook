// Minimal dependency-free test runner. Fixtures are assembled from pieces at
// runtime so this file never contains a complete token that a secret scanner
// (including Ironhook itself) would flag.

#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include "ironhook/entropy.hpp"
#include "ironhook/rules.hpp"
#include "ironhook/scanner.hpp"

namespace fs = std::filesystem;

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        ++g_checks;                                                                    \
        if (!(cond)) {                                                                 \
            ++g_failures;                                                              \
            std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond "\n"; \
        }                                                                              \
    } while (0)

// ---- fixtures built from pieces -------------------------------------------
static std::string aws_key() { return std::string("AK") + "IA" + "Q7ZP3MXA9TNB2WLC"; }
static std::string aws_docs_key() { return std::string("AK") + "IA" + "IOSFODNN7" + "EXAMPLE"; }
static std::string gh_token() { return std::string("gh") + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5"; }
static std::string slack_token() { return std::string("xo") + "xb-" + "1234567890-abcdefghij"; }
static std::string google_key() { return std::string("AI") + "za" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL"; }
static std::string stripe_key() { return std::string("sk_") + "live_" + "aB3dE5gH7jK9mN1pQ3sT5vW7"; }
static std::string pem_header() { return std::string("-----BEGIN ") + "RSA PRIVATE KEY-----"; }
static std::string jwt() {
    return std::string("ey") + "JhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." +
           "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
}

static std::vector<ironhook::Finding> scan(const std::string& text) {
    return ironhook::scan_text("t.txt", text);
}

// ---- tests -----------------------------------------------------------------
static void test_entropy() {
    CHECK(ironhook::shannon_entropy("") == 0.0);
    CHECK(ironhook::shannon_entropy("aaaaaaaa") == 0.0);
    CHECK(std::fabs(ironhook::shannon_entropy("abab") - 1.0) < 1e-9);
    CHECK(ironhook::shannon_entropy("Zk3$fQ9!xLm2Vb8Rt") > 3.5);
}

static void test_aws_key() {
    auto f = scan("key = " + aws_key() + "\n");
    CHECK(f.size() == 1);
    if (f.size() == 1) {
        CHECK(f[0].rule_id == "aws-access-key-id");
        CHECK(f[0].line == 1);
        CHECK(f[0].column == 7);
    }
}

static void test_aws_docs_example_is_ignored() { CHECK(scan("key = " + aws_docs_key()).empty()); }

static void test_specific_token_rules() {
    struct Case { std::string text; const char* rule; };
    const std::vector<Case> cases = {
        {"t=" + gh_token(), "github-token"},
        {"t=" + slack_token(), "slack-token"},
        {"t=" + google_key(), "google-api-key"},
        {"t=" + stripe_key(), "stripe-live-key"},
        {pem_header(), "private-key-block"},
        {"Authorization: Bearer " + jwt(), "jwt"},
    };
    for (const auto& c : cases) {
        auto f = scan(c.text);
        CHECK(f.size() == 1);
        if (f.size() == 1) CHECK(f[0].rule_id == c.rule);
    }
}

static void test_generic_assignment() {
    auto f = scan("password = \"Zk3$fQ9!xLm2Vb8Rt\"\n");
    CHECK(f.size() == 1);
    if (f.size() == 1) CHECK(f[0].rule_id == "generic-secret-assignment");

    auto g = scan("{\"api_key\": \"Zk3$fQ9!xLm2Vb8Rt\"}\n");
    CHECK(g.size() == 1);
}

static void test_generic_ignores_placeholders_and_low_entropy() {
    CHECK(scan("api_key = \"your_api_key_here\"").empty());
    CHECK(scan("token = \"aaaaaaaaaaaaaaaa\"").empty());
    CHECK(scan("password = \"${DB_PASSWORD_FROM_ENV}\"").empty());
    CHECK(scan("password = \"short\"").empty());

    ironhook::ScanOptions no_entropy;
    no_entropy.use_entropy_filter = false;
    CHECK(ironhook::scan_text("t", "token = \"aaaaaaaaaaaaaaaa\"", no_entropy).size() == 1);
}

static void test_allow_marker() {
    CHECK(scan("key = " + aws_key() + "  // ironhook:allow").empty());
    CHECK(scan("# ironhook:allow\nkey = " + aws_key() + "\n").size() == 1);  // marker is per line
}

static void test_overlap_keeps_specific_rule_only() {
    auto f = scan("token = \"" + jwt() + "\"");
    CHECK(f.size() == 1);
    if (f.size() == 1) CHECK(f[0].rule_id == "jwt");
}

static void test_redaction_never_leaks_secret() {
    const std::string k = aws_key();
    auto f = scan("k=" + k);
    CHECK(f.size() == 1);
    if (f.size() == 1) {
        CHECK(f[0].match.find(k) == std::string::npos);
        CHECK(f[0].match.rfind("AKIA", 0) == 0);
    }
    CHECK(ironhook::redact("short") == "****");
}

static void test_line_numbers_and_crlf() {
    auto f = scan("a\r\nb\r\nkey = " + aws_key() + "\r\n");
    CHECK(f.size() == 1);
    if (f.size() == 1) CHECK(f[0].line == 3);
}

static void test_multiple_findings_one_line() {
    auto f = scan(aws_key() + " " + gh_token());
    CHECK(f.size() == 2);
}

static void test_clean_text() {
    CHECK(scan("int main() { return 0; }\n// nothing to see\n").empty());
    CHECK(scan("").empty());
}

static void test_rule_ids_unique() {
    std::set<std::string> ids;
    for (const auto& r : ironhook::builtin_rules()) ids.insert(r.id);
    CHECK(ids.size() == ironhook::builtin_rules().size());
}

static void write_file(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << content;
}

static void test_directory_scan() {
    const fs::path root = fs::temp_directory_path() / ("ironhook-test-" + std::to_string(std::rand()));
    fs::remove_all(root);

    write_file(root / "src" / "a.txt", "k=" + aws_key() + "\n");
    write_file(root / ".git" / "config", "k=" + aws_key() + "\n");          // must be skipped
    write_file(root / "build" / "out.txt", "k=" + aws_key() + "\n");        // must be skipped
    write_file(root / "blob.bin", std::string("\0\1\2", 3) + aws_key());    // binary, skipped
    write_file(root / "clean.txt", "hello\n");

    auto report = ironhook::scan_path(root);
    CHECK(report.findings.size() == 1);
    if (report.findings.size() == 1) {
        CHECK(report.findings[0].file.find("src/a.txt") != std::string::npos);
    }
    CHECK(report.files_scanned == 2);  // a.txt and clean.txt
    CHECK(report.files_skipped == 1);  // blob.bin

    auto single = ironhook::scan_path(root / "src" / "a.txt");
    CHECK(single.findings.size() == 1);

    auto missing = ironhook::scan_path(root / "nope");
    CHECK(missing.errors.size() == 1);

    fs::remove_all(root);
}

static void test_large_file_is_skipped() {
    const fs::path root = fs::temp_directory_path() / ("ironhook-big-" + std::to_string(std::rand()));
    fs::remove_all(root);
    write_file(root / "big.txt", std::string(2000, 'a') + "\nk=" + aws_key() + "\n");

    ironhook::ScanOptions opts;
    opts.max_file_bytes = 1000;
    auto report = ironhook::scan_path(root, opts);
    CHECK(report.findings.empty());
    CHECK(report.files_skipped == 1);
    fs::remove_all(root);
}

static void test_very_long_line_does_not_crash() {
    std::string line(200000, 'a');
    CHECK(scan(line).empty());
}

int main() {
    struct T { const char* name; void (*fn)(); };
    const T tests[] = {
        {"entropy", test_entropy},
        {"aws_key", test_aws_key},
        {"aws_docs_example_is_ignored", test_aws_docs_example_is_ignored},
        {"specific_token_rules", test_specific_token_rules},
        {"generic_assignment", test_generic_assignment},
        {"generic_ignores_placeholders_and_low_entropy", test_generic_ignores_placeholders_and_low_entropy},
        {"allow_marker", test_allow_marker},
        {"overlap_keeps_specific_rule_only", test_overlap_keeps_specific_rule_only},
        {"redaction_never_leaks_secret", test_redaction_never_leaks_secret},
        {"line_numbers_and_crlf", test_line_numbers_and_crlf},
        {"multiple_findings_one_line", test_multiple_findings_one_line},
        {"clean_text", test_clean_text},
        {"rule_ids_unique", test_rule_ids_unique},
        {"directory_scan", test_directory_scan},
        {"large_file_is_skipped", test_large_file_is_skipped},
        {"very_long_line_does_not_crash", test_very_long_line_does_not_crash},
    };

    int failed_tests = 0;
    for (const T& t : tests) {
        const int before = g_failures;
        t.fn();
        const bool ok = g_failures == before;
        if (!ok) ++failed_tests;
        std::cout << (ok ? "PASS  " : "FAIL  ") << t.name << "\n";
    }
    std::cout << "\n" << (sizeof(tests) / sizeof(tests[0])) - failed_tests << "/" << sizeof(tests) / sizeof(tests[0])
              << " tests passed, " << g_checks << " checks\n";
    return failed_tests == 0 ? 0 : 1;
}
