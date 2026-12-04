// Minimal dependency-free test runner. Fixtures are assembled from pieces at
// runtime so this file never contains a complete token that a secret scanner
// (including Ironhook itself) would flag.

#include <cmath>
#include <cstdio>
#include <sys/wait.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
#include <vector>

#include "ironhook/entropy.hpp"
#include "ironhook/git.hpp"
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

// ---- git integration (temporary repositories) ------------------------------
static int sh(const std::string& cmd) { return std::system((cmd + " >/dev/null 2>&1").c_str()); }

static fs::path make_repo(const std::string& tag) {
    const fs::path root =
        fs::temp_directory_path() / ("ironhook-git-" + tag + "-" + std::to_string(std::rand()));
    fs::remove_all(root);
    fs::create_directories(root);
    sh("git -C " + ironhook::shell_quote(root.string()) + " init -q");
    return root;
}

static int git_in(const fs::path& repo, const std::string& args) {
    return sh("git -C " + ironhook::shell_quote(repo.string()) + " " + args);
}

static void test_staged_scans_index_not_worktree() {
    const fs::path repo = make_repo("staged");
    write_file(repo / "leak.txt", "k=" + aws_key() + "\n");
    write_file(repo / "dir with space" / "o'dd.env", "t=" + gh_token() + "\n");
    write_file(repo / "clean.txt", "hello\n");
    write_file(repo / "unstaged.txt", "k=" + aws_key() + "\n");  // never added
    CHECK(git_in(repo, "add leak.txt clean.txt 'dir with space'") == 0);

    // Fix the working copy after staging: the staged blob still has the secret.
    write_file(repo / "leak.txt", "k=removed\n");

    auto r = ironhook::scan_staged(repo);
    CHECK(r.errors.empty());
    CHECK(r.files_scanned == 3);
    CHECK(r.findings.size() == 2);
    bool saw_leak = false, saw_odd = false;
    for (const auto& f : r.findings) {
        if (f.file == "leak.txt" && f.rule_id == "aws-access-key-id") saw_leak = true;
        if (f.file == "dir with space/o'dd.env") saw_odd = true;
        CHECK(f.match.find(aws_key()) == std::string::npos);
    }
    CHECK(saw_leak);
    CHECK(saw_odd);

    // Staging the fix clears the finding.
    CHECK(git_in(repo, "add leak.txt") == 0);
    CHECK(ironhook::scan_staged(repo).findings.size() == 1);
    fs::remove_all(repo);
}

static void test_staged_skips_binary_and_deleted() {
    const fs::path repo = make_repo("bin");
    write_file(repo / "blob.bin", std::string("\0\1\2", 3) + aws_key());
    write_file(repo / "gone.txt", "k=" + aws_key() + "\n");
    CHECK(git_in(repo, "add .") == 0);
    CHECK(git_in(repo, "rm -q --cached gone.txt") == 0);
    auto r = ironhook::scan_staged(repo);
    CHECK(r.findings.empty());
    CHECK(r.files_scanned == 0);
    CHECK(r.files_skipped == 1);
    fs::remove_all(repo);
}

static void test_staged_outside_repo_is_error() {
    const fs::path dir = fs::temp_directory_path() / ("ironhook-norepo-" + std::to_string(std::rand()));
    fs::create_directories(dir);
    // GIT_CEILING_DIRECTORIES is not needed: temp dirs are not inside a repo.
    auto r = ironhook::scan_staged(dir / "missing");
    CHECK(r.errors.size() == 1);
    fs::remove_all(dir);
}

static void test_install_hook() {
    const fs::path repo = make_repo("hook");
    const fs::path hook = repo / ".git" / "hooks" / "pre-commit";

    auto r = ironhook::install_hook(repo, "/opt/my tools/ironhook", false);
    CHECK(r.ok);
    CHECK(fs::exists(hook));
    CHECK((fs::status(hook).permissions() & fs::perms::owner_exec) != fs::perms::none);
    std::ifstream in(hook);
    const std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    CHECK(body.find("'/opt/my tools/ironhook' scan --staged") != std::string::npos);

    // Re-installing over our own hook is fine.
    CHECK(ironhook::install_hook(repo, "ironhook", false).ok);

    // A foreign hook is kept unless forced.
    write_file(hook, "#!/bin/sh\necho mine\n");
    CHECK(!ironhook::install_hook(repo, "ironhook", false).ok);
    CHECK(ironhook::install_hook(repo, "ironhook", true).ok);

    CHECK(!ironhook::install_hook(repo / "missing", "ironhook", false).ok);
    fs::remove_all(repo);
}

static void test_shell_quote() {
    CHECK(ironhook::shell_quote("a b") == "'a b'");
    CHECK(ironhook::shell_quote("it's") == "'it'\\''s'");
}

// ---- slice C: prefilters and JSON -------------------------------------------
static std::vector<std::string> mixed_corpus() {
    return {
        "key = " + aws_key(),
        "x " + gh_token() + " y " + slack_token(),
        "API_KEY=\"" + google_key() + "\"",
        "stripe: " + stripe_key(),
        pem_header(),
        "Authorization: Bearer " + jwt(),
        "Token: \"Zk3$q9!Lp0@Wv7#r\"",
        std::string("SECRET_VALUE = 'n8Qw") + "2Er5Ty7Ui9Op'",
        "int main() { return 0; }",
        "aws_key = " + aws_key() + " and " + gh_token(),
    };
}

static void test_prefilter_gives_same_findings() {
    ironhook::ScanOptions on, off;
    off.use_prefilter = false;
    for (bool entropy : {true, false}) {
        on.use_entropy_filter = off.use_entropy_filter = entropy;
        for (const std::string& line : mixed_corpus()) {
            const auto a = ironhook::scan_text("t", line, on);
            const auto b = ironhook::scan_text("t", line, off);
            CHECK(a.size() == b.size());
            for (std::size_t i = 0; i < a.size() && i < b.size(); ++i) {
                CHECK(a[i].rule_id == b[i].rule_id);
                CHECK(a[i].column == b[i].column);
            }
        }
    }
}

static void test_prefilter_pass() {
    for (const ironhook::Rule& r : ironhook::builtin_rules()) {
        CHECK(!r.anchors.empty());
        CHECK(!ironhook::prefilter_pass(r, "int x = 1;", "int x = 1;"));
    }
    const ironhook::Rule& generic = ironhook::builtin_rules().back();
    CHECK(ironhook::prefilter_pass(generic, "API_KEY=1", "api_key=1"));
    const ironhook::Rule& aws = ironhook::builtin_rules().front();
    CHECK(ironhook::prefilter_pass(aws, aws_key(), "irrelevant"));
}

static void test_json_escape() {
    CHECK(ironhook::json_escape("plain") == "plain");
    CHECK(ironhook::json_escape("a\"b\\c") == "a\\\"b\\\\c");
    CHECK(ironhook::json_escape("t\tn\n") == "t\\tn\\n");
    CHECK(ironhook::json_escape(std::string("\x01", 1)) == "\\u0001");
}

static std::string run_capture(const std::string& cmd, int& status) {
    std::string out;
    FILE* p = popen(cmd.c_str(), "r");
    if (!p) { status = -1; return out; }
    char buf[4096];
    std::size_t n;
    while ((n = fread(buf, 1, sizeof buf, p)) > 0) out.append(buf, n);
    status = pclose(p);
    return out;
}

static void test_cli_json_output() {
    const fs::path dir = fs::temp_directory_path() / ("ironhook-json-" + std::to_string(std::rand()));
    fs::remove_all(dir);
    write_file(dir / "a \"q\".env", "aws = " + aws_key() + "\n");
    write_file(dir / "clean.txt", "nothing here\n");
    const std::string exe = IRONHOOK_EXE;
    int status = 0;
    std::string out = run_capture("'" + exe + "' scan --format json '" + dir.string() + "' 2>/dev/null", status);
    CHECK(WEXITSTATUS(status) == 1);
    CHECK(out.find("{\"findings\":[") == 0);
    CHECK(out.find("\"rule\":\"aws-access-key-id\"") != std::string::npos);
    CHECK(out.find("a \\\"q\\\".env") != std::string::npos);
    CHECK(out.find("\"line\":1,\"column\":7") != std::string::npos);
    CHECK(out.find("\"files_scanned\":2") != std::string::npos);
    CHECK(out.find(aws_key()) == std::string::npos);  // never the full secret

    out = run_capture("'" + exe + "' scan --format=json '" + (dir / "clean.txt").string() + "' 2>/dev/null", status);
    CHECK(WEXITSTATUS(status) == 0);
    CHECK(out.find("{\"findings\":[],") == 0);

    run_capture("'" + exe + "' scan --format xml . 2>/dev/null", status);
    CHECK(WEXITSTATUS(status) == 2);
    fs::remove_all(dir);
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
        {"staged_scans_index_not_worktree", test_staged_scans_index_not_worktree},
        {"staged_skips_binary_and_deleted", test_staged_skips_binary_and_deleted},
        {"staged_outside_repo_is_error", test_staged_outside_repo_is_error},
        {"install_hook", test_install_hook},
        {"shell_quote", test_shell_quote},
        {"prefilter_gives_same_findings", test_prefilter_gives_same_findings},
        {"prefilter_pass", test_prefilter_pass},
        {"json_escape", test_json_escape},
        {"cli_json_output", test_cli_json_output},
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
