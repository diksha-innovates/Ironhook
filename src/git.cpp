#include "ironhook/git.hpp"

#include <sys/stat.h>
#include <sys/wait.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <vector>

namespace fs = std::filesystem;

namespace ironhook {

namespace {

constexpr const char* kHookMarker = "# installed by ironhook";

// Runs a shell command, captures stdout (binary-safe). Returns the exit status,
// or -1 if the process could not be started.
int run(const std::string& cmd, std::string& out) {
    out.clear();
    FILE* p = popen(cmd.c_str(), "r");
    if (!p) return -1;
    char buf[8192];
    std::size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, p)) > 0) out.append(buf, n);
    const int status = pclose(p);
    if (status == -1) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

std::string git(const fs::path& repo) { return "git -C " + shell_quote(repo.string()) + " "; }

bool looks_binary(const std::string& data) {
    const std::size_t n = data.size() < 8000 ? data.size() : 8000;
    return data.find('\0') < n;
}

}  // namespace

std::string shell_quote(const std::string& s) {
    std::string q = "'";
    for (char c : s) {
        if (c == '\'') q += "'\\''";
        else q += c;
    }
    return q + "'";
}

ScanReport scan_staged(const fs::path& repo, const ScanOptions& opts) {
    ScanReport report;
    std::string out;
    // -z: NUL-separated, no path quoting. ACMR: deleted files have nothing to scan.
    if (run(git(repo) + "diff --cached --name-only -z --diff-filter=ACMR 2>/dev/null", out) != 0) {
        report.errors.push_back("not a git repository (or git failed): " + repo.string());
        return report;
    }

    std::vector<std::string> paths;
    std::size_t start = 0;
    while (start < out.size()) {
        std::size_t end = out.find('\0', start);
        if (end == std::string::npos) end = out.size();
        if (end > start) paths.push_back(out.substr(start, end - start));
        start = end + 1;
    }

    for (const std::string& path : paths) {
        std::string size_str;
        const std::string obj = shell_quote(":" + path);
        if (run(git(repo) + "cat-file -s " + obj + " 2>/dev/null", size_str) != 0) {
            // e.g. a submodule (gitlink) entry has no blob in the index
            ++report.files_skipped;
            continue;
        }
        if (std::strtoull(size_str.c_str(), nullptr, 10) > opts.max_file_bytes) {
            ++report.files_skipped;
            continue;
        }
        std::string data;
        if (run(git(repo) + "cat-file blob " + obj + " 2>/dev/null", data) != 0 ||
            looks_binary(data)) {
            ++report.files_skipped;
            continue;
        }
        ++report.files_scanned;
        report.bytes_scanned += data.size();
        auto found = scan_text(path, data, opts);
        report.findings.insert(report.findings.end(), std::make_move_iterator(found.begin()),
                               std::make_move_iterator(found.end()));
    }
    return report;
}

HookResult install_hook(const fs::path& repo, const std::string& exe, bool force) {
    std::string out;
    // --git-path respects worktrees and core.hooksPath.
    if (run(git(repo) + "rev-parse --git-path hooks 2>/dev/null", out) != 0) {
        return {false, "not a git repository: " + repo.string()};
    }
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) out.pop_back();
    fs::path hooks(out);
    if (hooks.is_relative()) hooks = repo / hooks;
    const fs::path hook = hooks / "pre-commit";

    std::error_code ec;
    if (fs::exists(hook, ec)) {
        std::ifstream in(hook);
        std::stringstream buf;
        buf << in.rdbuf();
        if (buf.str().find(kHookMarker) == std::string::npos && !force) {
            return {false, "a pre-commit hook already exists at " + hook.string() +
                               " (use --force to replace it)"};
        }
    }

    fs::create_directories(hooks, ec);
    {
        std::ofstream f(hook, std::ios::trunc);
        if (!f) return {false, "cannot write " + hook.string()};
        f << "#!/bin/sh\n"
          << kHookMarker << "\n"
          << "# Blocks the commit if staged content contains secrets.\n"
          << "# Bypass once with: git commit --no-verify\n"
          << "exec " << shell_quote(exe) << " scan --staged\n";
        if (!f) return {false, "cannot write " + hook.string()};
    }
    if (chmod(hook.c_str(), 0755) != 0) return {false, "cannot chmod " + hook.string()};
    return {true, hook.string()};
}

}  // namespace ironhook
