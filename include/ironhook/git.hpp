#pragma once

#include <filesystem>
#include <string>

#include "ironhook/scanner.hpp"

namespace ironhook {

// Scans the staged (index) version of every added, copied, modified or renamed
// file in the git repository at `repo`. Content is read from the index with
// `git cat-file`, so unstaged edits in the working tree are ignored.
ScanReport scan_staged(const std::filesystem::path& repo, const ScanOptions& opts = {});

struct HookResult {
    bool ok = false;
    std::string message;  // path written on success, reason on failure
};

// Writes <hooks dir>/pre-commit that runs `<exe> scan --staged`. Refuses to
// replace an existing hook not written by Ironhook unless `force` is set.
HookResult install_hook(const std::filesystem::path& repo, const std::string& exe, bool force);

// Wraps `s` in single quotes for /bin/sh.
std::string shell_quote(const std::string& s);

}  // namespace ironhook
