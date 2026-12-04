#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

#include "ironhook/rules.hpp"

namespace ironhook {

struct Finding {
    std::string rule_id;
    std::string file;
    std::size_t line = 0;    // 1-based
    std::size_t column = 0;  // 1-based, start of the secret
    std::string match;       // already redacted, never the full secret
    Severity severity = Severity::Medium;
};

struct ScanOptions {
    bool use_entropy_filter = true;  // apply Rule::min_entropy
    std::size_t max_file_bytes = 1024 * 1024;
    bool use_prefilter = true;  // skip a rule's regex when none of its anchors is on the line
};

struct ScanReport {
    std::vector<Finding> findings;
    std::size_t files_scanned = 0;
    std::size_t files_skipped = 0;
    std::size_t bytes_scanned = 0;  // binary, too large, or unreadable
    std::vector<std::string> errors;
};

// Scans in-memory text. `name` is only used to label findings.
std::vector<Finding> scan_text(const std::string& name, const std::string& text,
                               const ScanOptions& opts = {});

// Scans a file, or a directory recursively (skips .git, build, node_modules, ...).
ScanReport scan_path(const std::filesystem::path& root, const ScanOptions& opts = {});

// JSON-escapes a string (quotes, backslash, control characters).
std::string json_escape(const std::string& s);

// "AKIA****" style output: first four characters plus the length.
std::string redact(const std::string& secret);

}  // namespace ironhook
