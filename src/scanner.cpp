#include "ironhook/scanner.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>
#include <utility>

#include "ironhook/entropy.hpp"

namespace fs = std::filesystem;

namespace ironhook {

namespace {

constexpr std::size_t kMaxLineLength = 10000;  // std::regex recursion guard
constexpr const char* kAllowMarker = "ironhook:allow";

bool looks_binary(const std::string& data) {
    const std::size_t n = std::min<std::size_t>(data.size(), 8000);
    return n > 0 && std::memchr(data.data(), 0, n) != nullptr;
}

bool is_placeholder(const std::string& value) {
    std::string lower;
    lower.reserve(value.size());
    for (unsigned char c : value) lower.push_back(static_cast<char>(std::tolower(c)));

    static const char* const kMarkers[] = {"example", "changeme", "change_me", "your",
                                           "xxxx",    "placeholder", "dummy", "sample",
                                           "redacted", "todo",    "<",     "${",
                                           "{{"};
    for (const char* m : kMarkers) {
        if (lower.find(m) != std::string::npos) return true;
    }
    return false;
}

bool skip_dir(const std::string& name) {
    static const std::set<std::string> kSkip = {".git",  "build",       "node_modules",
                                                ".venv", "venv",        "__pycache__",
                                                ".idea", ".vscode",     "dist"};
    return kSkip.count(name) != 0;
}

bool overlaps(const std::vector<std::pair<std::size_t, std::size_t>>& claimed, std::size_t begin,
              std::size_t end) {
    for (const auto& span : claimed) {
        if (begin < span.second && span.first < end) return true;
    }
    return false;
}

}  // namespace

std::string redact(const std::string& secret) {
    if (secret.size() <= 8) return "****";
    return secret.substr(0, 4) + "**** (len=" + std::to_string(secret.size()) + ")";
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static const char* hex = "0123456789abcdef";
                    out += "\\u00";
                    out += hex[c >> 4];
                    out += hex[c & 0xf];
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

std::vector<Finding> scan_text(const std::string& name, const std::string& text,
                               const ScanOptions& opts) {
    std::vector<Finding> out;
    std::istringstream in(text);
    std::string line;
    std::size_t line_no = 0;

    while (std::getline(in, line)) {
        ++line_no;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.find(kAllowMarker) != std::string::npos) continue;
        if (line.size() > kMaxLineLength) line.resize(kMaxLineLength);

        std::vector<std::pair<std::size_t, std::size_t>> claimed;  // [begin, end) on this line
        std::string lower(line);
        for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

        for (const Rule& rule : builtin_rules()) {
            if (opts.use_prefilter && !prefilter_pass(rule, line, lower)) continue;
            for (std::sregex_iterator it(line.begin(), line.end(), rule.pattern), end; it != end;
                 ++it) {
                const std::smatch& m = *it;
                const std::string secret = m[rule.secret_group].str();
                if (secret.empty()) continue;

                const std::size_t begin = static_cast<std::size_t>(m.position(rule.secret_group));
                const std::size_t finish = begin + secret.size();

                if (overlaps(claimed, begin, finish)) continue;
                if (is_placeholder(secret)) continue;
                if (opts.use_entropy_filter && rule.min_entropy > 0.0 &&
                    shannon_entropy(secret) < rule.min_entropy) {
                    continue;
                }

                claimed.emplace_back(begin, finish);
                Finding f;
                f.rule_id = rule.id;
                f.file = name;
                f.line = line_no;
                f.column = begin + 1;
                f.match = rule.redact ? redact(secret) : secret;
                f.severity = rule.severity;
                out.push_back(std::move(f));
            }
        }
    }
    return out;
}

namespace {

void scan_one(const fs::path& path, const ScanOptions& opts, ScanReport& report) {
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    if (ec || size > opts.max_file_bytes) {
        ++report.files_skipped;
        return;
    }

    std::ifstream f(path, std::ios::binary);
    if (!f) {
        ++report.files_skipped;
        return;
    }
    std::ostringstream buf;
    buf << f.rdbuf();
    const std::string data = buf.str();

    if (looks_binary(data)) {
        ++report.files_skipped;
        return;
    }

    ++report.files_scanned;
    report.bytes_scanned += data.size();
    auto found = scan_text(path.generic_string(), data, opts);
    report.findings.insert(report.findings.end(), std::make_move_iterator(found.begin()),
                           std::make_move_iterator(found.end()));
}

}  // namespace

ScanReport scan_path(const fs::path& root, const ScanOptions& opts) {
    ScanReport report;
    std::vector<fs::path> files;
    std::error_code ec;

    if (fs::is_regular_file(root, ec)) {
        files.push_back(root);
    } else if (fs::is_directory(root, ec)) {
        fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied,
                                            ec);
        const fs::recursive_directory_iterator end;
        for (; !ec && it != end; it.increment(ec)) {
            std::error_code type_ec;
            if (it->is_directory(type_ec)) {
                if (skip_dir(it->path().filename().string())) it.disable_recursion_pending();
                continue;
            }
            if (it->is_regular_file(type_ec)) files.push_back(it->path());
        }
    } else {
        report.errors.push_back("not found: " + root.generic_string());
        return report;
    }

    std::sort(files.begin(), files.end());
    for (const fs::path& p : files) scan_one(p, opts, report);

    std::sort(report.findings.begin(), report.findings.end(),
              [](const Finding& a, const Finding& b) {
                  if (a.file != b.file) return a.file < b.file;
                  if (a.line != b.line) return a.line < b.line;
                  return a.column < b.column;
              });
    return report;
}

}  // namespace ironhook
