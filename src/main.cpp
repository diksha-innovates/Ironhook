#include <iostream>
#include <string>
#include <vector>

#include <filesystem>

#include "ironhook/git.hpp"
#include "ironhook/rules.hpp"
#include "ironhook/scanner.hpp"

#ifndef IRONHOOK_VERSION
#define IRONHOOK_VERSION "0.0.0"
#endif

namespace {

void usage(std::ostream& os) {
    os << "ironhook " << IRONHOOK_VERSION << " - catch secrets before they are committed\n\n"
       << "usage:\n"
       << "  ironhook scan [path ...] [--no-entropy]   scan files or directories (default: .)\n"
       << "  ironhook scan --staged [--no-entropy]     scan what is staged in the git index\n"
       << "    --format text|json                      output format (default: text)\n"
       << "    --no-prefilter                          run every regex on every line (slower)\n"
       << "  ironhook install-hook [--force]           add a git pre-commit hook that runs scan --staged\n"
       << "  ironhook rules                            list built-in detection rules\n"
       << "  ironhook version\n\n"
       << "exit codes: 0 clean, 1 findings, 2 usage or I/O error\n"
       << "suppress one line with the comment marker  ironhook:allow\n";
}

int cmd_rules() {
    for (const auto& r : ironhook::builtin_rules()) {
        std::cout << r.id << "  [" << ironhook::to_string(r.severity) << "]  " << r.description
                  << "\n";
    }
    return 0;
}

int cmd_scan(const std::vector<std::string>& args) {
    ironhook::ScanOptions opts;
    std::vector<std::string> paths;
    bool staged = false;
    bool json = false;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a == "--format" || a.rfind("--format=", 0) == 0) {
            std::string v;
            if (a == "--format") {
                if (i + 1 >= args.size()) {
                    std::cerr << "ironhook: --format needs a value (text or json)\n";
                    return 2;
                }
                v = args[++i];
            } else {
                v = a.substr(9);
            }
            if (v == "json") {
                json = true;
            } else if (v != "text") {
                std::cerr << "ironhook: unknown format '" << v << "' (use text or json)\n";
                return 2;
            }
        } else if (a == "--no-prefilter") {
            opts.use_prefilter = false;
        } else if (a == "--staged") {
            staged = true;
        } else if (a == "--no-entropy") {
            opts.use_entropy_filter = false;
        } else if (!a.empty() && a[0] == '-') {
            std::cerr << "ironhook: unknown option " << a << "\n";
            return 2;
        } else {
            paths.push_back(a);
        }
    }
    if (staged && !paths.empty()) {
        std::cerr << "ironhook: --staged does not take paths\n";
        return 2;
    }
    if (paths.empty()) paths.push_back(".");

    std::size_t findings = 0, scanned = 0, skipped = 0, bytes = 0;
    bool had_error = false;
    if (json) std::cout << "{\"findings\":[";

    for (const std::string& p : paths) {
        const ironhook::ScanReport report =
            staged ? ironhook::scan_staged(p, opts) : ironhook::scan_path(p, opts);
        for (const std::string& e : report.errors) {
            std::cerr << "ironhook: " << e << "\n";
            had_error = true;
        }
        for (const ironhook::Finding& f : report.findings) {
            if (json) {
                using ironhook::json_escape;
                std::cout << (findings > 0 ? ",\n" : "\n") << "{\"rule\":\"" << json_escape(f.rule_id)
                          << "\",\"file\":\"" << json_escape(f.file) << "\",\"line\":" << f.line
                          << ",\"column\":" << f.column << ",\"severity\":\""
                          << ironhook::to_string(f.severity) << "\",\"match\":\""
                          << json_escape(f.match) << "\"}";
                ++findings;
                continue;
            }
            ++findings;
            std::cout << f.file << ":" << f.line << ":" << f.column << ": ["
                      << ironhook::to_string(f.severity) << "] " << f.rule_id << " " << f.match
                      << "\n";
        }
        bytes += report.bytes_scanned;
        scanned += report.files_scanned;
        skipped += report.files_skipped;
    }

    if (json) {
        std::cout << (findings > 0 ? "\n" : "") << "],\"files_scanned\":" << scanned
                  << ",\"files_skipped\":" << skipped << ",\"bytes_scanned\":" << bytes
                  << ",\"errors\":" << (had_error ? "true" : "false") << "}\n";
    }
    std::cerr << findings << " finding(s) in " << scanned << " file(s) scanned (" << skipped
              << " skipped, " << bytes << " bytes)\n";
    if (had_error) return 2;
    return findings > 0 ? 1 : 0;
}

int cmd_install_hook(const std::vector<std::string>& args, const char* argv0) {
    bool force = false;
    for (const std::string& a : args) {
        if (a == "--force") {
            force = true;
        } else {
            std::cerr << "ironhook: unknown option " << a << "\n";
            return 2;
        }
    }
    // Absolute path so the hook works no matter what PATH git runs it with.
    // A bare name (found via PATH) is kept as is.
    std::string exe = argv0;
    if (exe.find('/') != std::string::npos) {
        std::error_code ec;
        const auto abs = std::filesystem::absolute(exe, ec);
        if (!ec) exe = abs.lexically_normal().string();
    }
    const ironhook::HookResult r = ironhook::install_hook(".", exe, force);
    if (!r.ok) {
        std::cerr << "ironhook: " << r.message << "\n";
        return 2;
    }
    std::cout << "installed " << r.message << "\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    const std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty()) {
        usage(std::cerr);
        return 2;
    }

    const std::string& cmd = args[0];
    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        usage(std::cout);
        return 0;
    }
    if (cmd == "version" || cmd == "--version") {
        std::cout << "ironhook " << IRONHOOK_VERSION << "\n";
        return 0;
    }
    if (cmd == "rules") return cmd_rules();
    if (cmd == "install-hook")
        return cmd_install_hook(std::vector<std::string>(args.begin() + 1, args.end()), argv[0]);
    if (cmd == "scan") return cmd_scan(std::vector<std::string>(args.begin() + 1, args.end()));

    std::cerr << "ironhook: unknown command '" << cmd << "'\n";
    usage(std::cerr);
    return 2;
}
