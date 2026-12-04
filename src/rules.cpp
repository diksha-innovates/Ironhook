#include "ironhook/rules.hpp"

#include <utility>

namespace ironhook {

const char* to_string(Severity s) {
    switch (s) {
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
    }
    return "?";
}

namespace {

Rule make(const char* id, const char* description, const char* pattern, std::size_t group,
          std::vector<std::string> anchors, Severity severity, double min_entropy = 0.0,
          bool redact = true, bool icase = false) {
    std::regex::flag_type flags = std::regex::ECMAScript | std::regex::optimize;
    if (icase) flags |= std::regex::icase;
    return Rule{id,     description, std::regex(pattern, flags), group, severity, min_entropy,
                redact, std::move(anchors), icase};
}

std::vector<Rule> build() {
    std::vector<Rule> r;

    r.push_back(make("aws-access-key-id", "AWS access key ID (long-lived or temporary)",
                     R"re(\b((?:AKIA|ASIA)[0-9A-Z]{16})\b)re", 1, {"AKIA", "ASIA"}, Severity::High));

    r.push_back(make("github-token", "GitHub personal/OAuth/app token",
                     R"re(\b(gh[pousr]_[A-Za-z0-9]{36,255})\b)re", 1, {"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}, Severity::High));

    r.push_back(make("github-fine-grained-token", "GitHub fine-grained personal access token",
                     R"re(\b(github_pat_[A-Za-z0-9_]{22,255})\b)re", 1, {"github_pat_"}, Severity::High));

    r.push_back(make("slack-token", "Slack API token",
                     R"re(\b(xox[abprs]-[A-Za-z0-9-]{10,48})\b)re", 1, {"xox"}, Severity::High));

    r.push_back(make("google-api-key", "Google API key",
                     R"re(\b(AIza[0-9A-Za-z_\-]{35})\b)re", 1, {"AIza"}, Severity::Medium));

    r.push_back(make("stripe-live-key", "Stripe live secret or restricted key",
                     R"re(\b((?:sk|rk)_live_[0-9A-Za-z]{24,99})\b)re", 1, {"_live_"}, Severity::High));

    r.push_back(make("private-key-block", "PEM private key header",
                     R"re((-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----))re", 1, {"PRIVATE KEY-----"}, Severity::High,
                     0.0, /*redact=*/false));

    r.push_back(make("jwt", "JSON Web Token",
                     R"re(\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b)re",
                     1, {"eyJ"}, Severity::Medium));

    // Generic "name = value" rule. Last on purpose; needs entropy so that
    // password = "correct-horse" style placeholders do not drown real hits.
    r.push_back(make(
        "generic-secret-assignment", "Secret-like name assigned a high-entropy literal",
        R"re((?:api[_-]?key|secret|token|passw(?:or)?d|pwd|auth)[A-Za-z0-9_]*["']?\s*[:=]\s*["']([^"'\s]{12,})["'])re",
        1, {"key", "secret", "token", "pass", "pwd", "auth"}, Severity::Medium, /*min_entropy=*/3.5, /*redact=*/true, /*icase=*/true));

    return r;
}

}  // namespace

bool prefilter_pass(const Rule& rule, const std::string& line, const std::string& lower) {
    if (rule.anchors.empty()) return true;
    const std::string& hay = rule.anchors_icase ? lower : line;
    for (const std::string& a : rule.anchors) {
        if (hay.find(a) != std::string::npos) return true;
    }
    return false;
}

const std::vector<Rule>& builtin_rules() {
    static const std::vector<Rule> rules = build();
    return rules;
}

}  // namespace ironhook
