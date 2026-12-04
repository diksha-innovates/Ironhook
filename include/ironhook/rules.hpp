#pragma once

#include <cstddef>
#include <regex>
#include <string>
#include <vector>

namespace ironhook {

enum class Severity { Low, Medium, High };

const char* to_string(Severity s);

struct Rule {
    std::string id;           // stable identifier, e.g. "aws-access-key-id"
    std::string description;  // one line, shown by `ironhook rules`
    std::regex pattern;
    std::size_t secret_group;  // capture group that holds the secret (0 = whole match)
    Severity severity;
    double min_entropy;  // 0 = no entropy requirement
    bool redact;         // false when the match is a label, not a secret (private key header)
    // Literal prefilter: the regex only runs on a line containing at least one
    // of these substrings. Empty = always run. Matched case-insensitively when
    // anchors_icase is set (anchors must then be lowercase).
    std::vector<std::string> anchors;
    bool anchors_icase = false;
};

// True when `line` (and `lower`, its ASCII-lowercased copy) passes the rule's
// literal prefilter.
bool prefilter_pass(const Rule& rule, const std::string& line, const std::string& lower);

// Built-in rules. Specific token formats come first and the generic
// "name = value" rule comes last, so the scanner can drop the generic hit
// when a specific rule already claimed the same span.
const std::vector<Rule>& builtin_rules();

}  // namespace ironhook
