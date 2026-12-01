#pragma once

#include <string>

namespace ironhook {

// Shannon entropy of the byte distribution of `s`, in bits per byte.
// Empty or single-symbol strings return 0.0; random base64 is around 5-6.
double shannon_entropy(const std::string& s);

}  // namespace ironhook
