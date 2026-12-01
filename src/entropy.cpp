#include "ironhook/entropy.hpp"

#include <array>
#include <cmath>
#include <cstddef>

namespace ironhook {

double shannon_entropy(const std::string& s) {
    if (s.empty()) return 0.0;

    std::array<std::size_t, 256> counts{};
    for (unsigned char c : s) ++counts[c];

    const double n = static_cast<double>(s.size());
    double h = 0.0;
    for (std::size_t c : counts) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) / n;
        h -= p * std::log2(p);
    }
    return h;
}

}  // namespace ironhook
