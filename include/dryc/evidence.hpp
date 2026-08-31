#pragma once

#include <string>
#include <vector>

namespace dryc {

enum class VerificationLevel {
    observed,
    build_verified,
    test_verified,
    structural_verified,
    certified_rewrite,
};

struct EvidenceCheck {
    std::string name;
    bool passed{};
    std::string detail;
};

struct EvidenceBundle {
    VerificationLevel level{VerificationLevel::observed};
    std::vector<EvidenceCheck> checks;
};

[[nodiscard]] const char *verification_level_name(VerificationLevel level);

} // namespace dryc
