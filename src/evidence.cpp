#include "dryc/evidence.hpp"

namespace dryc {

const char *verification_level_name(VerificationLevel level) {
    switch (level) {
        case VerificationLevel::observed: return "V0 observed";
        case VerificationLevel::build_verified: return "V1 build";
        case VerificationLevel::test_verified: return "V2 tests";
        case VerificationLevel::structural_verified: return "V3 structural";
        case VerificationLevel::certified_rewrite: return "V4 certified";
    }
    return "unknown";
}

} // namespace dryc
