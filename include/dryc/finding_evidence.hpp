#pragma once

#include "dryc/inspect.hpp"
#include "dryc/model.hpp"
#include "dryc/state.hpp"

#include <optional>
#include <string>

namespace dryc {

[[nodiscard]] std::string finding_evidence_json(
    const ScanReport &report,
    const FindingInspection &inspection,
    const std::optional<RunSnapshot> &baseline = std::nullopt);

} // namespace dryc
