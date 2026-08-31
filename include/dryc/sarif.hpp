#pragma once

#include "dryc/model.hpp"
#include "dryc/state.hpp"

#include <optional>
#include <string>

namespace dryc {

[[nodiscard]] std::string sarif_json(
    const ScanReport &report,
    const std::optional<RunSnapshot> &baseline = std::nullopt);

} // namespace dryc
