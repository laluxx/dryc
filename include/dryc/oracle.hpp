#pragma once

#include "dryc/model.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace dryc {

struct FindingGraphOracle {
    std::string schema{"dryc.incremental-oracle.v1"};
    bool equal{};
    std::size_t left_findings{};
    std::size_t right_findings{};
    std::vector<std::string> missing;
    std::vector<std::string> extra;
    std::vector<std::string> changed;
    std::string comparison_fingerprint;
};

[[nodiscard]] FindingGraphOracle compare_finding_graphs(const ScanReport &incremental,
                                                        const ScanReport &clean);
[[nodiscard]] std::string finding_graph_oracle_json(const FindingGraphOracle &result);
[[nodiscard]] std::string scan_oracle_json(const ScanReport &report);

} // namespace dryc
