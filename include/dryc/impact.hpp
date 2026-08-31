#pragma once

#include "dryc/model.hpp"
#include "dryc/graph.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace dryc {

struct ImpactReport {
    std::filesystem::path target;
    bool dependency_graph_available{};
    AnalysisSettings analysis_settings;
    std::vector<std::filesystem::path> translation_units;
    std::vector<std::string> functions;
    std::vector<std::size_t> finding_ids;
    std::size_t call_edges{};
};

[[nodiscard]] ImpactReport analyze_impact(const ScanReport &report,
                                          const std::filesystem::path &target,
                                          std::size_t call_depth = 1);
[[nodiscard]] ImpactReport analyze_impact(const ProjectGraph &graph,
                                          const std::filesystem::path &target,
                                          std::size_t call_depth = 1);
[[nodiscard]] std::string impact_json(const ImpactReport &impact);

} // namespace dryc
