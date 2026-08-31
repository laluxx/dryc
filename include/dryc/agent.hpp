#pragma once

#include "dryc/model.hpp"
#include "dryc/state.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace dryc {

struct AgentBrief {
    std::string schema{"dryc.agent-brief.v6"};
    std::filesystem::path root;
    CloneCluster target;
    bool regression_active{};
    RunDelta regression;
    std::string accepted_baseline_run_id;
    std::string source_tree_fingerprint;
    std::string analysis_fingerprint;
    AnalysisSettings analysis_settings;
    std::vector<std::filesystem::path> allowed_files;
    std::vector<std::string> rules;
    std::vector<std::string> steps;
    std::vector<std::string> stop_conditions;
};

[[nodiscard]] AgentBrief make_agent_brief(const ScanReport &report,
                                          const CloneCluster &target,
                                          const RunDelta &delta = {});
[[nodiscard]] std::string agent_brief_json(const AgentBrief &brief);

} // namespace dryc
