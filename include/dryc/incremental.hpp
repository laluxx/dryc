#pragma once

#include "dryc/graph.hpp"

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace dryc {

enum class SourceChangeKind { added, modified, removed };

struct SourceChange {
    SourceChangeKind kind{SourceChangeKind::modified};
    std::filesystem::path path;
    std::string before_fingerprint;
    std::string after_fingerprint;
};

struct IncrementalPlan {
    std::string schema{"dryc.incremental-plan.v6"};
    std::filesystem::path root;
    bool graph_available{};
    bool graph_was_fresh{};
    std::size_t call_depth{1};
    std::size_t total_translation_units{};
    std::size_t total_symbols{};
    std::size_t total_findings{};
    std::size_t total_call_edges{};
    std::size_t total_detector_support{};
    DetectorExecutionRecord last_execution;
    std::vector<SourceChange> source_changes;
    std::vector<std::filesystem::path> affected_translation_units;
    std::vector<std::string> affected_symbols;
    std::vector<std::size_t> affected_findings;
    std::vector<std::size_t> reusable_findings;
    std::vector<std::string> affected_detector_support;
    std::size_t affected_call_edges{};
    std::vector<std::string> conservative_reasons;

    [[nodiscard]] bool clean() const { return graph_available && source_changes.empty(); }
};

[[nodiscard]] IncrementalPlan build_incremental_plan(
    const std::filesystem::path &root,
    const ProjectGraph &graph,
    std::size_t call_depth = 1);
[[nodiscard]] IncrementalPlan inspect_incremental_plan(
    const std::filesystem::path &root,
    std::size_t call_depth = 1);
[[nodiscard]] std::string incremental_plan_json(const IncrementalPlan &plan);
[[nodiscard]] const char *source_change_kind_name(SourceChangeKind kind);

} // namespace dryc
