#pragma once

#include "dryc/model.hpp"
#include "dryc/state.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace dryc {


struct ProjectMemoryStatus {
    std::filesystem::path root;
    std::size_t token_shards{};
    std::size_t token_cache_bytes{};
    std::size_t anchor_shards{};
    std::size_t anchor_cache_bytes{};
    bool retrieval_generation_available{};
    std::size_t retrieval_generation_bytes{};
    std::size_t graph_generations{};
    std::size_t project_transactions{};
    std::size_t canonical_generations{};
    std::size_t intelligence_manifests{};
    std::string current_transaction_id;
    std::size_t window_shards{};
    std::size_t window_cache_bytes{};
    std::size_t semantic_shards{};
    std::size_t semantic_cache_bytes{};
    std::size_t mission_contracts{};
    bool project_graph_available{};
    bool project_graph_fresh{};
    std::size_t project_graph_bytes{};
    std::string active_mission_id;
    std::size_t finding_journals{};
    std::size_t evidence_files{};
    std::size_t run_files{};
    std::string latest_run_id;
    std::string baseline_run_id;
    std::size_t baseline_generation{};
};

[[nodiscard]] ProjectMemoryStatus inspect_project_memory(
    const std::filesystem::path &root);
[[nodiscard]] std::string project_memory_json(const ProjectMemoryStatus &status);

struct FindingHistoryEntry {
    std::string run_id;
    std::string created_utc;
    std::string state;
    std::string fingerprint;
    std::string kind;
    double confidence{};
    std::size_t occurrences{};
    std::size_t estimated_removable_lines{};
};

void record_finding_observations(
    const ScanReport &report,
    const RunSnapshot &snapshot,
    const std::optional<RunSnapshot> &previous = std::nullopt);

[[nodiscard]] std::vector<FindingHistoryEntry> load_finding_history(
    const std::filesystem::path &root,
    const std::string &correspondence_key,
    std::size_t limit = 24);

[[nodiscard]] std::string finding_history_json(
    const CloneCluster &finding,
    const std::vector<FindingHistoryEntry> &history);

} // namespace dryc
