#pragma once

#include "dryc/model.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace dryc {

enum class BaselineState {
    new_result,
    unchanged,
    updated,
    absent,
};

struct RunSnapshot {
    std::string schema{"dryc.run.v5"};
    std::string run_id;
    std::string created_utc;
    std::filesystem::path root;
    std::string backend;
    std::string source_tree_fingerprint;
    std::string analysis_fingerprint;
    std::string compilation_database_fingerprint;
    std::string toolchain_identity;
    std::size_t files{};
    std::size_t lines{};
    std::size_t bytes{};
    std::size_t clusters{};
    std::size_t duplicate_surface_lines{};
    std::size_t candidate_removable_lines{};
    std::size_t canonical_components_reused{};
    std::size_t canonical_components_rebuilt{};
    std::size_t canonical_contributions_reused{};
    std::size_t canonical_contributions_rebuilt{};
    std::size_t canonical_findings_reused{};
    std::size_t canonical_findings_rebuilt{};
    std::size_t canonical_support_invalidations{};
    std::string canonical_transaction_fingerprint;
    std::vector<std::string> candidate_fingerprints;
    std::vector<std::string> candidate_correspondence_keys;
};

struct RunDelta {
    bool available{};
    std::string against_run_id;
    long long lines{};
    long long bytes{};
    long long clusters{};
    long long duplicate_surface_lines{};
    long long candidate_removable_lines{};
    std::size_t new_candidates{};
    std::size_t unchanged_candidates{};
    std::size_t updated_candidates{};
    std::size_t absent_candidates{};
    bool analysis_compatible{true};

    [[nodiscard]] bool code_grew() const { return lines > 0; }
    [[nodiscard]] bool duplication_grew() const { return duplicate_surface_lines > 0; }
    [[nodiscard]] bool regressed() const { return code_grew() || duplication_grew(); }
};

struct RunHistory {
    std::vector<RunSnapshot> runs;
};

struct GuardPolicy {
    bool strict{};
    long long max_line_growth{};
    long long max_duplicate_growth{};
};

struct GuardResult {
    bool has_reference{};
    bool passed{true};
    bool used_baseline{};
    bool baseline_integrity_ok{true};
    RunSnapshot reference;
    RunSnapshot current;
    RunDelta delta;
    std::vector<std::string> violations;
};

[[nodiscard]] std::filesystem::path state_directory(const std::filesystem::path &root);
[[nodiscard]] RunSnapshot snapshot_from_report(const ScanReport &report);
[[nodiscard]] RunDelta compare_runs(const RunSnapshot &current, const RunSnapshot &previous);
[[nodiscard]] std::optional<RunSnapshot> load_latest_run(const std::filesystem::path &root);
[[nodiscard]] std::optional<RunSnapshot> load_baseline(const std::filesystem::path &root);
[[nodiscard]] RunHistory load_history(const std::filesystem::path &root, std::size_t limit = 12);
void record_run(const RunSnapshot &snapshot);
void save_baseline(const RunSnapshot &snapshot);
[[nodiscard]] std::size_t baseline_generation(const std::filesystem::path &root);
[[nodiscard]] GuardResult evaluate_guard(const RunSnapshot &current,
                                         const std::filesystem::path &root,
                                         const GuardPolicy &policy = {});
[[nodiscard]] std::string snapshot_json(const RunSnapshot &snapshot);
[[nodiscard]] std::string delta_json(const RunDelta &delta);
[[nodiscard]] std::string guard_json(const GuardResult &result);
[[nodiscard]] const char *baseline_state_name(BaselineState state);

} // namespace dryc
