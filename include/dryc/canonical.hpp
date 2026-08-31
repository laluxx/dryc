#pragma once

#include "dryc/model.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace dryc {

struct CanonicalReplaySnapshot {
    std::string generation;
    std::string transaction_fingerprint;
    std::vector<CloneCluster> contributions;
    std::vector<CloneCluster> findings;
    std::vector<DetectorContributionSupport> support_records;
};

struct CanonicalMaintenanceStats {
    std::size_t contributions{};
    std::size_t components{};
    std::size_t components_reused{};
    std::size_t components_rebuilt{};
    std::size_t contributions_reused{};
    std::size_t contributions_rebuilt{};
    std::size_t findings_reused{};
    std::size_t findings_rebuilt{};
    std::size_t support_invalidations{};
    bool snapshot_loaded{};
    bool snapshot_written{};
    std::string transaction_fingerprint;
    std::string generation;
    std::vector<DetectorContributionSupport> support_records;
};

// Incrementally maintains canonical findings from persisted per-finding support.
// The cache is disposable acceleration state; the independent full-fusion oracle
// remains the source of truth for validating this optimization.
[[nodiscard]] std::vector<CloneCluster> canonicalize_findings(
    std::vector<CloneCluster> contributions,
    const std::filesystem::path &cache_directory,
    CanonicalMaintenanceStats &stats);

[[nodiscard]] std::vector<CloneCluster> canonicalize_findings_reference(
    std::vector<CloneCluster> contributions,
    CanonicalMaintenanceStats &stats);

// Loads the currently committed canonical generation only when it contains the
// Cycle-17 raw detector-contribution journal and passes its checksum.  Older
// Cycle-16 snapshots remain readable for canonical maintenance but are not
// trusted for detector replay because their raw contributions were not stored.
[[nodiscard]] std::optional<CanonicalReplaySnapshot> load_current_canonical_replay(
    const std::filesystem::path &root);
[[nodiscard]] bool validate_canonical_generation(const std::filesystem::path &path);

} // namespace dryc
