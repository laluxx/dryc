#pragma once

#include "dryc/model.hpp"
#include "dryc/state.hpp"
#include "dryc/verify.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace dryc {

struct MissionFileState {
    std::filesystem::path path;
    std::string fingerprint;
};

struct MissionContract {
    std::string schema{"dryc.mission.v2"};
    std::string mission_id;
    std::string created_utc;
    std::filesystem::path root;
    std::size_t target_id{};
    std::string target_fingerprint;
    std::string target_correspondence_key;
    std::string target_kind;
    std::string target_concept;
    std::size_t target_occurrences{};
    std::size_t target_removable_lines{};
    std::vector<CloneLocation> target_locations;
    std::vector<std::string> target_semantic_roles;
    RunSnapshot start;
    std::string baseline_run_id;
    std::size_t baseline_generation{};
    std::vector<std::filesystem::path> allowed_files;
    std::vector<std::filesystem::path> suggested_files;
    std::vector<MissionFileState> project_manifest;
    std::vector<MissionFileState> protected_files;
    std::vector<std::string> verified_finding_keys;
};

enum class MissionTargetState {
    absent,
    reduced,
    unchanged,
    grew,
};

struct MissionCheck {
    bool has_mission{};
    bool analysis_compatible{true};
    bool baseline_unchanged{true};
    bool scope_ok{true};
    bool protected_state_ok{true};
    bool no_new_verified_findings{true};
    bool source_non_growing{true};
    bool clone_pressure_non_growing{true};
    bool target_improved{};
    MissionTargetState target_state{MissionTargetState::unchanged};
    std::size_t target_current_removable_lines{};
    RunSnapshot current;
    RunDelta delta;
    std::vector<std::filesystem::path> changed_files;
    std::vector<std::filesystem::path> out_of_scope_files;
    std::vector<std::filesystem::path> protected_changed_files;
    std::vector<std::string> new_verified_findings;
    std::vector<std::string> violations;
    std::string next_action;

    [[nodiscard]] bool passed() const {
        return has_mission && analysis_compatible && baseline_unchanged && scope_ok &&
               protected_state_ok && no_new_verified_findings && source_non_growing &&
               clone_pressure_non_growing && target_improved;
    }
};

struct MissionGateResult {
    MissionContract mission;
    MissionCheck check;
    VerificationRun verification;
    bool passed{};
    std::string evidence_id;
};

[[nodiscard]] MissionContract create_mission(const ScanReport &report,
                                             const CloneCluster &target);
void save_mission(const MissionContract &mission);
[[nodiscard]] std::optional<MissionContract> load_active_mission(
    const std::filesystem::path &root);
[[nodiscard]] MissionCheck check_mission(const MissionContract &mission,
                                         const ScanReport &report);
[[nodiscard]] MissionGateResult gate_mission(const MissionContract &mission,
                                             const ScanReport &report,
                                             const VerificationConfig &config);
void save_mission_gate_evidence(const MissionGateResult &result);
void accept_mission(const MissionContract &mission);
void abort_mission(const MissionContract &mission, std::string_view reason = {});

[[nodiscard]] std::string mission_json(const MissionContract &mission);
[[nodiscard]] std::string mission_check_json(const MissionContract &mission,
                                             const MissionCheck &check);
[[nodiscard]] std::string mission_gate_json(const MissionGateResult &result);
[[nodiscard]] const char *mission_target_state_name(MissionTargetState state);

} // namespace dryc
