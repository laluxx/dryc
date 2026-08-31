#pragma once

#include "dryc/analyzer.hpp"
#include "dryc/model.hpp"
#include "dryc/inspect.hpp"
#include "dryc/intelligence.hpp"
#include "dryc/impact.hpp"
#include "dryc/graph.hpp"
#include "dryc/incremental.hpp"
#include "dryc/query.hpp"
#include "dryc/mission.hpp"
#include "dryc/state.hpp"
#include "dryc/agent.hpp"
#include "dryc/verify.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace dryc {

struct TerminalOptions {
    bool color{true};
    bool animate{true};
    bool unicode{true};
    bool hyperlinks{true};
    std::optional<std::size_t> width_override;
};

class Terminal {
public:
    explicit Terminal(TerminalOptions options = {});
    ~Terminal();

    [[nodiscard]] bool interactive() const;
    [[nodiscard]] std::size_t width() const;

    void begin_scan(const std::filesystem::path &root);
    void progress(ScanPhase phase,
                  std::size_t current,
                  std::size_t total,
                  std::string_view detail);
    void finish_scan(const ScanReport &report,
                     const RunDelta &delta = {},
                     const RunHistory &history = {});
    void show_cluster(const CloneCluster &cluster) const;
    void show_inspection(const FindingInspection &inspection) const;
    void show_finding_history(const CloneCluster &finding,
                              const std::vector<FindingHistoryEntry> &history) const;
    void show_project_memory(const ProjectMemoryStatus &status) const;
    void show_project_graph(const ProjectGraphStatus &status) const;
    void show_incremental_plan(const IncrementalPlan &plan, std::size_t limit = 50) const;
    void show_graph_query(const GraphQueryResult &result) const;
    void show_dependencies(const ScanReport &report,
                           bool include_system = false,
                           std::size_t max_per_translation_unit = 30) const;
    void show_impact(const ImpactReport &impact) const;
    void show_doctor() const;
    void show_guard(const GuardResult &result) const;
    void show_baseline(const RunSnapshot &snapshot) const;
    void show_agent_brief(const AgentBrief &brief) const;
    void show_verification_config(const VerificationConfig &config, bool created) const;
    void show_verification(const VerificationRun &run) const;
    void show_gate(const GateResult &result) const;
    void show_mission_started(const MissionContract &mission) const;
    void show_mission_check(const MissionContract &mission, const MissionCheck &check) const;
    void show_mission_gate(const MissionGateResult &result) const;

private:
    struct PhaseState {
        std::size_t current{};
        std::size_t total{};
        std::string detail;
        bool touched{};
    };

    TerminalOptions options_;
    bool interactive_{};
    std::size_t width_{80};
    std::array<PhaseState, 6> phases_{};
    std::filesystem::path root_;
    std::size_t spinner_tick_{};
    std::chrono::steady_clock::time_point last_draw_{};
    std::size_t live_lines_{};
    bool cursor_hidden_{};

    [[nodiscard]] std::string paint(std::string_view text,
                                    int r, int g, int b,
                                    bool bold = false,
                                    bool dim = false) const;
    [[nodiscard]] std::string muted(std::string_view text) const;
    [[nodiscard]] std::string faint(std::string_view text) const;
    [[nodiscard]] std::string success(std::string_view text) const;
    [[nodiscard]] std::string accent(std::string_view text) const;
    [[nodiscard]] std::string cyan(std::string_view text) const;
    [[nodiscard]] std::string amber(std::string_view text) const;
    [[nodiscard]] std::string danger(std::string_view text) const;
    [[nodiscard]] std::string progress_bar(double fraction, std::size_t cells) const;
    [[nodiscard]] std::string compression_bar(double fraction, std::size_t cells) const;
    [[nodiscard]] std::string location_link(const CloneLocation &location,
                                            std::string_view label) const;

    void hide_cursor();
    void show_cursor();
    void erase_live_scene();
    void render_live_scene();
    void render_source_map(const ScanReport &report) const;
    void render_cluster_row(const CloneCluster &cluster, std::size_t rank) const;
    void render_trajectory(const RunHistory &history, const RunDelta &delta) const;
};

[[nodiscard]] TerminalOptions detect_terminal_options();

} // namespace dryc
