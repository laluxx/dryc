#include "dryc/agent.hpp"
#include "dryc/analyzer.hpp"
#include "dryc/cli.hpp"
#include "dryc/config.hpp"
#include "dryc/graph.hpp"
#include "dryc/report.hpp"
#include "dryc/sarif.hpp"
#include "dryc/finding_evidence.hpp"
#include "dryc/inspect.hpp"
#include "dryc/impact.hpp"
#include "dryc/incremental.hpp"
#include "dryc/query.hpp"
#include "dryc/explorer.hpp"
#include "dryc/intelligence.hpp"
#include "dryc/mission.hpp"
#include "dryc/oracle.hpp"
#include "dryc/state.hpp"
#include "dryc/terminal.hpp"
#include "dryc/transaction_audit.hpp"
#include "dryc/verify.hpp"
#include "dryc/platform.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

const dryc::CloneCluster &target_cluster(const dryc::ScanReport &report, std::size_t id) {
    if (id == 0 || id > report.findings.size()) {
        throw std::runtime_error("finding id out of range");
    }
    return report.findings[id - 1];
}

std::string scan_state_json(const dryc::ScanReport &report,
                            const dryc::RunSnapshot &snapshot,
                            const dryc::RunDelta &delta) {
    return std::string("{\n  \"schema\": \"dryc.scan.v15\",\n  \"report\": ") +
        dryc::report_json(report) + ",\n  \"run\": " + dryc::snapshot_json(snapshot) +
        ",\n  \"delta\": " + dryc::delta_json(delta) + "\n}";
}

} // namespace

int main(int argc, char **argv) {
    dryc::prepare_console_output();
    try {
        const auto parsed = dryc::parse_cli(argc, argv);
        if (parsed.exit_early) return parsed.exit_code;
        dryc::CliOptions args = parsed.options;

        if (args.command == "completion") {
            std::cout << dryc::completion_script(args.completion_shell);
            return 0;
        }
        if (args.command == "config" && args.config_action == "init") {
            dryc::write_default_settings(args.path, args.config_file, args.force);
            std::cout << "dryc: wrote project settings\n";
            return 0;
        }

        const auto effective_configuration = dryc::apply_configuration(args);
        if (args.command == "compact" && !args.retain_transactions) {
            throw dryc::CliUsageError(
                "dryc compact requires explicit --retain <n> or configured retain_transactions");
        }
        const bool json = args.output == dryc::OutputMode::json;
        const bool sarif_output = args.output == dryc::OutputMode::sarif;

        auto term_options = dryc::detect_terminal_options();
        const auto apply_feature = [](dryc::FeatureMode mode, bool detected) {
            if (mode == dryc::FeatureMode::always) return true;
            if (mode == dryc::FeatureMode::never) return false;
            return detected;
        };
        term_options.color = apply_feature(args.color, term_options.color) && !json && !sarif_output;
        term_options.animate = apply_feature(args.animation, term_options.animate) && !json && !sarif_output;
        term_options.hyperlinks = apply_feature(args.hyperlinks, term_options.hyperlinks) && !json && !sarif_output;
        term_options.unicode = apply_feature(args.unicode, term_options.unicode) && !json && !sarif_output;
        term_options.width_override = args.width;
        dryc::Terminal terminal(term_options);

        if (args.command == "config") {
            if (json) {
                std::cout << dryc::effective_configuration_json(args, effective_configuration) << '\n';
            } else {
                std::cout << "\ndryc  /  effective configuration\n\n"
                          << "precedence  CLI > environment > project > defaults\n"
                          << "settings    " << (effective_configuration.settings_loaded
                              ? effective_configuration.settings_path.string() : "not loaded") << "\n\n";
                for (const auto &origin : effective_configuration.origins) {
                    std::cout << "  " << origin.key << " = " << origin.value
                              << "  [" << origin.source << "]\n";
                }
                std::cout << '\n';
            }
            return 0;
        }

        if (args.command == "graph") {
            const auto graph = dryc::inspect_project_graph(args.path);
            if (json) std::cout << dryc::project_graph_json(graph) << '\n';
            else terminal.show_project_graph(graph);
            return graph.available ? 0 : 4;
        }

        if (args.command == "changes") {
            const auto plan = dryc::inspect_incremental_plan(args.path, args.call_depth);
            if (json) std::cout << dryc::incremental_plan_json(plan) << '\n';
            else terminal.show_incremental_plan(plan, args.result_limit);
            return plan.graph_available ? 0 : 4;
        }

        if (args.command == "query") {
            const auto graph = dryc::inspect_project_graph(args.path);
            if (!graph.available) throw std::runtime_error("no persisted project graph; run `dryc scan` first");
            if (!graph.fresh) throw std::runtime_error("persisted project graph is stale; run `dryc changes` or `dryc scan`");
            const auto result = dryc::query_project_graph(graph.graph, args.query_expression, args.result_limit);
            if (json) std::cout << dryc::graph_query_json(result) << '\n';
            else terminal.show_graph_query(result);
            return 0;
        }

        if (args.command == "explore") {
            const auto graph = dryc::inspect_project_graph(args.path);
            dryc::ExplorerOptions explorer_options;
            explorer_options.ui_mode = args.ui_mode;
            explorer_options.color = term_options.color;
            explorer_options.unicode = term_options.unicode;
            explorer_options.list_limit = args.result_limit;
            return dryc::run_explorer(graph, explorer_options);
        }

        if (args.command == "impact" && args.memory_only) {
            const auto graph = dryc::inspect_project_graph(args.path);
            if (!graph.available) throw std::runtime_error("no persisted project graph; run `dryc scan` first");
            if (!graph.fresh) throw std::runtime_error("persisted project graph is stale; run `dryc scan` before --memory impact");
            const auto impact = dryc::analyze_impact(graph.graph, args.impact_file, args.call_depth);
            if (json) std::cout << dryc::impact_json(impact) << '\n';
            else terminal.show_impact(impact);
            return 0;
        }

        if (args.command == "doctor") {
            terminal.show_doctor();
            return 0;
        }

        if (args.command == "status") {
            const auto status = dryc::inspect_project_memory(args.path);
            if (json) std::cout << dryc::project_memory_json(status) << '\n';
            else terminal.show_project_memory(status);
            return 0;
        }

        if (args.command == "audit") {
            const auto audit = dryc::audit_intelligence_store(args.path);
            if (json) {
                std::cout << dryc::transaction_audit_json(audit) << '\n';
            } else {
                std::cout << "\ndryc  /  transaction audit\n\n"
                          << "  state       " << (audit.healthy() ? "HEALTHY" : "BROKEN") << '\n'
                          << "  current     " << (audit.current_transaction_id.empty() ? "none" : audit.current_transaction_id) << '\n'
                          << "  manifests   " << audit.manifests_valid << " valid / " << audit.manifests_total << " total\n"
                          << "  generations " << audit.generations_valid << " valid / " << audit.referenced_generations << " referenced\n"
                          << "  unreachable " << audit.unreachable_generations << " files / " << audit.unreachable_bytes << " bytes\n"
                          << "  gc          " << (audit.gc_safe ? "safe to evaluate" : "withheld") << "\n";
                for (const auto &issue : audit.issues) {
                    std::cout << "  " << issue.severity << "  " << issue.code;
                    if (!issue.path.empty()) std::cout << "  " << issue.path.string();
                    std::cout << "\n             " << issue.detail << '\n';
                }
                std::cout << '\n';
            }
            return audit.healthy() ? 0 : 5;
        }

        if (args.command == "gc") {
            const auto gc = dryc::garbage_collect_intelligence_store(args.path, args.accept);
            if (json) {
                std::cout << dryc::transaction_gc_json(gc) << '\n';
            } else {
                std::cout << "\ndryc  /  transaction gc\n\n";
                if (!args.accept) {
                    std::cout << "  preview     " << gc.before.unreachable_generations << " proven-unreachable files / "
                              << gc.before.unreachable_bytes << " bytes\n"
                              << "  action      rerun with --accept to remove them\n\n";
                } else if (gc.refused) {
                    std::cout << "  REFUSED     reachability is not provable; run `dryc audit`\n\n";
                } else {
                    std::cout << "  removed     " << gc.files_removed << " files / " << gc.bytes_removed << " bytes\n"
                              << "  state       " << (gc.after.healthy() ? "HEALTHY" : "BROKEN") << "\n\n";
                }
            }
            return gc.refused || !gc.after.healthy() ? 5 : 0;
        }

        if (args.command == "compact") {
            const auto compact = dryc::compact_intelligence_store(
                args.path, *args.retain_transactions, args.accept);
            if (json) {
                std::cout << dryc::transaction_compaction_json(compact) << '\n';
            } else {
                std::cout << "\ndryc  /  transaction compaction\n\n"
                          << "  retain      " << compact.retain << " transaction manifests\n"
                          << "  manifests   " << compact.manifests_pruned << " eligible for pruning\n";
                if (compact.refused) {
                    std::cout << "  REFUSED     transaction integrity is not sufficient for compaction\n\n";
                } else if (!args.accept) {
                    std::cout << "  action      rerun with --accept to apply the retention boundary\n\n";
                } else {
                    std::cout << "  generations " << compact.generation_files_removed << " removed / "
                              << compact.generation_bytes_removed << " bytes\n"
                              << "  state       " << (compact.after.healthy() ? "HEALTHY" : "BROKEN") << "\n\n";
                }
            }
            return compact.refused || !compact.after.healthy() ? 5 : 0;
        }

        if (args.command == "init") {
            auto config = dryc::load_verification_config(args.path);
            if (!config.commands.empty()) {
                terminal.show_verification_config(config, false);
                return 0;
            }
            config = dryc::suggest_verification_config(args.path);
            if (config.commands.empty()) {
                terminal.show_verification_config(config, false);
                return 4;
            }
            dryc::write_verification_config(config);
            terminal.show_verification_config(config, true);
            return 0;
        }

        if (args.command == "verify") {
            const auto config = dryc::load_verification_config(args.path);
            if (config.commands.empty()) {
                if (json) {
                    std::cout << "{\"schema\":\"dryc.evidence.v1\",\"status\":\"unconfigured\"}\n";
                } else {
                    terminal.show_verification_config(config, false);
                }
                return 4;
            }
            const auto run = dryc::run_verification(args.path, config);
            dryc::save_evidence(run);
            if (json) std::cout << dryc::verification_json(run) << '\n';
            else terminal.show_verification(run);
            return run.passed ? 0 : 5;
        }

        if (args.command != "scan" && args.command != "oracle" && args.command != "inspect" &&
            args.command != "brief" && args.command != "evidence" &&
            args.command != "trace" && args.command != "deps" && args.command != "impact" && args.command != "sarif" && args.command != "baseline" &&
            args.command != "guard" && args.command != "gate" && args.command != "mission") {
            dryc::print_help();
            return 2;
        }

        if (args.command == "mission" &&
            (args.mission_action == "accept" || args.mission_action == "abort")) {
            const auto mission = dryc::load_active_mission(args.path);
            if (!mission) throw std::runtime_error("no active mission");
            if (args.mission_action == "accept") {
                if (!args.accept) throw std::runtime_error("mission accept requires explicit --accept");
                const bool interactive_authority = dryc::stdin_is_terminal();
                const char *machine_authority = std::getenv("DRYC_ALLOW_MISSION_ACCEPT");
                if (!interactive_authority &&
                    (machine_authority == nullptr || std::string_view(machine_authority) != "1")) {
                    throw std::runtime_error(
                        "refusing non-interactive mission acceptance; a supervisor must set "
                        "DRYC_ALLOW_MISSION_ACCEPT=1 explicitly");
                }
                dryc::accept_mission(*mission);
                if (json) std::cout << "{\"schema\":\"dryc.mission-event.v1\",\"state\":\"accepted\",\"mission_id\":\""
                                         << mission->mission_id << "\"}\n";
                else std::cout << "\n◆ mission " << mission->mission_id << " accepted by supervisor\n\n";
            } else {
                dryc::abort_mission(*mission);
                if (json) std::cout << "{\"schema\":\"dryc.mission-event.v1\",\"state\":\"aborted\",\"mission_id\":\""
                                         << mission->mission_id << "\"}\n";
                else std::cout << "\n◆ mission " << mission->mission_id << " aborted\n\n";
            }
            return 0;
        }

        dryc::ScanOptions options;
        options.backend = args.backend;
        options.persistent_cache = args.cache;
        options.token_index_enabled = args.token_index;
        options.compilation_database = args.compilation_database;
        options.excluded_directories = args.excluded_directories;
        for (const auto &origin : effective_configuration.origins) {
            options.configuration_sources.push_back(origin.key + "=" + origin.source);
        }
        options.window_lines = args.window_lines;
        options.minimum_nonblank_lines = args.minimum_nonblank_lines;
        options.max_clusters = args.max_findings;
        options.token_index.gram_tokens = args.token_gram;
        options.token_index.winnow_window = args.token_winnow;
        options.token_index.minimum_span_lines = args.token_min_lines;
        options.token_index.minimum_match_tokens = args.token_min_tokens;
        options.token_index.max_anchor_frequency = args.token_max_frequency;
        options.token_index.max_candidates = args.token_max_candidates;
        options.verify_incremental = args.verify_incremental;
        options.oracle_fail_closed = args.oracle_fail_closed;

        const bool visual_scan = !json && !sarif_output && !args.quiet &&
            (args.command == "scan" || args.command == "oracle");
        if (visual_scan) terminal.begin_scan(args.path);
        auto report = dryc::scan_tree(args.path, options,
            [&](auto phase, auto current, auto total, auto detail) {
                if (visual_scan) terminal.progress(phase, current, total, detail);
            });
        if (args.record && args.command != "oracle") dryc::save_project_graph(report);
        const auto snapshot = dryc::snapshot_from_report(report);

        const auto previous = dryc::load_latest_run(args.path);
        dryc::RunDelta last_delta;
        if (previous) {
            last_delta = dryc::compare_runs(snapshot, *previous);
        }

        if (args.command == "oracle") {
            if (json) {
                std::cout << dryc::scan_oracle_json(report) << '\n';
            } else {
                std::cout << "\n" << (report.incremental_oracle_passed ? "◆ VERIFIED" : "◆ DIVERGENCE")
                          << "  incremental finding oracle\n\n"
                          << "  findings        " << report.findings.size() << "\n"
                          << "  clone surface   " << report.duplicate_surface_lines << " LOC\n"
                          << "  window shards   " << report.window_cache_hits << " hit / "
                          << report.window_cache_misses << " miss / " << report.window_cache_writes << " write\n"
                          << "  token shards    " << report.token_cache_hits << " hit / "
                          << report.token_cache_misses << " miss / " << report.token_cache_writes << " write\n"
                          << "  fusion          " << report.canonical_components_reused << " retained / "
                          << report.canonical_components_rebuilt << " rebuilt components\n"
                          << "  oracle          missing " << report.incremental_oracle_missing
                          << " · extra " << report.incremental_oracle_extra
                          << " · changed " << report.incremental_oracle_changed << "\n"
                          << "  proof           " << report.incremental_oracle_fingerprint << "\n\n";
            }
            return report.incremental_oracle_passed || !args.oracle_fail_closed ? 0 : 9;
        }

        if (args.command == "mission") {
            if (args.mission_action == "start") {
                const auto &cluster = target_cluster(report, *args.target_id);
                const auto mission = dryc::create_mission(report, cluster);
                dryc::save_mission(mission);
                if (json) std::cout << dryc::mission_json(mission) << '\n';
                else terminal.show_mission_started(mission);
                return 0;
            }

            const auto mission = dryc::load_active_mission(args.path);
            if (!mission) throw std::runtime_error("no active mission");
            if (args.mission_action == "status") {
                const auto check = dryc::check_mission(*mission, report);
                if (json) std::cout << dryc::mission_check_json(*mission, check) << '\n';
                else terminal.show_mission_check(*mission, check);
                return 0;
            }
            if (args.mission_action == "gate") {
                const auto config = dryc::load_verification_config(args.path);
                const auto result = dryc::gate_mission(*mission, report, config);
                if (!result.verification.evidence_id.empty()) dryc::save_evidence(result.verification);
                dryc::save_mission_gate_evidence(result);
                dryc::record_run(snapshot);
                dryc::record_finding_observations(report, snapshot, previous);
                if (json) std::cout << dryc::mission_gate_json(result) << '\n';
                else terminal.show_mission_gate(result);
                return result.passed ? 0 : 8;
            }
        }

        if (args.command == "inspect") {
            const auto &cluster = target_cluster(report, *args.target_id);
            const auto inspection = dryc::inspect_finding(args.path, cluster);
            if (json) std::cout << dryc::inspection_json(inspection) << '\n';
            else terminal.show_inspection(inspection);
            return 0;
        }

        if (args.command == "brief") {
            const auto &cluster = target_cluster(report, *args.target_id);
            const auto brief = dryc::make_agent_brief(report, cluster, last_delta);
            if (json) std::cout << dryc::agent_brief_json(brief) << '\n';
            else terminal.show_agent_brief(brief);
            return 0;
        }

        if (args.command == "evidence") {
            const auto &cluster = target_cluster(report, *args.target_id);
            const auto inspection = dryc::inspect_finding(args.path, cluster);
            std::cout << dryc::finding_evidence_json(
                report, inspection, dryc::load_baseline(args.path)) << '\n';
            return 0;
        }


        if (args.command == "trace") {
            const auto &cluster = target_cluster(report, *args.target_id);
            const auto history = dryc::load_finding_history(
                args.path, cluster.correspondence_key);
            if (json) std::cout << dryc::finding_history_json(cluster, history) << '\n';
            else terminal.show_finding_history(cluster, history);
            return 0;
        }

        if (args.command == "deps") {
            if (json) {
                std::cout << dryc::dependency_graph_json(report, args.include_system_dependencies) << '\n';
            } else {
                terminal.show_dependencies(report, args.include_system_dependencies, args.max_dependencies);
            }
            return 0;
        }

        if (args.command == "impact") {
            const auto impact = dryc::analyze_impact(report, args.impact_file, args.call_depth);
            if (json) std::cout << dryc::impact_json(impact) << '\n';
            else terminal.show_impact(impact);
            return 0;
        }

        if (args.command == "sarif" || (args.command == "scan" && sarif_output)) {
            std::cout << dryc::sarif_json(report, dryc::load_baseline(args.path));
            if (args.command == "scan" && args.record) {
                dryc::record_run(snapshot);
                dryc::record_finding_observations(report, snapshot, previous);
            }
            return 0;
        }

        if (args.command == "baseline") {
            if (!args.accept) {
                throw std::runtime_error(
                    "baseline mutation requires explicit --accept; inspect the scan first");
            }
            const bool interactive_authority = dryc::stdin_is_terminal();
            const char *machine_authority = std::getenv("DRYC_ALLOW_BASELINE_WRITE");
            if (!interactive_authority &&
                (machine_authority == nullptr || std::string_view(machine_authority) != "1")) {
                throw std::runtime_error(
                    "refusing non-interactive baseline mutation; a supervisor must set "
                    "DRYC_ALLOW_BASELINE_WRITE=1 explicitly");
            }
            dryc::save_baseline(snapshot);
            dryc::record_run(snapshot);
            dryc::record_finding_observations(report, snapshot, previous);
            if (json) std::cout << dryc::snapshot_json(snapshot) << '\n';
            else terminal.show_baseline(snapshot);
            return 0;
        }

        dryc::GuardPolicy policy;
        policy.strict = args.strict;
        policy.max_line_growth = args.strict ? 0 : std::numeric_limits<long long>::max();
        policy.max_duplicate_growth = 0;

        if (args.command == "guard") {
            const auto result = dryc::evaluate_guard(snapshot, args.path, policy);
            dryc::record_run(snapshot);
            dryc::record_finding_observations(report, snapshot, previous);
            if (json) std::cout << dryc::guard_json(result) << '\n';
            else terminal.show_guard(result);
            return result.passed ? 0 : 3;
        }

        if (args.command == "gate") {
            auto guard = dryc::evaluate_guard(snapshot, args.path, policy);
            if (!guard.has_reference) {
                guard.passed = false;
                guard.violations.push_back("no accepted baseline or previous run exists");
            }

            const auto config = dryc::load_verification_config(args.path);
            dryc::VerificationRun verification;
            if (!config.commands.empty()) {
                verification = dryc::run_verification(args.path, config);
            }

            dryc::GateResult gate;
            gate.guard = std::move(guard);
            gate.verification = std::move(verification);
            gate.passed = gate.guard.passed && !config.commands.empty() && gate.verification.passed;
            if (!gate.verification.evidence_id.empty()) {
                dryc::save_evidence(gate.verification);
                dryc::save_gate_evidence(gate);
            }
            dryc::record_run(snapshot);
            dryc::record_finding_observations(report, snapshot, previous);
            if (json) std::cout << dryc::gate_json(gate) << '\n';
            else terminal.show_gate(gate);
            return gate.passed ? 0 : 6;
        }

        // scan
        auto history = dryc::load_history(args.path);
        history.runs.push_back(snapshot);
        if (history.runs.size() > 12) history.runs.erase(history.runs.begin());

        if (json) {
            std::cout << scan_state_json(report, snapshot, last_delta) << '\n';
        } else if (!args.quiet) {
            terminal.finish_scan(report, last_delta, history);
        }
        if (args.record) {
            dryc::record_run(snapshot);
            dryc::record_finding_observations(report, snapshot, previous);
        }
        return 0;
    } catch (const dryc::CliUsageError &error) {
        std::cerr << "dryc: " << error.what() << '\n';
        return 2;
    } catch (const dryc::IncrementalOracleError &error) {
        std::cerr << "dryc: " << error.what() << '\n';
        return 9;
    } catch (const std::exception &error) {
        std::cerr << "dryc: " << error.what() << '\n';
        return 1;
    }
}
