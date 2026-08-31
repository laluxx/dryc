#include "dryc/agent.hpp"
#include "dryc/analyzer.hpp"
#include "dryc/oracle.hpp"
#include "dryc/cli.hpp"
#include "dryc/config.hpp"
#include "dryc/graph.hpp"
#include "dryc/impact.hpp"
#include "dryc/incremental.hpp"
#include "dryc/query.hpp"
#include "dryc/evidence.hpp"
#include "dryc/finding_evidence.hpp"
#include "dryc/inspect.hpp"
#include "dryc/intelligence.hpp"
#include "dryc/mission.hpp"
#include "dryc/semantic.hpp"
#include "dryc/project.hpp"
#include "dryc/report.hpp"
#include "dryc/sarif.hpp"
#include "dryc/state.hpp"
#include "dryc/verify.hpp"

#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>

namespace fs = std::filesystem;

int main() {
    {
        const char *argv[] = {
            "dryc", "scan", ".", "--backend", "lexical", "--max-findings", "7",
            "--token-gram", "40", "--token-winnow", "6", "--exclude", "vendor",
            "--no-cache", "--format", "json", "--width", "120"
        };
        const auto parsed = dryc::parse_cli(
            static_cast<int>(std::size(argv)), const_cast<char **>(argv));
        assert(!parsed.exit_early);
        assert(parsed.options.backend == dryc::BackendPreference::lexical);
        assert(parsed.options.max_findings == 7);
        assert(parsed.options.token_gram == 40);
        assert(parsed.options.token_winnow == 6);
        assert(parsed.options.excluded_directories.size() == 1);
        assert(!parsed.options.cache);
        assert(parsed.options.output == dryc::OutputMode::json);
        assert(parsed.options.width == 120);
        assert(dryc::cli_option_was_explicit(parsed.options, "backend"));
        assert(dryc::cli_option_was_explicit(parsed.options, "token_gram"));
        assert(dryc::completion_script("bash").find("--token-gram") != std::string::npos);
        assert(dryc::completion_script("zsh").find("graph") != std::string::npos);
        assert(dryc::completion_script("powershell").find("Register-ArgumentCompleter") != std::string::npos);
        const auto cli_manifest = dryc::cli_manifest_json();
        assert(cli_manifest.find("dryc.cli.v5") != std::string::npos);
        assert(cli_manifest.find("\"commands\":[\"explore\"]") != std::string::npos);
        const auto focused_scan = dryc::cli_manifest_json(std::string{"scan"});
        assert(focused_scan.find("--token-gram") != std::string::npos);
        assert(focused_scan.find("--ui <mode>") == std::string::npos);
        const auto focused_explore = dryc::cli_manifest_json(std::string{"explore"});
        assert(focused_explore.find("--ui <mode>") != std::string::npos);
        assert(cli_manifest.find("--help-json") != std::string::npos);
        assert(dryc::cli_manifest_json(std::string{"scan"}).find("\"focus\":\"scan\"") != std::string::npos);
    }

    {
        const char *argv[] = {"dryc", "changes", ".", "--call-depth", "3", "--limit", "12", "--ascii"};
        const auto parsed = dryc::parse_cli(static_cast<int>(std::size(argv)), const_cast<char **>(argv));
        assert(parsed.options.call_depth == 3);
        assert(parsed.options.result_limit == 12);
        assert(parsed.options.unicode == dryc::FeatureMode::never);
    }
    {
        const char *argv[] = {"dryc", "query", "symbol:parse", ".", "--limit", "9"};
        const auto parsed = dryc::parse_cli(static_cast<int>(std::size(argv)), const_cast<char **>(argv));
        assert(parsed.options.query_expression == "symbol:parse");
        assert(parsed.options.result_limit == 9);
    }
    {
        const char *argv[] = {"dryc", "explore", ".", "--ui", "alternate"};
        const auto parsed = dryc::parse_cli(static_cast<int>(std::size(argv)), const_cast<char **>(argv));
        assert(parsed.options.ui_mode == dryc::ExplorerUiMode::alternate_screen);
    }
    {
        const char *argv[] = {"dryc", "query", "symbol:parse", ".", "--token-gram", "40"};
        bool rejected = false;
        try {
            (void)dryc::parse_cli(static_cast<int>(std::size(argv)), const_cast<char **>(argv));
        } catch (const dryc::CliUsageError &error) {
            rejected = std::string(error.what()).find("does not apply") != std::string::npos;
        }
        assert(rejected);
    }

    const fs::path root = fs::temp_directory_path() / "dryc-tests-cycle11";
    fs::remove_all(root);
    fs::create_directories(root);

    const char *a = R"C(
static int alpha(int x) {
    int y = x + 1;
    y *= 2;
    if (y > 20) {
        y -= 3;
    }
    return y;
}
)C";
    const char *b = R"C(
static int beta(int value) {
    int result = value + 1;
    result *= 2;
    if (result > 20) {
        result -= 3;
    }
    return result;
}
)C";

    std::ofstream(root / "a.c") << a;
    std::ofstream(root / "b.c") << b;
    fs::create_directories(root / "build-release");
    std::ofstream(root / "build-release" / "generated.c") << a;
    std::ofstream(root / "compile_commands.json")
        << "[{\"directory\":\"" << root.string()
        << "\",\"command\":\"cc -c a.c\",\"file\":\"a.c\"}]";

    // Project configuration is reproducible and has explicit precedence:
    // CLI > environment > project settings > built-in defaults.
    dryc::write_default_settings(root);
    {
        std::ofstream settings(root / ".dryc" / "settings", std::ios::trunc);
        settings << "backend = lexical\n"
                 << "token_gram = 31\n"
                 << "verify_incremental = true\n"
                 << "oracle_fail_closed = false\n"
                 << "unicode = never\n"
                 << "ui = alternate\n"
                 << "call_depth = 4\n"
                 << "limit = 17\n"
                 << "exclude = generated\n";
    }
#ifdef _WIN32
    ::_putenv_s("DRYC_TOKEN_GRAM", "33");
#else
    ::setenv("DRYC_TOKEN_GRAM", "33", 1);
#endif
    const std::string root_argument = root.string();
    const char *config_argv[] = {"dryc", "scan", root_argument.c_str(), "--token-gram", "35"};
    auto configured_parse = dryc::parse_cli(static_cast<int>(std::size(config_argv)),
                                             const_cast<char **>(config_argv));
    auto configured = configured_parse.options;
    const auto effective = dryc::apply_configuration(configured);
    assert(configured.backend == dryc::BackendPreference::lexical);
    assert(configured.token_gram == 35);
    assert(configured.verify_incremental);
    assert(!configured.oracle_fail_closed);
    assert(configured.unicode == dryc::FeatureMode::never);
    assert(configured.ui_mode == dryc::ExplorerUiMode::alternate_screen);
    assert(configured.call_depth == 4);
    assert(configured.result_limit == 17);
    assert(configured.excluded_directories.size() == 1);
    assert(effective.settings_loaded);
    assert(dryc::effective_configuration_json(configured, effective).find("env:DRYC_TOKEN_GRAM") == std::string::npos);
    assert(dryc::effective_configuration_json(configured, effective).find("\"source\":\"cli\"") != std::string::npos);
#ifdef _WIN32
    ::_putenv_s("DRYC_TOKEN_GRAM", "");
#else
    ::unsetenv("DRYC_TOKEN_GRAM");
#endif

    const auto project = dryc::inspect_project(root);
    assert(project.compilation_database.filename() == "compile_commands.json");
    assert(project.compilation_commands == 1);

    dryc::ScanOptions options;
    options.window_lines = 7;
    options.minimum_nonblank_lines = 5;
    options.backend = dryc::BackendPreference::lexical;
    const auto report = dryc::scan_tree(root, options);
    assert(report.files.size() == 2);
    assert(report.total_lines > 0);
    assert(!report.clusters.empty());
    assert(report.semantic.backend == dryc::AnalysisBackend::lexical);
    // Token-indexed near-miss regions are advisory retrieval candidates.
    // They contribute potential savings but do not become regression truth
    // until a stronger exact/AST/Type-II signal verifies the surface.
    assert(report.duplicate_surface_lines == 0);
    assert(report.candidate_removable_lines > 0);

    dryc::save_project_graph(report);
    const auto graph_status = dryc::inspect_project_graph(root);
    assert(graph_status.available);
    assert(graph_status.fresh);
    assert(graph_status.graph.findings.size() == report.findings.size());
    assert(dryc::project_graph_json(graph_status).find("dryc.project-graph.v6") != std::string::npos);
    assert(!graph_status.transaction_id.empty());
    assert(!graph_status.retrieval_generation.empty());
    assert(!graph_status.canonical_generation.empty());
    assert(graph_status.graph.detector_support.size() == report.detector_support.size());
    assert(graph_status.support_file_nodes > 0);
    const auto memory_impact = dryc::analyze_impact(graph_status.graph, root / "a.c", 2);
    assert(!memory_impact.finding_ids.empty());
    const auto clean_plan = dryc::build_incremental_plan(root, graph_status.graph, 2);
    assert(clean_plan.clean());
    assert(clean_plan.total_findings == graph_status.graph.findings.size());
    assert(clean_plan.reusable_findings.size() == graph_status.graph.findings.size());
    assert(dryc::incremental_plan_json(clean_plan).find("dryc.incremental-plan.v6") != std::string::npos);
    assert(clean_plan.total_detector_support == graph_status.graph.detector_support.size());
    assert(clean_plan.affected_detector_support.empty());
    const auto file_query = dryc::query_project_graph(graph_status.graph, "file:a.c", 10);
    assert(!file_query.files.empty());
    assert(!file_query.finding_ids.empty());
    const auto finding_query = dryc::query_project_graph(graph_status.graph, "finding:1", 10);
    assert(finding_query.finding_ids.size() == 1);
    auto dependency_graph = graph_status.graph;
    dependency_graph.dependency_edges.push_back(
        {root / "a.c", root / "shared.h", "dep-a", false});
    dependency_graph.dependency_edges.push_back(
        {root / "b.c", root / "shared.h", "dep-b", false});
    dependency_graph.dependency_edges.push_back(
        {root / "b.c", root / "private.h", "dep-private", false});
    const auto outward = dryc::query_project_graph(dependency_graph, "depends-on:a.c", 10);
    assert(outward.dependency_edges.size() == 1);
    assert(outward.dependency_edges.front().translation_unit.filename() == "a.c");
    const auto reverse = dryc::query_project_graph(dependency_graph, "depended-by:shared.h", 10);
    assert(reverse.dependency_edges.size() == 2);
    std::ofstream(root / "a.c", std::ios::app) << "\n/* incremental frontier test */\n";
    const auto changed_plan = dryc::build_incremental_plan(root, graph_status.graph, 2);
    assert(!changed_plan.clean());
    assert(changed_plan.source_changes.size() == 1);
    assert(changed_plan.source_changes.front().kind == dryc::SourceChangeKind::modified);
    assert(!changed_plan.affected_findings.empty());
    assert(!changed_plan.affected_detector_support.empty());
    std::ofstream(root / "a.c", std::ios::trunc) << a;
    assert(dryc::build_incremental_plan(root, graph_status.graph, 2).clean());
    std::ofstream(root / "new-local.h") << "#define DRYC_FRONTIER_TEST 1\n";
    const auto header_plan = dryc::build_incremental_plan(root, graph_status.graph, 2);
    assert(header_plan.affected_translation_units.size() == 2);
    assert(!header_plan.conservative_reasons.empty());
    fs::remove(root / "new-local.h");
    assert(dryc::build_incremental_plan(root, graph_status.graph, 2).clean());
    std::ofstream(root / "new-source.c") << "int new_source(void) { return 1; }\n";
    assert(!dryc::inspect_project_graph(root).fresh);
    fs::remove(root / "new-source.c");
    assert(dryc::inspect_project_graph(root).fresh);

    bool saw_indexed = false;
    for (const auto &cluster : report.clusters) {
        saw_indexed = saw_indexed ||
            cluster.kind == dryc::CloneKind::token_indexed;
        assert(!cluster.fingerprint.empty());
    }
    assert(saw_indexed);
    assert(report.indexed_tokens > 0);
    assert(report.indexed_grams > 0);
    assert(report.indexed_anchors > 0);
    assert(report.token_cache_misses > 0);
    assert(report.token_cache_writes > 0);
    assert(report.token_anchor_cache_misses > 0);
    assert(report.token_anchor_cache_writes > 0);
    assert(report.token_retrieval_files_rebuilt == report.files.size());
    assert(report.token_retrieval_candidates_rebuilt > 0);
    assert(report.token_retrieval_snapshot_written);
    assert(!report.token_retrieval_transaction_fingerprint.empty());
    assert(report.window_cache_misses > 0);
    assert(report.window_cache_writes > 0);
    assert(report.canonical_contributions > 0);
    assert(report.canonical_components > 0);
    assert(report.canonical_components_rebuilt > 0);
    assert(report.canonical_snapshot_written);
    assert(report.canonical_findings_rebuilt == report.findings.size());
    assert(!report.canonical_transaction_fingerprint.empty());

    // Presentation budgets must never weaken regression accounting. A scan
    // showing one candidate and a scan showing fifty must compute the same
    // clone surface, analysis identity, and full finding graph.
    auto capped_options = options;
    capped_options.max_clusters = 0;
    const auto capped_report = dryc::scan_tree(root, capped_options);
    assert(capped_report.clusters.empty());
    assert(capped_report.findings.size() == report.findings.size());
    assert(capped_report.duplicate_surface_lines == report.duplicate_surface_lines);
    assert(capped_report.candidate_removable_lines == report.candidate_removable_lines);
    assert(capped_report.analysis_fingerprint == report.analysis_fingerprint);
    assert(capped_report.token_retrieval_snapshot_loaded);
    assert(capped_report.token_retrieval_candidates_reused == capped_report.token_retrieval_candidates_total);
    assert(!capped_report.lexical_detector_executed);
    assert(!capped_report.token_detector_executed);
    assert(!capped_report.semantic_detector_executed);
    assert(capped_report.detector_contributions_replayed == capped_report.canonical_contributions);
    assert(capped_report.detector_contributions_executed == 0);
    assert(capped_report.window_cache_hits == 0);
    assert(capped_report.canonical_components_reused == capped_report.canonical_components);
    assert(capped_report.canonical_components_rebuilt == 0);
    assert(capped_report.canonical_findings_reused == capped_report.findings.size());
    assert(capped_report.canonical_transaction_fingerprint == report.canonical_transaction_fingerprint);

    auto clean_options = options;
    clean_options.persistent_cache = false;
    const auto clean_report = dryc::scan_tree(root, clean_options);
    const auto initial_oracle = dryc::compare_finding_graphs(capped_report, clean_report);
    assert(initial_oracle.equal);
    assert(initial_oracle.missing.empty());
    assert(initial_oracle.extra.empty());
    assert(initial_oracle.changed.empty());
    assert(dryc::finding_graph_oracle_json(initial_oracle).find("dryc.incremental-oracle.v1") != std::string::npos);

    // The oracle must actually reject a semantically relevant graph mutation;
    // it is not merely checking finding counts.
    auto tampered_report = clean_report;
    assert(!tampered_report.findings.empty());
    tampered_report.findings.front().estimated_removable_lines += 1;
    const auto rejected_oracle = dryc::compare_finding_graphs(capped_report, tampered_report);
    assert(!rejected_oracle.equal);
    assert(!rejected_oracle.changed.empty());

    auto verified_options = options;
    verified_options.verify_incremental = true;
    const auto verified_report = dryc::scan_tree(root, verified_options);
    assert(verified_report.incremental_oracle_checked);
    assert(verified_report.incremental_oracle_passed);
    assert(verified_report.incremental_oracle_missing == 0);
    assert(verified_report.incremental_oracle_extra == 0);
    assert(verified_report.incremental_oracle_changed == 0);
    assert(!verified_report.incremental_oracle_fingerprint.empty());
    assert(dryc::scan_oracle_json(verified_report).find("dryc.incremental-oracle-run.v3") != std::string::npos);

    // Transactional support identity must survive harmless line-number drift.
    // Prepending a comment shifts every physical location in a.c without changing
    // its normalized token contribution. The optimized path must retain support,
    // rematerialize current locations, and still agree with global full fusion.
    std::ofstream(root / "a.c", std::ios::trunc) << "/* line drift */\n" << a;
    const auto shifted_report = dryc::scan_tree(root, verified_options);
    assert(shifted_report.incremental_oracle_passed);
    assert(shifted_report.canonical_snapshot_loaded);
    assert(shifted_report.canonical_findings_reused > 0);
    assert(shifted_report.findings.size() == verified_report.findings.size());
    std::ofstream(root / "a.c", std::ios::trunc) << a;
    const auto restored_report = dryc::scan_tree(root, verified_options);
    assert(restored_report.incremental_oracle_passed);
    // Keep the following corruption probes deterministic: discard the now-stale
    // shifted-file lexical shards and warm only the restored source identities.
    fs::remove_all(root / ".dryc" / "cache" / "tokens-v1");
    fs::remove_all(root / ".dryc" / "cache" / "anchors-v2");
    fs::remove_all(root / ".dryc" / "cache" / "retrieval-v1");
    fs::remove(root / ".dryc" / "cache" / "retrieval-v2" / graph_status.retrieval_generation);
    fs::remove_all(root / ".dryc" / "cache" / "windows-v3");
    // Removing the committed raw-contribution generation disables Cycle-17
    // detector replay for this probe, forcing the lower lexical caches to warm.
    fs::remove(root / ".dryc" / "cache" / "canonical-v9" / graph_status.canonical_generation);
    (void)dryc::scan_tree(root, options);

    // Acceleration state is disposable. A corrupted content-addressed token
    // shard must be rejected and rebuilt without changing analysis truth.
    const fs::path token_cache = root / ".dryc" / "cache" / "tokens-v1";
    fs::path corrupted_shard;
    for (const auto &entry : fs::directory_iterator(token_cache)) {
        if (entry.is_regular_file() && entry.path().extension() == ".tok") {
            corrupted_shard = entry.path();
            break;
        }
    }
    assert(!corrupted_shard.empty());
    std::ofstream(corrupted_shard, std::ios::binary | std::ios::trunc) << "broken";
    // A complete retrieval generation is intentionally allowed to bypass lower
    // token shards. Remove it here so this probe specifically exercises token
    // cache validation rather than the higher-level transactional fast path.
    fs::remove_all(root / ".dryc" / "cache" / "retrieval-v1");
    fs::remove(root / ".dryc" / "cache" / "retrieval-v2" / graph_status.retrieval_generation);
    const auto repaired_report = dryc::scan_tree(root, options);
    assert(repaired_report.token_cache_misses >= 1);
    assert(repaired_report.token_cache_writes >= 1);
    assert(repaired_report.findings.size() == report.findings.size());
    assert(repaired_report.analysis_fingerprint == report.analysis_fingerprint);

    const fs::path window_cache = root / ".dryc" / "cache" / "windows-v3";
    fs::path corrupted_window;
    for (const auto &entry : fs::directory_iterator(window_cache)) {
        if (entry.is_regular_file() && entry.path().extension() == ".win") {
            corrupted_window = entry.path();
            break;
        }
    }
    assert(!corrupted_window.empty());
    std::ofstream(corrupted_window, std::ios::binary | std::ios::trunc) << "broken";
    fs::remove(root / ".dryc" / "cache" / "canonical-v9" / graph_status.canonical_generation);
    const auto repaired_window_report = dryc::scan_tree(root, verified_options);
    assert(repaired_window_report.window_cache_misses >= 1);
    assert(repaired_window_report.window_cache_writes >= 1);
    assert(repaired_window_report.incremental_oracle_passed);

    // Canonical component caches are also disposable. Corrupting a valid cache
    // path must rebuild only that support component and preserve the oracle.
    const fs::path canonical_cache = root / ".dryc" / "cache" / "canonical-v9";
    fs::path corrupted_component = canonical_cache / graph_status.canonical_generation;
    assert(!corrupted_component.empty());
    std::ofstream(corrupted_component, std::ios::binary | std::ios::trunc) << "broken";
    const auto repaired_canonical_report = dryc::scan_tree(root, verified_options);
    assert(repaired_canonical_report.canonical_components_rebuilt >= 1);
    assert(repaired_canonical_report.canonical_snapshot_written);
    assert(repaired_canonical_report.canonical_components_reused +
           repaired_canonical_report.canonical_components_rebuilt ==
           repaired_canonical_report.canonical_components);
    assert(repaired_canonical_report.incremental_oracle_passed);

    const auto json = dryc::report_json(report);
    assert(json.find("\"analysis\"") != std::string::npos);
    assert(json.find("\"settings\"") != std::string::npos);
    assert(json.find("\"backend_request\"") != std::string::npos);
    assert(json.find("\"token_gram\"") != std::string::npos);
    assert(json.find("token-indexed") != std::string::npos);
    assert(json.find("compile_commands.json") != std::string::npos);
    assert(json.find("\"duplicate_surface_lines\"") != std::string::npos);
    assert(json.find("\"candidate_removable_lines\"") != std::string::npos);
    assert(json.find("\"findings_total\"") != std::string::npos);
    assert(json.find("\"retrieval\"") != std::string::npos);
    assert(json.find("\"canonical_maintenance\"") != std::string::npos);
    assert(json.find("\"transaction_fingerprint\"") != std::string::npos);
    assert(json.find("\"clusters_shown\"") != std::string::npos);
    assert(json.find("\"fingerprint\"") != std::string::npos);
    assert(json.find("\"call_graph\"") != std::string::npos);
    assert(json.find("\"dependency_graph\"") != std::string::npos);

    const auto first = dryc::snapshot_from_report(report);
    assert(first.schema == "dryc.run.v5");
    assert(!first.source_tree_fingerprint.empty());
    assert(!first.analysis_fingerprint.empty());
    assert(first.candidate_fingerprints.size() == first.candidate_correspondence_keys.size());
    dryc::save_baseline(first);
    assert(dryc::baseline_generation(root) == 1);
    dryc::record_run(first);
    const auto loaded = dryc::load_latest_run(root);
    assert(loaded.has_value());
    assert(loaded->lines == first.lines);
    assert(loaded->duplicate_surface_lines == first.duplicate_surface_lines);
    const auto baseline = dryc::load_baseline(root);
    assert(baseline.has_value());
    const auto baseline_guard = dryc::evaluate_guard(first, root, {});
    assert(baseline_guard.baseline_integrity_ok);
    dryc::record_finding_observations(report, first);
    const auto first_history = dryc::load_finding_history(
        root, report.findings.front().correspondence_key);
    assert(!first_history.empty());
    assert(first_history.back().state == "new");
    assert(dryc::finding_history_json(report.findings.front(), first_history)
               .find("dryc.finding-history.v1") != std::string::npos);
    const auto memory = dryc::inspect_project_memory(root);
    assert(memory.token_shards > 0);
    assert(memory.window_shards > 0);
    assert(memory.finding_journals > 0);
    assert(memory.run_files > 0);
    assert(memory.baseline_generation == 1);
    assert(memory.project_graph_available);
    assert(memory.project_graph_fresh);
    assert(memory.project_graph_bytes > 0);
    const auto memory_json = dryc::project_memory_json(memory);
    assert(memory_json.find("dryc.project-memory.v4") != std::string::npos);
    assert(memory.anchor_shards > 0);
    assert(memory.retrieval_generation_available);
    assert(memory.graph_generations >= 1);
    assert(memory.project_transactions >= 1);
    assert(memory.canonical_generations >= 1);
    assert(memory.intelligence_manifests >= 1);
    assert(!memory.current_transaction_id.empty());
    assert(memory_json.find("project_graph_available") != std::string::npos);

    const auto inspection = dryc::inspect_finding(root, report.clusters.front());
    assert(!inspection.fragments.empty());
    assert(!inspection.fragments.front().lines.empty());
    assert(dryc::inspection_json(inspection).find("dryc.inspection.v1") != std::string::npos);
    const auto finding_evidence = dryc::finding_evidence_json(report, inspection, baseline);
    assert(finding_evidence.find("dryc.finding-evidence.v5") != std::string::npos);
    assert(finding_evidence.find("baseline_state") != std::string::npos);
    assert(finding_evidence.find("analysis_settings") != std::string::npos);
    assert(finding_evidence.find("call_context") != std::string::npos);
    assert(finding_evidence.find("dependency_context") != std::string::npos);
    const auto sarif = dryc::sarif_json(report, baseline);
    assert(sarif.find("\"version\": \"2.1.0\"") != std::string::npos);
    assert(sarif.find("partialFingerprints") != std::string::npos);
    assert(sarif.find("baselineState") != std::string::npos);

    // Correspondence survives a changed content fingerprint when the finding
    // shape remains uniquely anchored to the same responsibility surface.
    dryc::RunSnapshot correspondence_before;
    correspondence_before.run_id = "before";
    correspondence_before.analysis_fingerprint = "analysis";
    correspondence_before.candidate_fingerprints = {"old-content"};
    correspondence_before.candidate_correspondence_keys = {"stable-shape"};
    dryc::RunSnapshot correspondence_after = correspondence_before;
    correspondence_after.run_id = "after";
    correspondence_after.candidate_fingerprints = {"new-content"};
    const auto correspondence_delta = dryc::compare_runs(correspondence_after, correspondence_before);
    assert(correspondence_delta.updated_candidates == 1);
    assert(correspondence_delta.new_candidates == 0);
    assert(correspondence_delta.absent_candidates == 0);

    correspondence_after.analysis_fingerprint = "different-analysis";
    const auto incompatible_delta = dryc::compare_runs(correspondence_after, correspondence_before);
    assert(!incompatible_delta.analysis_compatible);

    // The first duplicated-knowledge tier deliberately requires multiple
    // structural signals while allowing the normalized AST itself to differ.
    dryc::SemanticIndex synthetic_semantic;
    dryc::FunctionFact first_fact;
    first_fact.name = "scan_left";
    first_fact.canonical_type = "int (char *)";
    first_fact.location = {root / "a.c", 1, 10};
    first_fact.ast_fingerprint = "ast-a";
    first_fact.cfg_fingerprint = "cfg";
    first_fact.call_fingerprint = "calls";
    first_fact.effect_fingerprint = "effects";
    first_fact.statement_nodes = 20;
    first_fact.call_sites = 2;
    first_fact.assignments = 3;
    auto second_fact = first_fact;
    second_fact.name = "scan_right";
    second_fact.location = {root / "b.c", 1, 10};
    second_fact.ast_fingerprint = "ast-b";
    synthetic_semantic.functions = {first_fact, second_fact};
    const auto semantic_candidates = dryc::semantic_clone_clusters(synthetic_semantic);
    bool saw_knowledge = false;
    for (const auto &candidate : semantic_candidates) {
        saw_knowledge = saw_knowledge || candidate.kind == dryc::CloneKind::knowledge_candidate;
    }
    assert(saw_knowledge);

    // Ordinary development may grow code while preserving clone pressure.
    std::ofstream(root / "a.c", std::ios::app) << "\nstatic int extra(void) { return 7; }\n";
    const auto grown_report = dryc::scan_tree(root, options);
    const auto grown_verified = dryc::scan_tree(root, verified_options);
    assert(grown_verified.incremental_oracle_passed);
    const auto grown = dryc::snapshot_from_report(grown_report);
    const auto delta = dryc::compare_runs(grown, first);
    assert(delta.available);
    assert(delta.lines > 0);
    assert(delta.code_grew());

    dryc::GuardPolicy normal;
    normal.max_line_growth = 1'000'000;
    normal.max_duplicate_growth = 0;
    const auto normal_guard = dryc::evaluate_guard(grown, root, normal);
    assert(normal_guard.has_reference);
    assert(normal_guard.passed);

    dryc::GuardPolicy strict;
    strict.strict = true;
    const auto strict_guard = dryc::evaluate_guard(grown, root, strict);
    assert(!strict_guard.passed);

    // Adding a third implementation enlarges the unique physical clone surface;
    // normal mode must reject this even though source growth itself is allowed.
    std::ofstream(root / "c.c") << a;
    const auto clone_regression_report = dryc::scan_tree(root, options);
    const auto clone_regression_verified = dryc::scan_tree(root, verified_options);
    assert(clone_regression_verified.incremental_oracle_passed);
    const auto clone_regression = dryc::snapshot_from_report(clone_regression_report);
    const auto clone_guard = dryc::evaluate_guard(clone_regression, root, normal);
    // Evidence fusion/indexing may represent a multi-file responsibility as
    // pairwise maximal regions.  The invariant is physical coverage: every
    // implementation must survive in the complete finding graph and the
    // unique clone surface must grow.
    assert(clone_regression_report.duplicate_surface_lines > first.duplicate_surface_lines);
    bool saw_a = false;
    bool saw_b = false;
    bool saw_c = false;
    for (const auto &finding : clone_regression_report.findings) {
        for (const auto &location : finding.locations) {
            const auto name = location.path.filename().string();
            if (name == "a.c") saw_a = true;
            if (name == "b.c") saw_b = true;
            if (name == "c.c") saw_c = true;
        }
    }
    assert(saw_a && saw_b && saw_c);
    assert(!clone_guard.passed);
    assert(clone_guard.delta.duplicate_surface_lines > 0);
    assert(dryc::guard_json(clone_guard).find("clone surface") != std::string::npos);

    const auto brief = dryc::make_agent_brief(
        clone_regression_report, clone_regression_report.clusters.front(),
        dryc::compare_runs(clone_regression, first));
    assert(!brief.steps.empty());
    assert(!brief.stop_conditions.empty());
    const auto brief_json = dryc::agent_brief_json(brief);
    assert(brief_json.find("dryc mission start") != std::string::npos);
    assert(brief_json.find("dryc mission gate") != std::string::npos);
    assert(brief_json.find("Never run dryc mission accept") != std::string::npos);
    assert(brief_json.find("Never run dryc baseline") != std::string::npos);
    assert(brief_json.find(first.run_id) != std::string::npos);
    assert(brief_json.find(clone_regression_report.analysis_fingerprint) != std::string::npos);
    assert(brief_json.find("analysis_settings") != std::string::npos);

    // The project verification contract is deterministic input, not LLM prose.
    fs::create_directories(root / ".dryc");
    std::ofstream(root / ".dryc" / "config")
        << "build = printf build-ok\\n\n"
        << "test = printf test-ok\\n\n";
    const auto config = dryc::load_verification_config(root);
    assert(config.commands.size() == 2);
    const auto verification = dryc::run_verification(root, config);
    assert(verification.passed);
    assert(verification.level == dryc::VerificationLevel::test_verified);
    assert(verification.commands.size() == 2);
    assert(dryc::verification_json(verification).find("test-ok") != std::string::npos);
    dryc::save_evidence(verification);
    assert(fs::exists(root / ".dryc" / "evidence" /
                      (verification.evidence_id + ".json")));

    dryc::GateResult gate;
    gate.guard = strict_guard;
    gate.verification = verification;
    gate.passed = gate.guard.passed && gate.verification.passed;
    assert(dryc::gate_json(gate).find("dryc.gate.v1") != std::string::npos);
    dryc::save_gate_evidence(gate);
    assert(fs::exists(root / ".dryc" / "evidence" /
                      (verification.evidence_id + ".gate.json")));

    assert(std::string(dryc::verification_level_name(
        dryc::VerificationLevel::structural_verified)) == "V3 structural");
    assert(std::string(dryc::baseline_state_name(
        dryc::BaselineState::unchanged)) == "unchanged");

    // Mission contracts are persisted repository-state constraints, not prose.
    // They must detect out-of-scope edits and only turn green when the target
    // improves, project pressure does not regress, authority stays intact, and
    // deterministic verification passes.
    const fs::path mission_root = fs::temp_directory_path() / "dryc-mission-cycle08";
    fs::remove_all(mission_root);
    fs::create_directories(mission_root);
    const char *mission_clone = R"C(
static int duplicate(int x) {
    int y = x + 1;
    y *= 2;
    if (y > 4) y -= 1;
    return y;
}
)C";
    std::ofstream(mission_root / "left.c") << mission_clone;
    std::ofstream(mission_root / "right.c") << mission_clone;
    fs::create_directories(mission_root / ".dryc");
    std::ofstream(mission_root / ".dryc" / "config")
        << "build = printf build-ok\n\n"
        << "test = printf test-ok\n\n";

    auto mission_options = options;
    mission_options.window_lines = 5;
    mission_options.minimum_nonblank_lines = 3;
    const auto mission_report = dryc::scan_tree(mission_root, mission_options);
    assert(!mission_report.findings.empty());
    const auto mission_baseline = dryc::snapshot_from_report(mission_report);
    dryc::save_baseline(mission_baseline);
    assert(dryc::baseline_generation(mission_root) == 1);

    const auto mission = dryc::create_mission(mission_report, mission_report.findings.front());
    dryc::save_mission(mission);
    assert(dryc::load_active_mission(mission_root).has_value());
    const auto mission_json = dryc::mission_json(mission);
    assert(mission_json.find("dryc.mission.v2") != std::string::npos);
    assert(mission_json.find("suggested_files") != std::string::npos);

    const auto unchanged_mission = dryc::check_mission(mission, mission_report);
    assert(!unchanged_mission.passed());
    assert(!unchanged_mission.target_improved);
    assert(unchanged_mission.scope_ok);

    std::ofstream(mission_root / "README.org") << "unauthorized mission drift\n";
    const auto drift_report = dryc::scan_tree(mission_root, mission_options);
    const auto drift = dryc::check_mission(mission, drift_report);
    assert(!drift.scope_ok);
    assert(!drift.out_of_scope_files.empty());
    fs::remove(mission_root / "README.org");

    std::ofstream(mission_root / "right.c")
        << "static int duplicate(int x) { return x + 1; }\n";
    const auto improved_report = dryc::scan_tree(mission_root, mission_options);
    const auto improved = dryc::check_mission(mission, improved_report);
    assert(improved.scope_ok);
    assert(improved.source_non_growing);
    assert(improved.clone_pressure_non_growing);
    assert(improved.target_improved);

    const auto mission_config = dryc::load_verification_config(mission_root);
    const auto mission_gate = dryc::gate_mission(mission, improved_report, mission_config);
    assert(mission_gate.passed);
    assert(dryc::mission_gate_json(mission_gate).find("dryc.mission-gate.v1") != std::string::npos);
    dryc::save_mission_gate_evidence(mission_gate);
    assert(fs::exists(mission_root / ".dryc" / "evidence" /
                      (mission_gate.evidence_id + ".mission.json")));
    assert(mission_gate.check.next_action.find("mission is green") != std::string::npos);

    // A green gate is a one-time approval over an exact project manifest.
    // Any edit after the gate, even inside the authorized surface, makes the
    // approval stale and requires verification again before acceptance.
    std::ofstream(mission_root / "right.c", std::ios::app) << "\n/* changed after green */\n";
    bool stale_green_rejected = false;
    try {
        dryc::accept_mission(mission);
    } catch (const std::runtime_error &error) {
        stale_green_rejected =
            std::string(error.what()).find("changed after the green") != std::string::npos;
    }
    assert(stale_green_rejected);

    std::ofstream(mission_root / "right.c")
        << "static int duplicate(int x) { return x + 1; }\n";
    const auto regated_report = dryc::scan_tree(mission_root, mission_options);
    const auto regated = dryc::gate_mission(mission, regated_report, mission_config);
    assert(regated.passed);
    dryc::accept_mission(mission);
    assert(!dryc::load_active_mission(mission_root).has_value());
    fs::remove_all(mission_root);

    fs::remove_all(root);
    std::cout << "dryc tests: ok\n";
    return 0;
}
