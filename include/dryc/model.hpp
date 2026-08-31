#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace dryc {

struct SourceFile {
    std::filesystem::path path;
    std::size_t bytes{};
    std::size_t lines{};
    std::string content_fingerprint;
};

struct CloneLocation {
    std::filesystem::path path;
    std::size_t line_begin{};
    std::size_t line_end{};
};

enum class CloneKind {
    exact,
    lexical_normalized,
    token_indexed,
    ast_structural,
    clang_type2,
    knowledge_candidate,
};

enum class AnalysisBackend {
    lexical,
    clang_ast,
};

struct CloneCluster {
    std::size_t id{};
    CloneKind kind{CloneKind::exact};
    std::size_t lines{};
    std::size_t estimated_removable_lines{};
    double confidence{};
    std::vector<CloneLocation> locations;
    std::string preview;
    std::string concept_label;
    std::string fingerprint;
    // Internal detector-contribution identity used by transactional canonical
    // maintenance. Unlike physical locations, this should survive harmless
    // line-number drift when the underlying contribution is unchanged.
    std::string support_identity;
    std::string correspondence_key;
    std::vector<CloneKind> evidence_kinds;
    std::vector<std::string> signals;
    std::vector<std::string> risk_flags;
    std::vector<std::string> semantic_roles;
};

struct DetectorContributionSupport {
    std::string support_identity;
    CloneKind kind{CloneKind::exact};
    std::vector<std::filesystem::path> source_paths;
    std::vector<std::string> semantic_roles;
};

struct TokenProvenanceFact {
    std::filesystem::path path;
    std::size_t spelled_tokens{};
    std::size_t expanded_tokens{};
    std::size_t macro_expansions{};
    std::string spelled_fingerprint;
    std::string expanded_fingerprint;
    std::string expansion_map_fingerprint;
};

struct CallEdge {
    std::string caller_symbol;
    std::string caller_name;
    std::string callee_symbol;
    std::string callee_name;
};

struct DependencyEdge {
    std::filesystem::path translation_unit;
    std::filesystem::path dependency;
    std::string content_identity;
    bool system{};
};

struct FunctionFact {
    std::string name;
    std::string symbol_id;
    std::string canonical_type;
    CloneLocation location;
    std::string fingerprint;
    std::string ast_fingerprint;
    std::string cfg_fingerprint;
    std::string call_fingerprint;
    std::string effect_fingerprint;
    std::size_t statement_nodes{};
    std::size_t cfg_blocks{};
    std::size_t cfg_edges{};
    std::size_t cyclomatic_complexity{};
    std::size_t call_sites{};
    std::size_t assignments{};
    std::size_t global_refs{};
    std::size_t macro_nodes{};
    bool touches_macro{};
    bool uses_indirect_call{};
    bool volatile_access{};
};


struct ParameterFlowFact {
    std::string function_symbol;
    std::string function_name;
    std::string parameter_name;
    std::string canonical_type;
    bool pointer_like{};
    bool whole_pointee_overwritten_on_all_paths{};
    bool read_before_whole_pointee_overwrite{};
    bool escape_observed{};
    bool model_complete{};
    std::string model_completeness{"not-applicable"};
    std::vector<std::string> model_incompleteness_reasons;
};

struct SemanticIndex {
    AnalysisBackend backend{AnalysisBackend::lexical};
    bool available{};
    std::string backend_detail;
    std::filesystem::path compilation_database;
    std::string compilation_database_fingerprint;
    std::string toolchain_identity;
    std::size_t translation_units{};
    std::size_t macro_expansions{};
    std::size_t native_clone_groups{};
    std::size_t semantic_cache_hits{};
    std::size_t semantic_cache_misses{};
    std::size_t semantic_cache_writes{};
    std::size_t translation_units_reused{};
    std::size_t translation_units_reparsed{};
    std::size_t dependency_preflight_scans{};
    std::size_t dependency_preflight_invalidations{};
    std::size_t dependency_preflight_failures{};
    // Cycle 19 native-work evidence. Reused/reparsed path lists make the
    // translation-unit slicing boundary auditable instead of inferred from counts.
    std::size_t native_clone_tus_executed{};
    std::size_t native_clone_tus_replayed{};
    std::size_t native_clone_bodies_considered{};
    std::vector<std::filesystem::path> translation_unit_paths_reused;
    std::vector<std::filesystem::path> translation_unit_paths_reparsed;
    std::vector<FunctionFact> functions;
    std::vector<ParameterFlowFact> parameter_flow;
    std::vector<CallEdge> call_edges;
    std::vector<DependencyEdge> dependency_edges;
    std::vector<TokenProvenanceFact> token_provenance;
    std::vector<CloneCluster> native_clones;
};


struct AnalysisSettings {
    std::string backend_request;
    bool cache_enabled{true};
    bool token_index_enabled{true};
    bool verify_incremental{};
    bool oracle_fail_closed{true};
    std::size_t window_lines{};
    std::size_t minimum_nonblank_lines{};
    std::size_t max_findings_display{};
    std::size_t token_gram{};
    std::size_t token_winnow{};
    std::size_t token_min_lines{};
    std::size_t token_min_tokens{};
    std::size_t token_max_frequency{};
    std::size_t token_max_candidates{};
    std::filesystem::path compilation_database_override;
    std::vector<std::string> excluded_directories;
    std::vector<std::string> configuration_sources;
};

struct ScanReport {
    std::filesystem::path root;
    AnalysisSettings settings;
    std::vector<SourceFile> files;
    // Full canonical finding set used for regression accounting, identity, and
    // machine reasoning. Presentation limits must never alter this set.
    std::vector<CloneCluster> findings;

    // Ranked presentation slice. Commands such as scan/inspect expose this
    // bounded view so terminal output stays usable on very large repositories.
    std::vector<CloneCluster> clusters;
    SemanticIndex semantic;
    std::size_t total_bytes{};
    std::size_t total_lines{};
    // Process high-water resident set captured at report finalization.
    std::size_t peak_rss_bytes{};
    std::string source_tree_fingerprint;
    std::string analysis_fingerprint;

    // Unique physical source lines participating in at least one canonical finding.
    // This is the stable regression metric: overlapping evidence counts once and
    // presentation limits are deliberately irrelevant.
    std::size_t duplicate_surface_lines{};

    // Sum of candidate-local deletion estimates. This is useful for ranking and
    // motivation, but may overlap and must not be treated as a proof of savings.
    std::size_t candidate_removable_lines{};

    // Dependency-light normalized token index statistics. These are diagnostic
    // facts about candidate retrieval, not quality claims.
    std::size_t indexed_tokens{};
    std::size_t indexed_grams{};
    std::size_t indexed_anchors{};
    std::size_t token_cache_hits{};
    std::size_t token_cache_misses{};
    std::size_t token_cache_writes{};
    std::size_t token_anchor_cache_hits{};
    std::size_t token_anchor_cache_misses{};
    std::size_t token_anchor_cache_writes{};
    std::size_t token_retrieval_files_reused{};
    std::size_t token_retrieval_files_rebuilt{};
    std::size_t token_retrieval_files_removed{};
    std::size_t token_retrieval_pairs_reconsidered{};
    std::size_t token_retrieval_candidates_reused{};
    std::size_t token_retrieval_candidates_rebuilt{};
    std::size_t token_retrieval_candidates_total{};
    bool token_retrieval_snapshot_loaded{};
    bool token_retrieval_snapshot_written{};
    std::string token_retrieval_transaction_fingerprint;
    std::string token_retrieval_generation;

    // Per-file lexical-window contribution shards. These are detector inputs,
    // not accepted findings; corrupt/missing shards are always rebuilt.
    std::size_t window_cache_hits{};
    std::size_t window_cache_misses{};
    std::size_t window_cache_writes{};

    // Canonical finding maintenance persists the support relation between raw
    // detector contributions and final fused findings. Reuse is transactional
    // and independently checked by the full-fusion oracle.
    std::size_t canonical_contributions{};
    std::size_t canonical_components{};
    std::size_t canonical_components_reused{};
    std::size_t canonical_components_rebuilt{};
    std::size_t canonical_contributions_reused{};
    std::size_t canonical_contributions_rebuilt{};
    std::size_t canonical_findings_reused{};
    std::size_t canonical_findings_rebuilt{};
    std::size_t canonical_support_invalidations{};
    bool canonical_snapshot_loaded{};
    bool canonical_snapshot_written{};
    std::string canonical_transaction_fingerprint;
    std::string canonical_generation;
    std::vector<DetectorContributionSupport> detector_support;
    std::string project_transaction_id;

    // Cycle 17 detector-execution evidence.  These fingerprints separate the
    // source-driven lexical/retrieval detector contract from compiler-model
    // inputs, allowing a persisted raw-contribution snapshot to be replayed
    // only when the corresponding detector inputs are proven unchanged.
    std::string lexical_detector_fingerprint;
    std::string semantic_detector_fingerprint;
    bool lexical_detector_executed{true};
    bool token_detector_executed{true};
    bool semantic_detector_executed{true};
    std::size_t detector_contributions_replayed{};
    std::size_t detector_contributions_executed{};
    std::size_t detector_predicted_support{};
    // Cycle 19 detector-work budgets. Predicted values describe the persisted
    // dirty frontier before current detector work; actual values are measured
    // work units, not contribution/output counts.
    std::size_t detector_predicted_lexical_keys{};
    std::size_t detector_actual_lexical_keys{};
    std::size_t detector_predicted_token_pairs{};
    std::size_t detector_actual_token_pairs{};
    std::size_t detector_predicted_semantic_tus{};
    std::size_t detector_actual_semantic_tus{};
    std::size_t detector_actual_native_bodies{};
    // Cycle 18: reverse-support closure can authorize contribution-level replay
    // across a dirty source scan.  `partial_execution` means at least one detector
    // family replayed unaffected raw contributions while rebuilding the proven
    // affected closure.  Missing/corrupt evidence fails safe to full execution.
    bool detector_closure_authorized{};
    bool detector_partial_execution{};
    bool semantic_support_sliced{};
    std::string detector_closure_fallback_reason;

    // Incremental correctness/evidence. The persisted project graph supplies
    // the reconsideration frontier; the oracle independently recomputes the
    // project with all acceleration disabled and compares canonical findings.
    bool incremental_graph_available{};
    std::size_t incremental_source_changes{};
    std::size_t incremental_frontier_findings{};
    std::size_t incremental_planned_reusable_findings{};
    bool incremental_oracle_checked{};
    bool incremental_oracle_passed{};
    std::size_t incremental_oracle_missing{};
    std::size_t incremental_oracle_extra{};
    std::size_t incremental_oracle_changed{};
    std::string incremental_oracle_fingerprint;

    // Cycle 01-03 compatibility alias. New code should use the explicit fields.
    std::size_t candidate_duplicate_lines{};
};

} // namespace dryc
