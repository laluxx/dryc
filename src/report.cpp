#include "dryc/report.hpp"

#include <iomanip>
#include <sstream>
#include <string_view>

namespace dryc {
namespace {

std::string escape_json(std::string_view text) {
    std::string out;
    for (const char ch : text) {
        switch (ch) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(ch); break;
        }
    }
    return out;
}

} // namespace

std::string kind_name(CloneKind kind) {
    switch (kind) {
        case CloneKind::exact: return "exact";
        case CloneKind::lexical_normalized: return "lexical-normalized";
        case CloneKind::token_indexed: return "token-indexed";
        case CloneKind::ast_structural: return "ast-structural";
        case CloneKind::clang_type2: return "clang-type2";
        case CloneKind::knowledge_candidate: return "knowledge-candidate";
    }
    return "unknown";
}

std::string backend_name(AnalysisBackend backend) {
    switch (backend) {
        case AnalysisBackend::lexical: return "lexical";
        case AnalysisBackend::clang_ast: return "clang-ast";
    }
    return "unknown";
}

std::string analysis_settings_json(const AnalysisSettings &settings) {
    std::ostringstream out;
    out << "{"
        << "\"backend_request\":\"" << escape_json(settings.backend_request) << "\""
        << ",\"cache_enabled\":" << (settings.cache_enabled ? "true" : "false")
        << ",\"token_index_enabled\":" << (settings.token_index_enabled ? "true" : "false")
        << ",\"verify_incremental\":" << (settings.verify_incremental ? "true" : "false")
        << ",\"oracle_fail_closed\":" << (settings.oracle_fail_closed ? "true" : "false")
        << ",\"window_lines\":" << settings.window_lines
        << ",\"minimum_nonblank_lines\":" << settings.minimum_nonblank_lines
        << ",\"max_findings_display\":" << settings.max_findings_display
        << ",\"token_gram\":" << settings.token_gram
        << ",\"token_winnow\":" << settings.token_winnow
        << ",\"token_min_lines\":" << settings.token_min_lines
        << ",\"token_min_tokens\":" << settings.token_min_tokens
        << ",\"token_max_frequency\":" << settings.token_max_frequency
        << ",\"token_max_candidates\":" << settings.token_max_candidates
        << ",\"compilation_database_override\":\""
        << escape_json(settings.compilation_database_override.string()) << "\""
        << ",\"excluded_directories\":[";
    for (std::size_t i = 0; i < settings.excluded_directories.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(settings.excluded_directories[i]) << '"';
    }
    out << "],\"configuration_sources\":[";
    for (std::size_t i = 0; i < settings.configuration_sources.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(settings.configuration_sources[i]) << '"';
    }
    out << "]}";
    return out.str();
}

std::string report_json(const ScanReport &report) {
    std::ostringstream out;
    out << "{\n";
    out << "  \"root\": \"" << escape_json(report.root.string()) << "\",\n";
    out << "  \"files\": " << report.files.size() << ",\n";
    out << "  \"lines\": " << report.total_lines << ",\n";
    out << "  \"bytes\": " << report.total_bytes << ",\n";
    out << "  \"memory\": {\"peak_rss_bytes\":" << report.peak_rss_bytes << "},\n";
    out << "  \"source_tree_fingerprint\": \"" << escape_json(report.source_tree_fingerprint) << "\",\n";
    out << "  \"analysis_fingerprint\": \"" << escape_json(report.analysis_fingerprint) << "\",\n";
    out << "  \"settings\": " << analysis_settings_json(report.settings) << ",\n";
    out << "  \"duplicate_surface_lines\": " << report.duplicate_surface_lines << ",\n";
    out << "  \"candidate_removable_lines\": " << report.candidate_removable_lines << ",\n";
    out << "  \"findings_total\": " << report.findings.size() << ",\n";
    out << "  \"clusters_shown\": " << report.clusters.size() << ",\n";
    out << "  \"token_index\": {\"tokens\": " << report.indexed_tokens
        << ", \"grams\": " << report.indexed_grams
        << ", \"anchors\": " << report.indexed_anchors
        << ", \"cache_hits\": " << report.token_cache_hits
        << ", \"cache_misses\": " << report.token_cache_misses
        << ", \"cache_writes\": " << report.token_cache_writes
        << ", \"anchor_cache_hits\": " << report.token_anchor_cache_hits
        << ", \"anchor_cache_misses\": " << report.token_anchor_cache_misses
        << ", \"anchor_cache_writes\": " << report.token_anchor_cache_writes
        << ", \"retrieval\": {\"files_reused\":" << report.token_retrieval_files_reused
        << ",\"files_rebuilt\":" << report.token_retrieval_files_rebuilt
        << ",\"files_removed\":" << report.token_retrieval_files_removed
        << ",\"pairs_reconsidered\":" << report.token_retrieval_pairs_reconsidered
        << ",\"candidates_reused\":" << report.token_retrieval_candidates_reused
        << ",\"candidates_rebuilt\":" << report.token_retrieval_candidates_rebuilt
        << ",\"candidates_total\":" << report.token_retrieval_candidates_total
        << ",\"snapshot_loaded\":" << (report.token_retrieval_snapshot_loaded ? "true" : "false")
        << ",\"snapshot_written\":" << (report.token_retrieval_snapshot_written ? "true" : "false")
        << ",\"transaction_fingerprint\":\""
        << escape_json(report.token_retrieval_transaction_fingerprint)
        << "\",\"generation\":\"" << escape_json(report.token_retrieval_generation) << "\"}},\n";
    out << "  \"lexical_contributions\": {\"window_cache_hits\": " << report.window_cache_hits
        << ", \"window_cache_misses\": " << report.window_cache_misses
        << ", \"window_cache_writes\": " << report.window_cache_writes << "},\n";
    out << "  \"canonical_maintenance\": {\"contributions\":" << report.canonical_contributions
        << ",\"components\":" << report.canonical_components
        << ",\"components_reused\":" << report.canonical_components_reused
        << ",\"components_rebuilt\":" << report.canonical_components_rebuilt
        << ",\"contributions_reused\":" << report.canonical_contributions_reused
        << ",\"contributions_rebuilt\":" << report.canonical_contributions_rebuilt
        << ",\"findings_reused\":" << report.canonical_findings_reused
        << ",\"findings_rebuilt\":" << report.canonical_findings_rebuilt
        << ",\"support_invalidations\":" << report.canonical_support_invalidations
        << ",\"snapshot_loaded\":" << (report.canonical_snapshot_loaded ? "true" : "false")
        << ",\"snapshot_written\":" << (report.canonical_snapshot_written ? "true" : "false")
        << ",\"transaction_fingerprint\":\"" << escape_json(report.canonical_transaction_fingerprint)
        << "\",\"generation\":\"" << escape_json(report.canonical_generation)
        << "\",\"support_records\":" << report.detector_support.size() << "},\n";
    out << "  \"detector_execution\":{\"lexical_fingerprint\":\""
        << escape_json(report.lexical_detector_fingerprint)
        << "\",\"semantic_fingerprint\":\"" << escape_json(report.semantic_detector_fingerprint)
        << "\",\"lexical_executed\":" << (report.lexical_detector_executed ? "true" : "false")
        << ",\"token_executed\":" << (report.token_detector_executed ? "true" : "false")
        << ",\"semantic_executed\":" << (report.semantic_detector_executed ? "true" : "false")
        << ",\"contributions_replayed\":" << report.detector_contributions_replayed
        << ",\"contributions_executed\":" << report.detector_contributions_executed
        << ",\"predicted_support\":" << report.detector_predicted_support
        << ",\"actual_support_invalidations\":" << report.canonical_support_invalidations
        << ",\"actual_contributions_rebuilt\":" << report.canonical_contributions_rebuilt
        << ",\"closure_authorized\":" << (report.detector_closure_authorized ? "true" : "false")
        << ",\"partial_execution\":" << (report.detector_partial_execution ? "true" : "false")
        << ",\"closure_fallback_reason\":\"" << escape_json(report.detector_closure_fallback_reason)
        << "\",\"semantic_support_sliced\":" << (report.semantic_support_sliced ? "true" : "false")
        << ",\"work\":{\"predicted_lexical_keys\":" << report.detector_predicted_lexical_keys
        << ",\"actual_lexical_keys\":" << report.detector_actual_lexical_keys
        << ",\"predicted_token_pairs\":" << report.detector_predicted_token_pairs
        << ",\"actual_token_pairs\":" << report.detector_actual_token_pairs
        << ",\"predicted_semantic_tus\":" << report.detector_predicted_semantic_tus
        << ",\"actual_semantic_tus\":" << report.detector_actual_semantic_tus
        << ",\"actual_native_bodies\":" << report.detector_actual_native_bodies << "}},\n";
    out << "  \"project_transaction\":{\"transaction_id\":\""
        << escape_json(report.project_transaction_id) << "\",\"retrieval_generation\":\""
        << escape_json(report.token_retrieval_generation) << "\",\"canonical_generation\":\""
        << escape_json(report.canonical_generation) << "\"},\n";
    out << "  \"incremental\": {\"graph_available\":"
        << (report.incremental_graph_available ? "true" : "false")
        << ",\"source_changes\":" << report.incremental_source_changes
        << ",\"frontier_findings\":" << report.incremental_frontier_findings
        << ",\"planned_reusable_findings\":" << report.incremental_planned_reusable_findings
        << ",\"oracle_checked\":" << (report.incremental_oracle_checked ? "true" : "false")
        << ",\"oracle_passed\":" << (report.incremental_oracle_passed ? "true" : "false")
        << ",\"oracle_missing\":" << report.incremental_oracle_missing
        << ",\"oracle_extra\":" << report.incremental_oracle_extra
        << ",\"oracle_changed\":" << report.incremental_oracle_changed
        << ",\"oracle_fingerprint\":\"" << escape_json(report.incremental_oracle_fingerprint) << "\"},\n";
    out << "  \"analysis\": {\n";
    out << "    \"backend\": \"" << backend_name(report.semantic.backend) << "\",\n";
    out << "    \"available\": " << (report.semantic.available ? "true" : "false") << ",\n";
    out << "    \"detail\": \"" << escape_json(report.semantic.backend_detail) << "\",\n";
    out << "    \"compilation_database\": \""
        << escape_json(report.semantic.compilation_database.string()) << "\",\n";
    out << "    \"compilation_database_fingerprint\": \""
        << escape_json(report.semantic.compilation_database_fingerprint) << "\",\n";
    out << "    \"toolchain_identity\": \""
        << escape_json(report.semantic.toolchain_identity) << "\",\n";
    out << "    \"translation_units\": " << report.semantic.translation_units << ",\n";
    out << "    \"functions\": " << report.semantic.functions.size() << ",\n";
    out << "    \"parameter_flow_facts\": " << report.semantic.parameter_flow.size() << ",\n";
    out << "    \"call_edges\": " << report.semantic.call_edges.size() << ",\n";
    out << "    \"dependency_edges\": " << report.semantic.dependency_edges.size() << ",\n";
    out << "    \"macro_expansions\": " << report.semantic.macro_expansions << ",\n";
    out << "    \"native_clone_groups\": " << report.semantic.native_clone_groups << ",\n";
    out << "    \"semantic_cache_hits\": " << report.semantic.semantic_cache_hits << ",\n";
    out << "    \"semantic_cache_misses\": " << report.semantic.semantic_cache_misses << ",\n";
    out << "    \"semantic_cache_writes\": " << report.semantic.semantic_cache_writes << ",\n";
    out << "    \"dependency_preflight_scans\": " << report.semantic.dependency_preflight_scans << ",\n";
    out << "    \"dependency_preflight_invalidations\": " << report.semantic.dependency_preflight_invalidations << ",\n";
    out << "    \"dependency_preflight_failures\": " << report.semantic.dependency_preflight_failures << ",\n";
    out << "    \"translation_units_reused\": " << report.semantic.translation_units_reused << ",\n";
    out << "    \"translation_units_reparsed\": " << report.semantic.translation_units_reparsed << ",\n";
    out << "    \"native_clone_tus_executed\": " << report.semantic.native_clone_tus_executed << ",\n";
    out << "    \"native_clone_tus_replayed\": " << report.semantic.native_clone_tus_replayed << ",\n";
    out << "    \"native_clone_bodies_considered\": " << report.semantic.native_clone_bodies_considered << ",\n";
    out << "    \"token_provenance_files\": " << report.semantic.token_provenance.size() << "\n";
    out << "  },\n";
    out << "  \"token_provenance\": [";
    for (std::size_t i = 0; i < report.semantic.token_provenance.size(); ++i) {
        const auto &fact = report.semantic.token_provenance[i];
        if (i) out << ", ";
        out << "{\"path\":\"" << escape_json(fact.path.string())
            << "\",\"spelled_tokens\":" << fact.spelled_tokens
            << ",\"expanded_tokens\":" << fact.expanded_tokens
            << ",\"macro_expansions\":" << fact.macro_expansions
            << ",\"spelled_fingerprint\":\"" << escape_json(fact.spelled_fingerprint)
            << "\",\"expanded_fingerprint\":\"" << escape_json(fact.expanded_fingerprint)
            << "\",\"expansion_map_fingerprint\":\""
            << escape_json(fact.expansion_map_fingerprint) << "\"}";
    }
    out << "],\n";
    out << "  \"parameter_flow\": [";
    for (std::size_t i = 0; i < report.semantic.parameter_flow.size(); ++i) {
        const auto &fact = report.semantic.parameter_flow[i];
        if (i) out << ", ";
        out << "{\"function_symbol\":\"" << escape_json(fact.function_symbol)
            << "\",\"function_name\":\"" << escape_json(fact.function_name)
            << "\",\"parameter_name\":\"" << escape_json(fact.parameter_name)
            << "\",\"canonical_type\":\"" << escape_json(fact.canonical_type)
            << "\",\"whole_pointee_overwritten_on_all_paths\":" << (fact.whole_pointee_overwritten_on_all_paths ? "true" : "false")
            << ",\"read_before_whole_pointee_overwrite\":" << (fact.read_before_whole_pointee_overwrite ? "true" : "false")
            << ",\"escape_observed\":" << (fact.escape_observed ? "true" : "false")
            << ",\"model_complete\":" << (fact.model_complete ? "true" : "false")
            << ",\"model_completeness\":\"" << escape_json(fact.model_completeness) << "\""
            << ",\"model_incompleteness_reasons\":[";
        for (std::size_t j = 0; j < fact.model_incompleteness_reasons.size(); ++j) {
            if (j) out << ',';
            out << '"' << escape_json(fact.model_incompleteness_reasons[j]) << '"';
        }
        out << "]}";
    }
    out << "],\n";
    out << "  \"call_graph\": [";
    for (std::size_t i = 0; i < report.semantic.call_edges.size(); ++i) {
        const auto &edge = report.semantic.call_edges[i];
        if (i) out << ", ";
        out << "{\"caller_symbol\":\"" << escape_json(edge.caller_symbol)
            << "\",\"caller_name\":\"" << escape_json(edge.caller_name)
            << "\",\"callee_symbol\":\"" << escape_json(edge.callee_symbol)
            << "\",\"callee_name\":\"" << escape_json(edge.callee_name) << "\"}";
    }
    out << "],\n";
    out << "  \"dependency_graph\": [";
    for (std::size_t i = 0; i < report.semantic.dependency_edges.size(); ++i) {
        const auto &edge = report.semantic.dependency_edges[i];
        if (i) out << ", ";
        out << "{\"translation_unit\":\"" << escape_json(edge.translation_unit.string())
            << "\",\"dependency\":\"" << escape_json(edge.dependency.string())
            << "\",\"system\":" << (edge.system ? "true" : "false")
            << ",\"content_identity\":\"" << escape_json(edge.content_identity) << "\"}";
    }
    out << "],\n";
    out << "  \"clusters\": [\n";
    for (std::size_t i = 0; i < report.clusters.size(); ++i) {
        const auto &cluster = report.clusters[i];
        out << "    {\"id\": " << cluster.id
            << ", \"kind\": \"" << kind_name(cluster.kind) << "\""
            << ", \"concept\": \"" << escape_json(cluster.concept_label) << "\""
            << ", \"fingerprint\": \"" << escape_json(cluster.fingerprint) << "\""
            << ", \"correspondence_key\": \"" << escape_json(cluster.correspondence_key) << "\""
            << ", \"lines\": " << cluster.lines
            << ", \"estimated_removable_lines\": " << cluster.estimated_removable_lines
            << ", \"confidence\": " << std::fixed << std::setprecision(2) << cluster.confidence
            << ", \"evidence_kinds\": [";
        for (std::size_t j = 0; j < cluster.evidence_kinds.size(); ++j) {
            if (j) out << ", ";
            out << '"' << kind_name(cluster.evidence_kinds[j]) << '"';
        }
        out << "], \"signals\": [";
        for (std::size_t j = 0; j < cluster.signals.size(); ++j) {
            if (j) out << ", ";
            out << '"' << escape_json(cluster.signals[j]) << '"';
        }
        out << "], \"risk_flags\": [";
        for (std::size_t j = 0; j < cluster.risk_flags.size(); ++j) {
            if (j) out << ", ";
            out << '"' << escape_json(cluster.risk_flags[j]) << '"';
        }
        out << "], \"locations\": [";
        for (std::size_t j = 0; j < cluster.locations.size(); ++j) {
            const auto &loc = cluster.locations[j];
            out << "{\"path\": \"" << escape_json(loc.path.string()) << "\""
                << ", \"line_begin\": " << loc.line_begin
                << ", \"line_end\": " << loc.line_end << "}";
            if (j + 1 != cluster.locations.size()) out << ", ";
        }
        out << "]}";
        if (i + 1 != report.clusters.size()) out << ',';
        out << '\n';
    }
    out << "  ]\n}";
    return out.str();
}

std::string dependency_graph_json(const ScanReport &report, bool include_system) {
    std::ostringstream out;
    out << "{\n  \"schema\": \"dryc.dependencies.v1\",\n";
    out << "  \"backend\": \"" << backend_name(report.semantic.backend) << "\",\n";
    out << "  \"analysis_settings\": " << analysis_settings_json(report.settings) << ",\n";
    out << "  \"translation_units\": " << report.semantic.translation_units << ",\n";
    out << "  \"edges\": [\n";
    bool first = true;
    for (const auto &edge : report.semantic.dependency_edges) {
        if (edge.system && !include_system) continue;
        if (!first) out << ",\n";
        first = false;
        out << "    {\"translation_unit\":\"" << escape_json(edge.translation_unit.string())
            << "\",\"dependency\":\"" << escape_json(edge.dependency.string())
            << "\",\"system\":" << (edge.system ? "true" : "false")
            << ",\"content_identity\":\"" << escape_json(edge.content_identity) << "\"}";
    }
    if (!first) out << '\n';
    out << "  ]\n}";
    return out.str();
}

} // namespace dryc
