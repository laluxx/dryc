#include "dryc/finding_evidence.hpp"
#include "dryc/report.hpp"
#include "dryc/intelligence.hpp"

#include <algorithm>
#include <filesystem>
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

bool same_file(const std::filesystem::path &a, const std::filesystem::path &b) {
    std::error_code ec_a;
    std::error_code ec_b;
    const auto aa = std::filesystem::absolute(a, ec_a).lexically_normal();
    const auto bb = std::filesystem::absolute(b, ec_b).lexically_normal();
    return (ec_a ? a.lexically_normal() : aa) == (ec_b ? b.lexically_normal() : bb);
}

std::string lifecycle(const CloneCluster &finding,
                      const ScanReport &report,
                      const std::optional<RunSnapshot> &baseline) {
    if (!baseline) return "unbaselined";
    if (baseline->analysis_fingerprint != report.analysis_fingerprint) return "incompatible";
    for (const auto &fingerprint : baseline->candidate_fingerprints) {
        if (fingerprint == finding.fingerprint) return "unchanged";
    }
    std::size_t matches = 0;
    for (const auto &key : baseline->candidate_correspondence_keys) {
        if (key == finding.correspondence_key) ++matches;
    }
    return matches == 1 ? "updated" : "new";
}

} // namespace

std::string finding_evidence_json(const ScanReport &report,
                                  const FindingInspection &inspection,
                                  const std::optional<RunSnapshot> &baseline) {
    const auto &finding = inspection.finding;
    std::ostringstream out;
    out << "{\n"
        << "  \"schema\": \"dryc.finding-evidence.v5\",\n"
        << "  \"source_tree_fingerprint\": \""
        << escape_json(report.source_tree_fingerprint) << "\",\n"
        << "  \"analysis_fingerprint\": \""
        << escape_json(report.analysis_fingerprint) << "\",\n"
        << "  \"analysis_settings\": " << analysis_settings_json(report.settings) << ",\n"
        << "  \"baseline_run_id\": \""
        << escape_json(baseline ? baseline->run_id : std::string{}) << "\",\n"
        << "  \"baseline_state\": \""
        << lifecycle(finding, report, baseline) << "\",\n"
        << "  \"finding\": {\"id\":" << finding.id
        << ",\"kind\":\"" << kind_name(finding.kind)
        << "\",\"concept\":\"" << escape_json(finding.concept_label)
        << "\",\"fingerprint\":\"" << escape_json(finding.fingerprint)
        << "\",\"correspondence_key\":\"" << escape_json(finding.correspondence_key)
        << "\",\"confidence\":" << finding.confidence
        << ",\"estimated_removable_lines\":" << finding.estimated_removable_lines
        << ",\"signals\":[";
    for (std::size_t i = 0; i < finding.signals.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(finding.signals[i]) << '"';
    }
    out << "],\"risk_flags\":[";
    for (std::size_t i = 0; i < finding.risk_flags.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(finding.risk_flags[i]) << '"';
    }
    out << "]},\n"
        << "  \"inspection\": " << inspection_json(inspection) << ",\n"
        << "  \"macro_provenance\": [";

    bool first = true;
    for (const auto &provenance : report.semantic.token_provenance) {
        bool relevant = false;
        for (const auto &location : finding.locations) {
            if (same_file(provenance.path, location.path)) {
                relevant = true;
                break;
            }
        }
        if (!relevant) continue;
        if (!first) out << ',';
        first = false;
        out << "{\"path\":\"" << escape_json(provenance.path.string())
            << "\",\"spelled_tokens\":" << provenance.spelled_tokens
            << ",\"expanded_tokens\":" << provenance.expanded_tokens
            << ",\"macro_expansions\":" << provenance.macro_expansions
            << ",\"spelled_fingerprint\":\"" << escape_json(provenance.spelled_fingerprint)
            << "\",\"expanded_fingerprint\":\"" << escape_json(provenance.expanded_fingerprint)
            << "\",\"expansion_map_fingerprint\":\""
            << escape_json(provenance.expansion_map_fingerprint) << "\"}";
    }
    out << "],\n"
        << "  \"call_context\": [";
    bool first_edge = true;
    for (const auto &edge : report.semantic.call_edges) {
        const bool relevant = std::find(finding.semantic_roles.begin(),
                                        finding.semantic_roles.end(),
                                        edge.caller_symbol) != finding.semantic_roles.end() ||
                              std::find(finding.semantic_roles.begin(),
                                        finding.semantic_roles.end(),
                                        edge.callee_symbol) != finding.semantic_roles.end();
        if (!relevant) continue;
        if (!first_edge) out << ',';
        first_edge = false;
        out << "{\"caller_symbol\":\"" << escape_json(edge.caller_symbol)
            << "\",\"caller_name\":\"" << escape_json(edge.caller_name)
            << "\",\"callee_symbol\":\"" << escape_json(edge.callee_symbol)
            << "\",\"callee_name\":\"" << escape_json(edge.callee_name) << "\"}";
    }
    out << "],\n"
        << "  \"dependency_context\": [";
    bool first_dependency = true;
    for (const auto &edge : report.semantic.dependency_edges) {
        bool relevant = false;
        for (const auto &location : finding.locations) {
            if (same_file(edge.translation_unit, location.path) ||
                same_file(edge.dependency, location.path)) {
                relevant = true;
                break;
            }
        }
        if (!relevant) continue;
        if (!first_dependency) out << ',';
        first_dependency = false;
        out << "{\"translation_unit\":\"" << escape_json(edge.translation_unit.string())
            << "\",\"dependency\":\"" << escape_json(edge.dependency.string())
            << "\",\"system\":" << (edge.system ? "true" : "false") << "}";
    }
    out << "],\n"
        << "  \"parameter_flow\": [";
    bool first_flow = true;
    for (const auto &flow : report.semantic.parameter_flow) {
        const bool relevant = std::find(finding.semantic_roles.begin(),
                                        finding.semantic_roles.end(),
                                        flow.function_symbol) != finding.semantic_roles.end();
        if (!relevant) continue;
        if (!first_flow) out << ',';
        first_flow = false;
        out << "{\"function_symbol\":\"" << escape_json(flow.function_symbol)
            << "\",\"function_name\":\"" << escape_json(flow.function_name)
            << "\",\"parameter_name\":\"" << escape_json(flow.parameter_name)
            << "\",\"canonical_type\":\"" << escape_json(flow.canonical_type)
            << "\",\"whole_pointee_overwritten_on_all_paths\":" << (flow.whole_pointee_overwritten_on_all_paths ? "true" : "false")
            << ",\"read_before_whole_pointee_overwrite\":" << (flow.read_before_whole_pointee_overwrite ? "true" : "false")
            << ",\"escape_observed\":" << (flow.escape_observed ? "true" : "false")
            << ",\"model_complete\":" << (flow.model_complete ? "true" : "false")
            << ",\"model_completeness\":\"" << escape_json(flow.model_completeness) << "\"}";
    }
    const auto history = load_finding_history(report.root, finding.correspondence_key, 8);
    out << "],\n"
        << "  \"incremental\": {\"semantic_cache_hits\":" << report.semantic.semantic_cache_hits
        << ",\"semantic_cache_misses\":" << report.semantic.semantic_cache_misses
        << ",\"translation_units_reused\":" << report.semantic.translation_units_reused
        << ",\"translation_units_reparsed\":" << report.semantic.translation_units_reparsed << "},\n"
        << "  \"history\": [";
    for (std::size_t i = 0; i < history.size(); ++i) {
        if (i) out << ',';
        const auto &entry = history[i];
        out << "{\"run_id\":\"" << escape_json(entry.run_id)
            << "\",\"created_utc\":\"" << escape_json(entry.created_utc)
            << "\",\"state\":\"" << escape_json(entry.state)
            << "\",\"fingerprint\":\"" << escape_json(entry.fingerprint)
            << "\",\"occurrences\":" << entry.occurrences
            << ",\"estimated_removable_lines\":" << entry.estimated_removable_lines << "}";
    }
    out << "],\n"
        << "  \"claims\": ["
        << "\"candidate identity is deterministic for this analysis version\","
        << "\"macro provenance is descriptive evidence, not equivalence proof\","
        << "\"tests/build evidence are separate from clone evidence\","
        << "\"path-sensitive parameter facts are conservative preconditions, not whole-program equivalence proofs\","
        << "\"dependency context reflects compiler-observed preprocessing edges when native Clang evidence is available\""
        << "]\n}"
        ;
    return out.str();
}

} // namespace dryc
