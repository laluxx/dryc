#include "dryc/oracle.hpp"

#include "dryc/fingerprint.hpp"

#include <algorithm>
#include <filesystem>
#include <iomanip>
#include <map>
#include <sstream>
#include <string_view>

namespace dryc {
namespace {

std::filesystem::path normalized(const std::filesystem::path &path) {
    std::error_code ec;
    auto value = std::filesystem::weakly_canonical(path, ec);
    if (!ec) return value;
    value = std::filesystem::absolute(path, ec);
    return ec ? path.lexically_normal() : value.lexically_normal();
}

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

std::string location_key(const CloneLocation &location) {
    return normalized(location.path).string() + ":" + std::to_string(location.line_begin) +
           ":" + std::to_string(location.line_end);
}

std::string identity_key(const CloneCluster &finding) {
    std::vector<std::string> locations;
    for (const auto &location : finding.locations) locations.push_back(location_key(location));
    std::sort(locations.begin(), locations.end());
    std::ostringstream out;
    out << kind_name(finding.kind) << '|';
    for (const auto &location : locations) out << location << ';';
    return out.str();
}

std::string content_key(const CloneCluster &finding) {
    std::vector<std::string> evidence;
    for (const auto kind : finding.evidence_kinds) evidence.push_back(kind_name(kind));
    std::sort(evidence.begin(), evidence.end());
    std::vector<std::string> signals = finding.signals;
    std::sort(signals.begin(), signals.end());
    std::vector<std::string> risks = finding.risk_flags;
    std::sort(risks.begin(), risks.end());
    std::vector<std::string> roles = finding.semantic_roles;
    std::sort(roles.begin(), roles.end());

    std::ostringstream out;
    out << finding.fingerprint << '|' << finding.correspondence_key << '|'
        << finding.concept_label << '|' << finding.lines << '|'
        << finding.estimated_removable_lines << '|' << std::setprecision(17)
        << finding.confidence << '|';
    for (const auto &value : evidence) out << "e:" << value << ';';
    for (const auto &value : signals) out << "s:" << value << ';';
    for (const auto &value : risks) out << "r:" << value << ';';
    for (const auto &value : roles) out << "q:" << value << ';';
    return out.str();
}

using FindingMap = std::map<std::string, std::string>;
FindingMap canonical(const ScanReport &report) {
    FindingMap result;
    for (const auto &finding : report.findings) {
        result[identity_key(finding)] = content_key(finding);
    }
    return result;
}

} // namespace

FindingGraphOracle compare_finding_graphs(const ScanReport &incremental,
                                          const ScanReport &clean) {
    FindingGraphOracle result;
    result.left_findings = incremental.findings.size();
    result.right_findings = clean.findings.size();
    const auto left = canonical(incremental);
    const auto right = canonical(clean);

    for (const auto &[identity, content] : left) {
        const auto it = right.find(identity);
        if (it == right.end()) result.extra.push_back(identity);
        else if (it->second != content) result.changed.push_back(identity);
    }
    for (const auto &[identity, content] : right) {
        (void)content;
        if (!left.contains(identity)) result.missing.push_back(identity);
    }
    result.equal = result.missing.empty() && result.extra.empty() && result.changed.empty() &&
                   incremental.duplicate_surface_lines == clean.duplicate_surface_lines &&
                   incremental.candidate_removable_lines == clean.candidate_removable_lines;

    std::vector<std::string> proof{
        "oracle-v1",
        std::to_string(result.left_findings),
        std::to_string(result.right_findings),
        std::to_string(incremental.duplicate_surface_lines),
        std::to_string(clean.duplicate_surface_lines),
        std::to_string(incremental.candidate_removable_lines),
        std::to_string(clean.candidate_removable_lines),
    };
    for (const auto &[identity, content] : left) proof.push_back("L:" + identity + "=" + content);
    for (const auto &[identity, content] : right) proof.push_back("R:" + identity + "=" + content);
    result.comparison_fingerprint = stable_fingerprint(proof);
    return result;
}

std::string finding_graph_oracle_json(const FindingGraphOracle &result) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"" << result.schema << "\",\n"
        << "  \"equal\":" << (result.equal ? "true" : "false") << ",\n"
        << "  \"incremental_findings\":" << result.left_findings << ",\n"
        << "  \"clean_findings\":" << result.right_findings << ",\n"
        << "  \"comparison_fingerprint\":\"" << escape_json(result.comparison_fingerprint) << "\",\n";
    const auto emit = [&](std::string_view name, const std::vector<std::string> &values) {
        out << "  \"" << name << "\":[";
        for (std::size_t i = 0; i < values.size(); ++i) {
            if (i) out << ',';
            out << '"' << escape_json(values[i]) << '"';
        }
        out << ']';
    };
    emit("missing", result.missing); out << ",\n";
    emit("extra", result.extra); out << ",\n";
    emit("changed", result.changed); out << "\n}";
    return out.str();
}


std::string scan_oracle_json(const ScanReport &report) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"dryc.incremental-oracle-run.v3\",\n"
        << "  \"root\":\"" << escape_json(report.root.string()) << "\",\n"
        << "  \"checked\":" << (report.incremental_oracle_checked ? "true" : "false") << ",\n"
        << "  \"equal\":" << (report.incremental_oracle_passed ? "true" : "false") << ",\n"
        << "  \"comparison_fingerprint\":\"" << escape_json(report.incremental_oracle_fingerprint) << "\",\n"
        << "  \"missing\":" << report.incremental_oracle_missing << ",\n"
        << "  \"extra\":" << report.incremental_oracle_extra << ",\n"
        << "  \"changed\":" << report.incremental_oracle_changed << ",\n"
        << "  \"finding_count\":" << report.findings.size() << ",\n"
        << "  \"verified_clone_surface\":" << report.duplicate_surface_lines << ",\n"
        << "  \"contributions\":{\"window_cache_hits\":" << report.window_cache_hits
        << ",\"window_cache_misses\":" << report.window_cache_misses
        << ",\"window_cache_writes\":" << report.window_cache_writes
        << ",\"token_cache_hits\":" << report.token_cache_hits
        << ",\"token_cache_misses\":" << report.token_cache_misses
        << ",\"anchor_cache_hits\":" << report.token_anchor_cache_hits
        << ",\"anchor_cache_misses\":" << report.token_anchor_cache_misses
        << ",\"semantic_tus_reused\":" << report.semantic.translation_units_reused
        << ",\"semantic_tus_reparsed\":" << report.semantic.translation_units_reparsed << "},\n"
        << "  \"retrieval_transaction\":{\"files_reused\":" << report.token_retrieval_files_reused
        << ",\"files_rebuilt\":" << report.token_retrieval_files_rebuilt
        << ",\"files_removed\":" << report.token_retrieval_files_removed
        << ",\"pairs_reconsidered\":" << report.token_retrieval_pairs_reconsidered
        << ",\"candidates_reused\":" << report.token_retrieval_candidates_reused
        << ",\"candidates_rebuilt\":" << report.token_retrieval_candidates_rebuilt
        << ",\"candidates_total\":" << report.token_retrieval_candidates_total
        << ",\"snapshot_loaded\":" << (report.token_retrieval_snapshot_loaded ? "true" : "false")
        << ",\"snapshot_written\":" << (report.token_retrieval_snapshot_written ? "true" : "false")
        << ",\"transaction_fingerprint\":\"" << escape_json(report.token_retrieval_transaction_fingerprint) << "\"},\n"
        << "  \"canonical_maintenance\":{\"contributions\":" << report.canonical_contributions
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
        << ",\"transaction_fingerprint\":\"" << escape_json(report.canonical_transaction_fingerprint) << "\"},\n"
        << "  \"frontier\":{\"graph_available\":" << (report.incremental_graph_available ? "true" : "false")
        << ",\"source_changes\":" << report.incremental_source_changes
        << ",\"affected_findings\":" << report.incremental_frontier_findings
        << ",\"planned_reusable_findings\":" << report.incremental_planned_reusable_findings << "}\n}";
    return out.str();
}

} // namespace dryc
