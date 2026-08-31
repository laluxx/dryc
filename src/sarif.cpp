#include "dryc/sarif.hpp"
#include "dryc/report.hpp"

#include <algorithm>
#include <filesystem>
#include <map>
#include <set>
#include <sstream>
#include <string_view>
#include <vector>

namespace dryc {
namespace {

std::string escape_json(std::string_view text) {
    std::string out;
    out.reserve(text.size());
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

std::string relative_uri(const std::filesystem::path &root,
                         const std::filesystem::path &path) {
    const auto base = std::filesystem::is_regular_file(root) ? root.parent_path() : root;
    std::error_code ec;
    const auto relative = std::filesystem::relative(path, base, ec);
    return (ec ? path : relative).generic_string();
}

std::vector<BaselineState> lifecycle(const ScanReport &report,
                                     const std::optional<RunSnapshot> &baseline) {
    std::vector<BaselineState> states(report.findings.size(), BaselineState::new_result);
    if (!baseline || baseline->analysis_fingerprint != report.analysis_fingerprint) {
        return states;
    }

    std::map<std::string, std::vector<std::size_t>> before_by_key;
    std::set<std::string> before_fingerprints(
        baseline->candidate_fingerprints.begin(), baseline->candidate_fingerprints.end());
    for (std::size_t i = 0;
         i < baseline->candidate_correspondence_keys.size() &&
         i < baseline->candidate_fingerprints.size(); ++i) {
        if (!baseline->candidate_correspondence_keys[i].empty()) {
            before_by_key[baseline->candidate_correspondence_keys[i]].push_back(i);
        }
    }

    std::map<std::string, std::vector<std::size_t>> current_by_key;
    for (std::size_t i = 0; i < report.findings.size(); ++i) {
        if (!report.findings[i].correspondence_key.empty()) {
            current_by_key[report.findings[i].correspondence_key].push_back(i);
        }
    }

    for (std::size_t i = 0; i < report.findings.size(); ++i) {
        const auto &finding = report.findings[i];
        if (before_fingerprints.contains(finding.fingerprint)) {
            states[i] = BaselineState::unchanged;
            continue;
        }
        const auto before = before_by_key.find(finding.correspondence_key);
        const auto current = current_by_key.find(finding.correspondence_key);
        if (before != before_by_key.end() && current != current_by_key.end() &&
            before->second.size() == 1 && current->second.size() == 1) {
            states[i] = BaselineState::updated;
        }
    }
    return states;
}

void render_location(std::ostringstream &out,
                     const ScanReport &report,
                     const CloneLocation &location,
                     std::size_t id) {
    out << "{\"id\":" << id
        << ",\"physicalLocation\":{\"artifactLocation\":{\"uri\":\""
        << escape_json(relative_uri(report.root, location.path))
        << "\"},\"region\":{\"startLine\":" << location.line_begin
        << ",\"endLine\":" << location.line_end << "}}}";
}

} // namespace

std::string sarif_json(const ScanReport &report,
                       const std::optional<RunSnapshot> &baseline) {
    const auto states = lifecycle(report, baseline);
    const bool comparable = baseline && baseline->analysis_fingerprint == report.analysis_fingerprint;

    std::ostringstream out;
    out << "{\n"
        << "  \"version\": \"2.1.0\",\n"
        << "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n"
        << "  \"runs\": [{\n"
        << "    \"tool\": {\"driver\": {\"name\": \"dryc\", \"version\": \"0.6.0\","
        << " \"rules\":[{\"id\":\"DRYC001\",\"name\":\"duplicateImplementation\","
        << "\"shortDescription\":{\"text\":\"Duplicated implementation or responsibility candidate\"}}]}},\n"
        << "    \"automationDetails\": {\"id\": \"dryc/"
        << escape_json(report.analysis_fingerprint) << "\"},\n";
    out << "    \"properties\": {\"sourceTreeFingerprint\": \""
        << escape_json(report.source_tree_fingerprint)
        << "\", \"analysisFingerprint\": \""
        << escape_json(report.analysis_fingerprint)
        << "\", \"duplicateSurfaceLines\": " << report.duplicate_surface_lines
        << ", \"candidateRemovableLines\": " << report.candidate_removable_lines << "},\n"
        << "    \"results\": [\n";

    for (std::size_t i = 0; i < report.findings.size(); ++i) {
        const auto &finding = report.findings[i];
        out << "      {\"ruleId\":\"DRYC001\",\"level\":\"note\","
            << "\"message\":{\"text\":\""
            << escape_json(finding.concept_label + ": " +
                           std::to_string(finding.locations.size()) +
                           " occurrences; ~" +
                           std::to_string(finding.estimated_removable_lines) +
                           " removable LOC") << "\"},";
        if (comparable) {
            out << "\"baselineState\":\"" << baseline_state_name(states[i]) << "\",";
        }
        out << "\"fingerprints\":{\"dryc/finding/v1\":\""
            << escape_json(finding.fingerprint) << "\"},"
            << "\"partialFingerprints\":{\"dryc/correspondence/v1\":\""
            << escape_json(finding.correspondence_key) << "\"},";

        if (!finding.locations.empty()) {
            out << "\"locations\":[";
            render_location(out, report, finding.locations.front(), 0);
            out << "],";
            if (finding.locations.size() > 1) {
                out << "\"relatedLocations\":[";
                for (std::size_t j = 1; j < finding.locations.size(); ++j) {
                    if (j > 1) out << ',';
                    render_location(out, report, finding.locations[j], j);
                }
                out << "],";
            }
        }

        out << "\"properties\":{\"kind\":\"" << kind_name(finding.kind)
            << "\",\"confidence\":" << finding.confidence
            << ",\"estimatedRemovableLines\":" << finding.estimated_removable_lines
            << ",\"signals\":[";
        for (std::size_t j = 0; j < finding.signals.size(); ++j) {
            if (j) out << ',';
            out << '"' << escape_json(finding.signals[j]) << '"';
        }
        out << "],\"riskFlags\":[";
        for (std::size_t j = 0; j < finding.risk_flags.size(); ++j) {
            if (j) out << ',';
            out << '"' << escape_json(finding.risk_flags[j]) << '"';
        }
        out << "]}}";
        if (i + 1 != report.findings.size()) out << ',';
        out << '\n';
    }
    out << "    ]\n  }]\n}\n";
    return out.str();
}

} // namespace dryc
