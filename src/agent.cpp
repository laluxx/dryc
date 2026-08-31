#include "dryc/agent.hpp"
#include "dryc/report.hpp"

#include <algorithm>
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

template <typename Range, typename Fn>
void json_array(std::ostringstream &out, const Range &values, Fn render) {
    out << '[';
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i) out << ',';
        render(out, values[i]);
    }
    out << ']';
}

} // namespace

AgentBrief make_agent_brief(const ScanReport &report,
                            const CloneCluster &target,
                            const RunDelta &delta) {
    AgentBrief brief;
    brief.root = report.root;
    brief.target = target;
    brief.regression_active = delta.available && delta.regressed();
    brief.regression = delta;
    brief.source_tree_fingerprint = report.source_tree_fingerprint;
    brief.analysis_fingerprint = report.analysis_fingerprint;
    brief.analysis_settings = report.settings;
    if (const auto baseline = load_baseline(report.root)) {
        brief.accepted_baseline_run_id = baseline->run_id;
    }

    for (const auto &location : target.locations) {
        if (std::find(brief.allowed_files.begin(), brief.allowed_files.end(), location.path) ==
            brief.allowed_files.end()) {
            brief.allowed_files.push_back(location.path);
        }
    }

    brief.rules = {
        "Work only on this duplication cluster and the minimum shared helper needed to remove it.",
        "Preserve behavior, public interfaces, diagnostics, and source semantics unless the task explicitly requires otherwise.",
        "Prefer deletion and reuse over new abstraction layers; a refactor that grows the implementation needs explicit justification.",
        "Do not perform unrelated cleanup, renaming, formatting, or feature work.",
        "Do not claim semantic equivalence from tests alone; report exactly which evidence was obtained.",
        "Never run dryc baseline or mutate .dryc baseline state; only a human or supervising system may accept a new baseline.",
        "Never run dryc mission accept; stop when dryc mission gate is green and hand control back to the supervisor.",
    };
    brief.steps = {
        "Run dryc mission start <target-id> before editing so scope and authority are snapshotted.",
        "Inspect every occurrence and its callers before editing.",
        "State the duplicated responsibility in one sentence.",
        "Choose one canonical owner for that responsibility.",
        "Make the smallest refactor that redirects the other occurrences to the canonical implementation.",
        "Build and run the project tests.",
        "Run dryc mission gate; do not broaden scope to make the gate pass.",
        "Stop immediately when the mission gate is green; supervisor acceptance is a separate authority step.",
        "Stop and explain if the patch cannot reduce duplication without changing behavior.",
    };
    brief.stop_conditions = {
        "A required edit escapes the allowed files and cannot be justified as the minimum shared helper.",
        "The build or tests regress.",
        "dryc reports a larger physical clone surface after the patch.",
        "Total implementation LOC grows under the strict compression contract without a user-approved reason.",
        "The transformation depends on uncertain aliasing, macro, volatile, concurrency, or ownership semantics.",
        "The analysis identity changes or dryc reports baseline-ledger integrity failure.",
    };
    return brief;
}

std::string agent_brief_json(const AgentBrief &brief) {
    std::ostringstream out;
    out << "{\n"
        << "  \"schema\": \"" << brief.schema << "\",\n"
        << "  \"root\": \"" << escape_json(brief.root.string()) << "\",\n"
        << "  \"mission\": \"compress one duplication cluster without changing behavior\",\n"
        << "  \"target\": {\"id\":" << brief.target.id
        << ",\"fingerprint\":\"" << escape_json(brief.target.fingerprint) << "\""
        << ",\"kind\":\"" << kind_name(brief.target.kind) << "\""
        << ",\"estimated_removable_lines\":" << brief.target.estimated_removable_lines
        << ",\"confidence\":" << brief.target.confidence
        << ",\"correspondence_key\":\"" << escape_json(brief.target.correspondence_key) << "\""
        << ",\"evidence_kinds\":[";
    for (std::size_t i = 0; i < brief.target.evidence_kinds.size(); ++i) {
        if (i) out << ',';
        out << '"' << kind_name(brief.target.evidence_kinds[i]) << '"';
    }
    out << "],\"signals\":[";
    for (std::size_t i = 0; i < brief.target.signals.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(brief.target.signals[i]) << '"';
    }
    out << "],\"risk_flags\":[";
    for (std::size_t i = 0; i < brief.target.risk_flags.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(brief.target.risk_flags[i]) << '"';
    }
    out << "],\"occurrences\":[";
    for (std::size_t i = 0; i < brief.target.locations.size(); ++i) {
        if (i) out << ',';
        const auto &loc = brief.target.locations[i];
        out << "{\"path\":\"" << escape_json(loc.path.string())
            << "\",\"line_begin\":" << loc.line_begin
            << ",\"line_end\":" << loc.line_end << '}';
    }
    out << "]},\n"
        << "  \"accepted_baseline_run_id\": \"" << escape_json(brief.accepted_baseline_run_id) << "\",\n"
        << "  \"source_tree_fingerprint\": \"" << escape_json(brief.source_tree_fingerprint) << "\",\n"
        << "  \"analysis_fingerprint\": \"" << escape_json(brief.analysis_fingerprint) << "\",\n"
        << "  \"analysis_settings\": " << analysis_settings_json(brief.analysis_settings) << ",\n"
        << "  \"regression_active\": " << (brief.regression_active ? "true" : "false") << ",\n"
        << "  \"regression\": " << delta_json(brief.regression) << ",\n"
        << "  \"allowed_files\": ";
    json_array(out, brief.allowed_files, [](auto &stream, const auto &path) {
        stream << '"' << escape_json(path.string()) << '"';
    });
    out << ",\n  \"rules\": ";
    json_array(out, brief.rules, [](auto &stream, const auto &value) {
        stream << '"' << escape_json(value) << '"';
    });
    out << ",\n  \"steps\": ";
    json_array(out, brief.steps, [](auto &stream, const auto &value) {
        stream << '"' << escape_json(value) << '"';
    });
    out << ",\n  \"stop_conditions\": ";
    json_array(out, brief.stop_conditions, [](auto &stream, const auto &value) {
        stream << '"' << escape_json(value) << '"';
    });
    out << "\n}";
    return out.str();
}

} // namespace dryc
