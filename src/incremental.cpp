#include "dryc/incremental.hpp"

#include "dryc/fingerprint.hpp"

#include <algorithm>
#include <fstream>
#include <map>
#include <set>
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

bool ignored_directory(const ProjectGraph &graph, const std::filesystem::path &path) {
    const std::string name = path.filename().string();
    if (name == ".git" || name == ".dryc" || name == ".cache" || name == "build" ||
        name == "out" || name == "dist" || name == "node_modules") return true;
    if (name.rfind("cmake-build-", 0) == 0 || name.rfind("build-", 0) == 0) return true;
    return std::find(graph.excluded_directories.begin(), graph.excluded_directories.end(), name) !=
           graph.excluded_directories.end();
}

bool tracked_source(const std::filesystem::path &path) {
    const auto ext = path.extension().string();
    return ext == ".c" || ext == ".h";
}

std::map<std::string, std::pair<std::filesystem::path, std::string>> current_sources(
    const ProjectGraph &graph) {
    std::map<std::string, std::pair<std::filesystem::path, std::string>> result;
    std::error_code ec;
    const auto root = normalized(graph.root);
    if (std::filesystem::is_regular_file(root, ec)) {
        if (tracked_source(root)) result.emplace(root.string(), std::make_pair(root, file_fingerprint(root)));
        return result;
    }
    ec.clear();
    for (std::filesystem::recursive_directory_iterator it(root, ec), end; it != end && !ec; it.increment(ec)) {
        if (it->is_directory(ec) && ignored_directory(graph, it->path())) {
            it.disable_recursion_pending();
            continue;
        }
        if (!it->is_regular_file(ec) || !tracked_source(it->path())) continue;
        const auto path = normalized(it->path());
        try {
            result.emplace(path.string(), std::make_pair(path, file_fingerprint(path)));
        } catch (const std::exception &) {
            // A racing/unreadable file must not be silently assumed unchanged.
            result.emplace(path.string(), std::make_pair(path, "unreadable"));
        }
    }
    return result;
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

} // namespace

const char *source_change_kind_name(SourceChangeKind kind) {
    switch (kind) {
        case SourceChangeKind::added: return "added";
        case SourceChangeKind::modified: return "modified";
        case SourceChangeKind::removed: return "removed";
    }
    return "modified";
}

IncrementalPlan build_incremental_plan(const std::filesystem::path &root,
                                       const ProjectGraph &graph,
                                       std::size_t call_depth) {
    IncrementalPlan plan;
    plan.root = normalized(root);
    plan.graph_available = true;
    plan.graph_was_fresh = project_graph_is_fresh(graph);
    plan.call_depth = call_depth;
    plan.total_findings = graph.findings.size();
    plan.total_call_edges = graph.call_edges.size();
    plan.total_detector_support = graph.detector_support.size();
    plan.last_execution = graph.detector_execution;
    {
        std::set<std::string> unique_symbols;
        for (const auto &function : graph.functions) {
            if (!function.symbol_id.empty()) unique_symbols.insert(function.symbol_id);
        }
        plan.total_symbols = unique_symbols.size();
    }

    std::map<std::string, SourceFile> old;
    for (const auto &file : graph.source_files) old.emplace(normalized(file.path).string(), file);
    const auto current = current_sources(graph);

    std::set<std::string> changed_paths;
    for (const auto &[key, file] : old) {
        const auto now = current.find(key);
        if (now == current.end()) {
            plan.source_changes.push_back({SourceChangeKind::removed, normalized(file.path),
                                           file.content_fingerprint, {}});
            changed_paths.insert(key);
        } else if (now->second.second != file.content_fingerprint) {
            plan.source_changes.push_back({SourceChangeKind::modified, now->second.first,
                                           file.content_fingerprint, now->second.second});
            changed_paths.insert(key);
        }
    }
    for (const auto &[key, file] : current) {
        if (old.contains(key)) continue;
        plan.source_changes.push_back({SourceChangeKind::added, file.first, {}, file.second});
        changed_paths.insert(key);
    }
    std::sort(plan.source_changes.begin(), plan.source_changes.end(), [](const auto &a, const auto &b) {
        return a.path.string() < b.path.string();
    });

    std::set<std::string> affected_tu_keys;
    std::set<std::string> known_tus;
    for (const auto &edge : graph.dependency_edges) known_tus.insert(normalized(edge.translation_unit).string());
    for (const auto &file : graph.source_files) {
        if (file.path.extension() == ".c") known_tus.insert(normalized(file.path).string());
    }
    plan.total_translation_units = known_tus.size();

    bool added_header = false;
    bool changed_header = false;
    for (const auto &change : plan.source_changes) {
        const auto key = normalized(change.path).string();
        if (change.path.extension() == ".c") affected_tu_keys.insert(key);
        if (change.path.extension() == ".h") {
            changed_header = true;
            if (change.kind == SourceChangeKind::added) added_header = true;
        }
    }
    for (const auto &edge : graph.dependency_edges) {
        const auto dep = normalized(edge.dependency).string();
        const auto tu = normalized(edge.translation_unit).string();
        if (changed_paths.contains(dep) || changed_paths.contains(tu)) affected_tu_keys.insert(tu);
    }
    if (changed_header && graph.backend != "clang-ast" && !known_tus.empty()) {
        // A lexical graph has no compiler-observed header reachability. Treat any
        // header edit as potentially affecting every known translation unit rather
        // than presenting a falsely precise frontier.
        affected_tu_keys.insert(known_tus.begin(), known_tus.end());
        plan.conservative_reasons.push_back(
            "header changed without native dependency truth; translation-unit frontier widened conservatively");
    } else if (added_header && !known_tus.empty()) {
        // A newly-created header can alter include resolution without modifying an
        // existing source/header (e.g. it shadows a later search-path entry).
        // Until a dependency-directive refresh proves otherwise, be conservative.
        affected_tu_keys.insert(known_tus.begin(), known_tus.end());
        plan.conservative_reasons.push_back(
            "new header may change include resolution; translation-unit frontier widened conservatively");
    }
    for (const auto &key : affected_tu_keys) plan.affected_translation_units.emplace_back(key);

    std::set<std::string> symbols;
    for (const auto &function : graph.functions) {
        const auto location = normalized(function.location.path).string();
        if (changed_paths.contains(location) || affected_tu_keys.contains(location)) {
            if (!function.symbol_id.empty()) symbols.insert(function.symbol_id);
        }
    }

    // Reverse-call closure: callers of an affected function are part of the semantic
    // frontier because changing the callee can change their refactoring context.
    std::set<std::string> frontier = symbols;
    for (std::size_t depth = 0; depth < call_depth && !frontier.empty(); ++depth) {
        std::set<std::string> next;
        for (const auto &edge : graph.call_edges) {
            if (!edge.callee_symbol.empty() && frontier.contains(edge.callee_symbol) &&
                !edge.caller_symbol.empty() && !symbols.contains(edge.caller_symbol)) {
                next.insert(edge.caller_symbol);
            }
        }
        symbols.insert(next.begin(), next.end());
        frontier = std::move(next);
    }
    plan.affected_symbols.assign(symbols.begin(), symbols.end());

    for (const auto &edge : graph.call_edges) {
        if (symbols.contains(edge.caller_symbol) || symbols.contains(edge.callee_symbol)) {
            ++plan.affected_call_edges;
        }
    }

    for (const auto &support : graph.detector_support) {
        bool affected = false;
        for (const auto &path : support.source_paths) {
            const auto key = normalized(path).string();
            if (changed_paths.contains(key) || affected_tu_keys.contains(key)) { affected = true; break; }
        }
        if (!affected) affected = std::any_of(support.semantic_roles.begin(), support.semantic_roles.end(),
            [&](const std::string &role) { return symbols.contains(role); });
        if (affected) plan.affected_detector_support.push_back(support.support_identity);
    }
    std::sort(plan.affected_detector_support.begin(), plan.affected_detector_support.end());
    plan.affected_detector_support.erase(std::unique(plan.affected_detector_support.begin(),
        plan.affected_detector_support.end()), plan.affected_detector_support.end());

    for (const auto &finding : graph.findings) {
        bool affected = false;
        for (const auto &location : finding.locations) {
            const auto key = normalized(location.path).string();
            if (changed_paths.contains(key) || affected_tu_keys.contains(key)) {
                affected = true;
                break;
            }
        }
        if (!affected) {
            affected = std::any_of(finding.semantic_roles.begin(), finding.semantic_roles.end(),
                                   [&](const std::string &role) { return symbols.contains(role); });
        }
        if (affected) plan.affected_findings.push_back(finding.id);
        else plan.reusable_findings.push_back(finding.id);
    }
    return plan;
}

IncrementalPlan inspect_incremental_plan(const std::filesystem::path &root,
                                         std::size_t call_depth) {
    const auto graph = load_project_graph(root);
    if (!graph) {
        IncrementalPlan plan;
        plan.root = normalized(root);
        plan.call_depth = call_depth;
        plan.conservative_reasons.push_back("no persisted project graph; run `dryc scan` first");
        return plan;
    }
    return build_incremental_plan(root, *graph, call_depth);
}

std::string incremental_plan_json(const IncrementalPlan &plan) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"" << plan.schema << "\",\n"
        << "  \"root\":\"" << escape_json(plan.root.string()) << "\",\n"
        << "  \"graph_available\":" << (plan.graph_available ? "true" : "false") << ",\n"
        << "  \"graph_was_fresh\":" << (plan.graph_was_fresh ? "true" : "false") << ",\n"
        << "  \"clean\":" << (plan.clean() ? "true" : "false") << ",\n"
        << "  \"call_depth\":" << plan.call_depth << ",\n"
        << "  \"totals\":{\"translation_units\":" << plan.total_translation_units
        << ",\"symbols\":" << plan.total_symbols
        << ",\"findings\":" << plan.total_findings
        << ",\"call_edges\":" << plan.total_call_edges
        << ",\"detector_support\":" << plan.total_detector_support << "},\n"
        << "  \"last_execution\":{\"lexical_executed\":"
        << (plan.last_execution.lexical_executed ? "true" : "false")
        << ",\"token_executed\":" << (plan.last_execution.token_executed ? "true" : "false")
        << ",\"semantic_executed\":" << (plan.last_execution.semantic_executed ? "true" : "false")
        << ",\"contributions_replayed\":" << plan.last_execution.contributions_replayed
        << ",\"contributions_executed\":" << plan.last_execution.contributions_executed
        << ",\"predicted_support\":" << plan.last_execution.predicted_support
        << ",\"actual_support_invalidations\":" << plan.last_execution.actual_support_invalidations
        << ",\"actual_contributions_rebuilt\":" << plan.last_execution.actual_contributions_rebuilt
        << ",\"closure_authorized\":" << (plan.last_execution.closure_authorized ? "true" : "false")
        << ",\"partial_execution\":" << (plan.last_execution.partial_execution ? "true" : "false")
        << ",\"closure_fallback_reason\":\"" << escape_json(plan.last_execution.closure_fallback_reason)
        << "\",\"semantic_support_sliced\":" << (plan.last_execution.semantic_support_sliced ? "true" : "false")
        << ",\"work\":{\"predicted_lexical_keys\":" << plan.last_execution.predicted_lexical_keys
        << ",\"actual_lexical_keys\":" << plan.last_execution.actual_lexical_keys
        << ",\"predicted_token_pairs\":" << plan.last_execution.predicted_token_pairs
        << ",\"actual_token_pairs\":" << plan.last_execution.actual_token_pairs
        << ",\"predicted_semantic_tus\":" << plan.last_execution.predicted_semantic_tus
        << ",\"actual_semantic_tus\":" << plan.last_execution.actual_semantic_tus
        << ",\"actual_native_bodies\":" << plan.last_execution.actual_native_bodies << "}},\n"
        << "  \"prediction\":{\"affected_support\":" << plan.affected_detector_support.size()
        << ",\"total_support\":" << plan.total_detector_support << "},\n"
        << "  \"source_changes\":[";
    for (std::size_t i = 0; i < plan.source_changes.size(); ++i) {
        if (i) out << ',';
        const auto &change = plan.source_changes[i];
        out << "{\"kind\":\"" << source_change_kind_name(change.kind)
            << "\",\"path\":\"" << escape_json(change.path.string())
            << "\",\"before\":\"" << escape_json(change.before_fingerprint)
            << "\",\"after\":\"" << escape_json(change.after_fingerprint) << "\"}";
    }
    out << "],\n  \"affected_translation_units\":[";
    for (std::size_t i = 0; i < plan.affected_translation_units.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(plan.affected_translation_units[i].string()) << '"';
    }
    out << "],\n  \"affected_symbols\":[";
    for (std::size_t i = 0; i < plan.affected_symbols.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(plan.affected_symbols[i]) << '"';
    }
    out << "],\n  \"affected_detector_support\":[";
    for (std::size_t i = 0; i < plan.affected_detector_support.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(plan.affected_detector_support[i]) << '"';
    }
    out << "],\n  \"affected_findings\":[";
    for (std::size_t i = 0; i < plan.affected_findings.size(); ++i) {
        if (i) out << ',';
        out << plan.affected_findings[i];
    }
    out << "],\n  \"reusable_findings\":[";
    for (std::size_t i = 0; i < plan.reusable_findings.size(); ++i) {
        if (i) out << ',';
        out << plan.reusable_findings[i];
    }
    out << "],\n  \"affected_call_edges\":" << plan.affected_call_edges
        << ",\n  \"conservative_reasons\":[";
    for (std::size_t i = 0; i < plan.conservative_reasons.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(plan.conservative_reasons[i]) << '"';
    }
    out << "]\n}";
    return out.str();
}

} // namespace dryc
