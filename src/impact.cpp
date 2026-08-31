#include "dryc/impact.hpp"
#include "dryc/report.hpp"

#include <algorithm>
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

bool same_path(const std::filesystem::path &a, const std::filesystem::path &b) {
    return normalized(a) == normalized(b);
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

ImpactReport analyze_impact(const ScanReport &report,
                            const std::filesystem::path &target,
                            std::size_t call_depth) {
    ImpactReport result;
    const auto root = std::filesystem::is_regular_file(report.root)
        ? report.root.parent_path() : report.root;
    result.target = target.is_absolute() ? target : root / target;
    result.target = normalized(result.target);
    result.analysis_settings = report.settings;
    result.dependency_graph_available =
        report.semantic.available && report.semantic.backend == AnalysisBackend::clang_ast;

    std::set<std::filesystem::path> tus;
    if (result.target.extension() == ".c") tus.insert(result.target);
    for (const auto &edge : report.semantic.dependency_edges) {
        if (same_path(edge.dependency, result.target) ||
            same_path(edge.translation_unit, result.target)) {
            tus.insert(normalized(edge.translation_unit));
        }
    }
    result.translation_units.assign(tus.begin(), tus.end());

    std::set<std::string> symbols;
    for (const auto &function : report.semantic.functions) {
        const bool in_target = same_path(function.location.path, result.target);
        const bool in_tu = std::any_of(result.translation_units.begin(),
            result.translation_units.end(), [&](const auto &tu) {
                return same_path(function.location.path, tu);
            });
        if (!in_target && !in_tu) continue;
        result.functions.push_back(function.name);
        if (!function.symbol_id.empty()) symbols.insert(function.symbol_id);
    }
    std::sort(result.functions.begin(), result.functions.end());
    result.functions.erase(std::unique(result.functions.begin(), result.functions.end()),
                           result.functions.end());

    std::set<std::string> frontier = symbols;
    for (std::size_t depth = 0; depth < call_depth && !frontier.empty(); ++depth) {
        std::set<std::string> next;
        for (const auto &edge : report.semantic.call_edges) {
            if (frontier.contains(edge.callee_symbol) && !edge.caller_symbol.empty() &&
                !symbols.contains(edge.caller_symbol)) next.insert(edge.caller_symbol);
        }
        symbols.insert(next.begin(), next.end());
        frontier = std::move(next);
    }
    for (const auto &function : report.semantic.functions) {
        if (symbols.contains(function.symbol_id)) result.functions.push_back(function.name);
    }
    std::sort(result.functions.begin(), result.functions.end());
    result.functions.erase(std::unique(result.functions.begin(), result.functions.end()), result.functions.end());

    for (const auto &edge : report.semantic.call_edges) {
        if (symbols.contains(edge.caller_symbol) || symbols.contains(edge.callee_symbol)) {
            ++result.call_edges;
        }
    }

    for (const auto &finding : report.findings) {
        const bool relevant = std::any_of(finding.locations.begin(), finding.locations.end(),
            [&](const CloneLocation &location) {
                if (same_path(location.path, result.target)) return true;
                return std::any_of(result.translation_units.begin(),
                    result.translation_units.end(), [&](const auto &tu) {
                        return same_path(location.path, tu);
                    });
            });
        if (relevant) result.finding_ids.push_back(finding.id);
    }
    return result;
}


ImpactReport analyze_impact(const ProjectGraph &graph,
                            const std::filesystem::path &target,
                            std::size_t call_depth) {
    ImpactReport result;
    const auto root = std::filesystem::is_regular_file(graph.root)
        ? graph.root.parent_path() : graph.root;
    result.target = target.is_absolute() ? target : root / target;
    result.target = normalized(result.target);
    result.dependency_graph_available = graph.backend == "clang" || graph.backend == "clang-ast";

    std::set<std::filesystem::path> tus;
    if (result.target.extension() == ".c") tus.insert(result.target);
    for (const auto &edge : graph.dependency_edges) {
        if (same_path(edge.dependency, result.target) ||
            same_path(edge.translation_unit, result.target)) {
            tus.insert(normalized(edge.translation_unit));
        }
    }
    result.translation_units.assign(tus.begin(), tus.end());

    std::set<std::string> symbols;
    for (const auto &function : graph.functions) {
        const bool in_target = same_path(function.location.path, result.target);
        const bool in_tu = std::any_of(result.translation_units.begin(),
            result.translation_units.end(), [&](const auto &tu) {
                return same_path(function.location.path, tu);
            });
        if (!in_target && !in_tu) continue;
        result.functions.push_back(function.name);
        if (!function.symbol_id.empty()) symbols.insert(function.symbol_id);
    }
    std::sort(result.functions.begin(), result.functions.end());
    result.functions.erase(std::unique(result.functions.begin(), result.functions.end()),
                           result.functions.end());

    std::set<std::string> frontier = symbols;
    for (std::size_t depth = 0; depth < call_depth && !frontier.empty(); ++depth) {
        std::set<std::string> next;
        for (const auto &edge : graph.call_edges) {
            if (frontier.contains(edge.callee_symbol) && !edge.caller_symbol.empty() &&
                !symbols.contains(edge.caller_symbol)) next.insert(edge.caller_symbol);
        }
        symbols.insert(next.begin(), next.end());
        frontier = std::move(next);
    }
    for (const auto &function : graph.functions) {
        if (symbols.contains(function.symbol_id)) result.functions.push_back(function.name);
    }
    std::sort(result.functions.begin(), result.functions.end());
    result.functions.erase(std::unique(result.functions.begin(), result.functions.end()), result.functions.end());

    for (const auto &edge : graph.call_edges) {
        if (symbols.contains(edge.caller_symbol) || symbols.contains(edge.callee_symbol)) ++result.call_edges;
    }
    for (const auto &finding : graph.findings) {
        const bool relevant = std::any_of(finding.locations.begin(), finding.locations.end(),
            [&](const CloneLocation &location) {
                if (same_path(location.path, result.target)) return true;
                return std::any_of(result.translation_units.begin(), result.translation_units.end(),
                    [&](const auto &tu) { return same_path(location.path, tu); });
            });
        if (relevant) result.finding_ids.push_back(finding.id);
    }
    return result;
}

std::string impact_json(const ImpactReport &impact) {
    std::ostringstream out;
    out << "{\n  \"schema\": \"dryc.impact.v1\",\n"
        << "  \"target\": \"" << escape_json(impact.target.string()) << "\",\n"
        << "  \"dependency_graph_available\": "
        << (impact.dependency_graph_available ? "true" : "false") << ",\n"
        << "  \"analysis_settings\": " << analysis_settings_json(impact.analysis_settings) << ",\n"
        << "  \"translation_units\": [";
    for (std::size_t i = 0; i < impact.translation_units.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(impact.translation_units[i].string()) << '"';
    }
    out << "],\n  \"functions\": [";
    for (std::size_t i = 0; i < impact.functions.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(impact.functions[i]) << '"';
    }
    out << "],\n  \"finding_ids\": [";
    for (std::size_t i = 0; i < impact.finding_ids.size(); ++i) {
        if (i) out << ',';
        out << impact.finding_ids[i];
    }
    out << "],\n  \"call_edges\": " << impact.call_edges << "\n}";
    return out.str();
}

} // namespace dryc
