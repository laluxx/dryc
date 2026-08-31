#include "dryc/query.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace dryc {
namespace {

std::string lower(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char ch : text) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    return out;
}

bool contains_ci(std::string_view text, std::string_view needle) {
    return lower(text).find(lower(needle)) != std::string::npos;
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

template <class T>
void push_bounded(std::vector<T> &out, T value, std::size_t limit, bool &truncated) {
    if (out.size() < limit) out.push_back(std::move(value));
    else truncated = true;
}

bool function_matches(const FunctionFact &function, std::string_view term) {
    return contains_ci(function.name, term) || contains_ci(function.symbol_id, term) ||
           contains_ci(function.location.path.string(), term);
}

} // namespace

GraphQueryResult query_project_graph(const ProjectGraph &graph,
                                     std::string expression,
                                     std::size_t limit) {
    GraphQueryResult result;
    result.expression = std::move(expression);
    result.limit = limit;
    const auto colon = result.expression.find(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= result.expression.size()) {
        throw std::runtime_error(
            "graph query expects selector:term (file:, symbol:, finding:, calls:, called-by:, depends-on:, depended-by:)");
    }
    result.selector = lower(std::string_view(result.expression).substr(0, colon));
    result.term = result.expression.substr(colon + 1);

    if (result.selector == "file") {
        std::set<std::string> seen;
        for (const auto &file : graph.source_files) {
            if (!contains_ci(file.path.string(), result.term)) continue;
            if (seen.insert(file.path.string()).second)
                push_bounded(result.files, file.path, limit, result.truncated);
        }
        for (const auto &function : graph.functions) {
            if (!contains_ci(function.location.path.string(), result.term)) continue;
            push_bounded(result.functions,
                         GraphQueryFunction{function.name, function.symbol_id, function.location},
                         limit, result.truncated);
        }
        for (const auto &finding : graph.findings) {
            const bool match = std::any_of(finding.locations.begin(), finding.locations.end(),
                [&](const CloneLocation &location) { return contains_ci(location.path.string(), result.term); });
            if (match) push_bounded(result.finding_ids, finding.id, limit, result.truncated);
        }
    } else if (result.selector == "symbol") {
        for (const auto &function : graph.functions) {
            if (!function_matches(function, result.term)) continue;
            push_bounded(result.functions,
                         GraphQueryFunction{function.name, function.symbol_id, function.location},
                         limit, result.truncated);
        }
    } else if (result.selector == "finding") {
        std::size_t id = 0;
        try { id = static_cast<std::size_t>(std::stoull(result.term)); }
        catch (const std::exception &) { throw std::runtime_error("finding: expects a numeric id"); }
        const auto it = std::find_if(graph.findings.begin(), graph.findings.end(),
                                     [&](const GraphFinding &finding) { return finding.id == id; });
        if (it != graph.findings.end()) {
            result.finding_ids.push_back(id);
            for (const auto &location : it->locations)
                push_bounded(result.files, location.path, limit, result.truncated);
            for (const auto &role : it->semantic_roles) {
                const auto fn = std::find_if(graph.functions.begin(), graph.functions.end(),
                    [&](const FunctionFact &function) { return function.symbol_id == role; });
                if (fn != graph.functions.end()) {
                    push_bounded(result.functions,
                        GraphQueryFunction{fn->name, fn->symbol_id, fn->location}, limit, result.truncated);
                }
            }
        }
    } else if (result.selector == "calls" || result.selector == "called-by") {
        std::set<std::string> matched_symbols;
        for (const auto &function : graph.functions) {
            if (function_matches(function, result.term)) matched_symbols.insert(function.symbol_id);
        }
        for (const auto &edge : graph.call_edges) {
            const bool match = result.selector == "calls"
                ? matched_symbols.contains(edge.caller_symbol)
                : matched_symbols.contains(edge.callee_symbol);
            if (match) push_bounded(result.call_edges, edge, limit, result.truncated);
        }
    } else if (result.selector == "depends-on") {
        // Start from a translation unit and walk outward to the files it depends on.
        for (const auto &edge : graph.dependency_edges) {
            if (!contains_ci(edge.translation_unit.string(), result.term)) continue;
            push_bounded(result.dependency_edges, edge, limit, result.truncated);
        }
    } else if (result.selector == "depended-by") {
        // Start from a dependency/header and walk the reverse relation to its users.
        for (const auto &edge : graph.dependency_edges) {
            if (!contains_ci(edge.dependency.string(), result.term)) continue;
            push_bounded(result.dependency_edges, edge, limit, result.truncated);
        }
    } else {
        throw std::runtime_error("unknown graph query selector '" + result.selector + "'");
    }
    return result;
}

std::string graph_query_json(const GraphQueryResult &result) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"" << result.schema << "\",\n"
        << "  \"expression\":\"" << escape_json(result.expression) << "\",\n"
        << "  \"selector\":\"" << escape_json(result.selector) << "\",\n"
        << "  \"term\":\"" << escape_json(result.term) << "\",\n"
        << "  \"limit\":" << result.limit << ",\n"
        << "  \"truncated\":" << (result.truncated ? "true" : "false") << ",\n"
        << "  \"files\":[";
    for (std::size_t i = 0; i < result.files.size(); ++i) {
        if (i) out << ',';
        out << '"' << escape_json(result.files[i].string()) << '"';
    }
    out << "],\n  \"functions\":[";
    for (std::size_t i = 0; i < result.functions.size(); ++i) {
        if (i) out << ',';
        const auto &fn = result.functions[i];
        out << "{\"name\":\"" << escape_json(fn.name) << "\",\"symbol_id\":\""
            << escape_json(fn.symbol_id) << "\",\"path\":\""
            << escape_json(fn.location.path.string()) << "\",\"line_begin\":"
            << fn.location.line_begin << ",\"line_end\":" << fn.location.line_end << '}';
    }
    out << "],\n  \"finding_ids\":[";
    for (std::size_t i = 0; i < result.finding_ids.size(); ++i) {
        if (i) out << ',';
        out << result.finding_ids[i];
    }
    out << "],\n  \"call_edges\":[";
    for (std::size_t i = 0; i < result.call_edges.size(); ++i) {
        if (i) out << ',';
        const auto &edge = result.call_edges[i];
        out << "{\"caller\":\"" << escape_json(edge.caller_name) << "\",\"caller_symbol\":\""
            << escape_json(edge.caller_symbol) << "\",\"callee\":\"" << escape_json(edge.callee_name)
            << "\",\"callee_symbol\":\"" << escape_json(edge.callee_symbol) << "\"}";
    }
    out << "],\n  \"dependency_edges\":[";
    for (std::size_t i = 0; i < result.dependency_edges.size(); ++i) {
        if (i) out << ',';
        const auto &edge = result.dependency_edges[i];
        out << "{\"translation_unit\":\"" << escape_json(edge.translation_unit.string())
            << "\",\"dependency\":\"" << escape_json(edge.dependency.string())
            << "\",\"system\":" << (edge.system ? "true" : "false") << '}';
    }
    out << "]\n}";
    return out.str();
}

} // namespace dryc
