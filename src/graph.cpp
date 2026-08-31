#include "dryc/graph.hpp"

#include "dryc/report.hpp"
#include "dryc/fingerprint.hpp"
#include "dryc/state.hpp"
#include "dryc/transaction.hpp"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string_view>

namespace dryc {
namespace {

std::filesystem::path legacy_graph_path(const std::filesystem::path &root) {
    return state_directory(root) / "graph-v1.idx";
}

std::filesystem::path legacy_graph_v2_directory(const std::filesystem::path &root) {
    return state_directory(root) / "graph-v2";
}

std::filesystem::path legacy_graph_v2_pointer(const std::filesystem::path &root) {
    return legacy_graph_v2_directory(root) / "current";
}

std::filesystem::path current_graph_path(const std::filesystem::path &root) {
    const auto transaction_graph = current_transaction_graph_path(root);
    if (!transaction_graph.empty()) return transaction_graph;
    std::ifstream pointer(legacy_graph_v2_pointer(root));
    std::string generation;
    if (pointer && std::getline(pointer, generation) && !generation.empty() &&
        generation.find('/') == std::string::npos && generation.find('\\') == std::string::npos) {
        return legacy_graph_v2_directory(root) / generation;
    }
    return legacy_graph_path(root);
}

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

std::size_t unique_dependency_targets(const ProjectGraph &graph) {
    std::set<std::string> keys;
    for (const auto &edge : graph.dependency_edges) {
        keys.insert(normalized(edge.dependency).string());
    }
    return keys.size();
}

std::size_t unique_callees(const ProjectGraph &graph) {
    std::set<std::string> keys;
    for (const auto &edge : graph.call_edges) {
        if (!edge.callee_symbol.empty()) keys.insert(edge.callee_symbol);
    }
    return keys.size();
}

std::size_t unique_finding_files(const ProjectGraph &graph) {
    std::set<std::string> keys;
    for (const auto &finding : graph.findings) {
        for (const auto &location : finding.locations) {
            keys.insert(normalized(location.path).string());
        }
    }
    return keys.size();
}

std::size_t unique_support_files(const ProjectGraph &graph) {
    std::set<std::string> keys;
    for (const auto &support : graph.detector_support) {
        for (const auto &path : support.source_paths) keys.insert(normalized(path).string());
    }
    return keys.size();
}

std::string graph_body(const ProjectGraph &graph) {
    std::ostringstream out;
    out << "root " << std::quoted(graph.root.string()) << '\n';
    out << "source " << std::quoted(graph.source_tree_fingerprint) << '\n';
    out << "analysis " << std::quoted(graph.analysis_fingerprint) << '\n';
    out << "backend " << std::quoted(graph.backend) << '\n';
    out << "H " << std::quoted(graph.detector_execution.lexical_fingerprint) << ' '
        << std::quoted(graph.detector_execution.semantic_fingerprint) << ' '
        << graph.detector_execution.lexical_executed << ' '
        << graph.detector_execution.token_executed << ' '
        << graph.detector_execution.semantic_executed << ' '
        << graph.detector_execution.contributions_replayed << ' '
        << graph.detector_execution.contributions_executed << ' '
        << graph.detector_execution.predicted_support << ' '
        << graph.detector_execution.actual_support_invalidations << ' '
        << graph.detector_execution.actual_contributions_rebuilt << ' '
        << graph.detector_execution.closure_authorized << ' '
        << graph.detector_execution.partial_execution << ' '
        << std::quoted(graph.detector_execution.closure_fallback_reason) << ' '
        << graph.detector_execution.predicted_lexical_keys << ' '
        << graph.detector_execution.actual_lexical_keys << ' '
        << graph.detector_execution.predicted_token_pairs << ' '
        << graph.detector_execution.actual_token_pairs << ' '
        << graph.detector_execution.predicted_semantic_tus << ' '
        << graph.detector_execution.actual_semantic_tus << ' '
        << graph.detector_execution.actual_native_bodies << ' '
        << graph.detector_execution.semantic_support_sliced << '\n';
    for (const auto &excluded : graph.excluded_directories) out << "X " << std::quoted(excluded) << '\n';
    for (const auto &file : graph.source_files) {
        out << "S " << std::quoted(file.path.string()) << ' ' << file.bytes << ' ' << file.lines
            << ' ' << std::quoted(file.content_fingerprint) << '\n';
    }
    for (const auto &function : graph.functions) {
        out << "F " << std::quoted(function.name) << ' ' << std::quoted(function.symbol_id) << ' '
            << std::quoted(function.location.path.string()) << ' ' << function.location.line_begin << ' '
            << function.location.line_end << '\n';
    }
    for (const auto &edge : graph.call_edges) {
        out << "C " << std::quoted(edge.caller_symbol) << ' ' << std::quoted(edge.caller_name) << ' '
            << std::quoted(edge.callee_symbol) << ' ' << std::quoted(edge.callee_name) << '\n';
    }
    for (const auto &edge : graph.dependency_edges) {
        out << "D " << std::quoted(edge.translation_unit.string()) << ' '
            << std::quoted(edge.dependency.string()) << ' ' << std::quoted(edge.content_identity) << ' '
            << edge.system << '\n';
    }
    for (const auto &support : graph.detector_support) {
        out << "U " << std::quoted(support.support_identity) << ' '
            << static_cast<int>(support.kind) << ' ' << support.source_paths.size() << ' '
            << support.semantic_roles.size() << '\n';
        for (const auto &path : support.source_paths) out << "P " << std::quoted(path.string()) << '\n';
        for (const auto &role : support.semantic_roles) out << "V " << std::quoted(role) << '\n';
    }
    for (const auto &finding : graph.findings) {
        out << "R " << finding.id << ' ' << std::quoted(finding.fingerprint) << ' '
            << std::quoted(finding.correspondence_key) << ' ' << std::quoted(finding.concept_label) << ' '
            << finding.locations.size() << ' ' << finding.semantic_roles.size() << '\n';
        for (const auto &location : finding.locations) {
            out << "L " << std::quoted(location.path.string()) << ' ' << location.line_begin << ' '
                << location.line_end << '\n';
        }
        for (const auto &role : finding.semantic_roles) out << "Q " << std::quoted(role) << '\n';
    }
    return out.str();
}

std::optional<ProjectGraph> parse_graph_body(std::istream &in, int version) {
    ProjectGraph graph;
    graph.schema = "dryc.project-graph.v" + std::to_string(version);
    GraphFinding *active = nullptr;
    DetectorContributionSupport *active_support = nullptr;
    std::size_t locations_left = 0;
    std::size_t roles_left = 0;
    std::size_t support_paths_left = 0;
    std::size_t support_roles_left = 0;
    std::string record;
    while (in >> record) {
        if (record == "root") {
            std::string value; in >> std::quoted(value); graph.root = value;
        } else if (record == "source") {
            in >> std::quoted(graph.source_tree_fingerprint);
        } else if (record == "analysis") {
            in >> std::quoted(graph.analysis_fingerprint);
        } else if (record == "backend") {
            in >> std::quoted(graph.backend);
        } else if (record == "H") {
            in >> std::quoted(graph.detector_execution.lexical_fingerprint)
               >> std::quoted(graph.detector_execution.semantic_fingerprint)
               >> graph.detector_execution.lexical_executed
               >> graph.detector_execution.token_executed
               >> graph.detector_execution.semantic_executed
               >> graph.detector_execution.contributions_replayed
               >> graph.detector_execution.contributions_executed
               >> graph.detector_execution.predicted_support
               >> graph.detector_execution.actual_support_invalidations
               >> graph.detector_execution.actual_contributions_rebuilt;
            if (version >= 5) {
                in >> graph.detector_execution.closure_authorized
                   >> graph.detector_execution.partial_execution
                   >> std::quoted(graph.detector_execution.closure_fallback_reason);
            }
            if (version >= 6) {
                in >> graph.detector_execution.predicted_lexical_keys
                   >> graph.detector_execution.actual_lexical_keys
                   >> graph.detector_execution.predicted_token_pairs
                   >> graph.detector_execution.actual_token_pairs
                   >> graph.detector_execution.predicted_semantic_tus
                   >> graph.detector_execution.actual_semantic_tus
                   >> graph.detector_execution.actual_native_bodies
                   >> graph.detector_execution.semantic_support_sliced;
            }
        } else if (record == "X") {
            std::string value; in >> std::quoted(value); graph.excluded_directories.push_back(std::move(value));
        } else if (record == "S") {
            SourceFile file;
            std::string path_text;
            in >> std::quoted(path_text) >> file.bytes >> file.lines >> std::quoted(file.content_fingerprint);
            file.path = path_text;
            graph.source_files.push_back(std::move(file));
        } else if (record == "F") {
            FunctionFact function;
            std::string path_text;
            in >> std::quoted(function.name) >> std::quoted(function.symbol_id) >> std::quoted(path_text)
               >> function.location.line_begin >> function.location.line_end;
            function.location.path = path_text;
            graph.functions.push_back(std::move(function));
        } else if (record == "C") {
            CallEdge edge;
            in >> std::quoted(edge.caller_symbol) >> std::quoted(edge.caller_name)
               >> std::quoted(edge.callee_symbol) >> std::quoted(edge.callee_name);
            graph.call_edges.push_back(std::move(edge));
        } else if (record == "D") {
            DependencyEdge edge;
            std::string tu;
            std::string dependency;
            in >> std::quoted(tu) >> std::quoted(dependency) >> std::quoted(edge.content_identity) >> edge.system;
            edge.translation_unit = tu;
            edge.dependency = dependency;
            graph.dependency_edges.push_back(std::move(edge));
        } else if (record == "U") {
            DetectorContributionSupport support;
            int kind = 0;
            std::size_t path_count = 0;
            std::size_t role_count = 0;
            in >> std::quoted(support.support_identity) >> kind >> path_count >> role_count;
            if (kind < static_cast<int>(CloneKind::exact) ||
                kind > static_cast<int>(CloneKind::knowledge_candidate) ||
                path_count > 100000 || role_count > 100000) return std::nullopt;
            support.kind = static_cast<CloneKind>(kind);
            graph.detector_support.push_back(std::move(support));
            active_support = &graph.detector_support.back();
            support_paths_left = path_count;
            support_roles_left = role_count;
            if (support_paths_left == 0 && support_roles_left == 0) active_support = nullptr;
        } else if (record == "P") {
            if (!active_support || support_paths_left == 0) return std::nullopt;
            std::string path_text; in >> std::quoted(path_text);
            active_support->source_paths.emplace_back(path_text);
            --support_paths_left;
            if (support_paths_left == 0 && support_roles_left == 0) active_support = nullptr;
        } else if (record == "V") {
            if (!active_support || support_roles_left == 0) return std::nullopt;
            std::string role; in >> std::quoted(role);
            active_support->semantic_roles.push_back(std::move(role));
            --support_roles_left;
            if (support_paths_left == 0 && support_roles_left == 0) active_support = nullptr;
        } else if (record == "R") {
            GraphFinding finding;
            std::size_t location_count = 0;
            std::size_t role_count = 0;
            in >> finding.id >> std::quoted(finding.fingerprint) >> std::quoted(finding.correspondence_key)
               >> std::quoted(finding.concept_label) >> location_count >> role_count;
            if (location_count > 100000 || role_count > 10000) return std::nullopt;
            graph.findings.push_back(std::move(finding));
            active = &graph.findings.back();
            locations_left = location_count;
            roles_left = role_count;
        } else if (record == "L") {
            if (!active || locations_left == 0) return std::nullopt;
            CloneLocation location;
            std::string path_text;
            in >> std::quoted(path_text) >> location.line_begin >> location.line_end;
            location.path = path_text;
            active->locations.push_back(std::move(location));
            --locations_left;
            if (locations_left == 0 && roles_left == 0) active = nullptr;
        } else if (record == "Q") {
            if (!active || roles_left == 0) return std::nullopt;
            std::string role;
            in >> std::quoted(role);
            active->semantic_roles.push_back(std::move(role));
            --roles_left;
            if (locations_left == 0 && roles_left == 0) active = nullptr;
        } else {
            return std::nullopt;
        }
        if (!in) return std::nullopt;
    }
    if (active || active_support || locations_left != 0 || roles_left != 0 ||
        support_paths_left != 0 || support_roles_left != 0 || graph.root.empty()) return std::nullopt;
    return graph;
}

std::string graph_checksum(std::string_view schema, std::string_view body) {
    return stable_fingerprint(std::vector<std::string>{std::string(schema), std::string(body)});
}

std::optional<ProjectGraph> load_graph_file(const std::filesystem::path &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::string magic; std::getline(in, magic);
    int version = 0;
    if (magic == "DRYC_PROJECT_GRAPH_V6") version = 6;
    else if (magic == "DRYC_PROJECT_GRAPH_V5") version = 5;
    else if (magic == "DRYC_PROJECT_GRAPH_V4") version = 4;
    else if (magic == "DRYC_PROJECT_GRAPH_V3") version = 3;
    else if (magic == "DRYC_PROJECT_GRAPH_V2") version = 2;
    if (version >= 2) {
        std::string expected; if (!(in >> std::quoted(expected))) return std::nullopt;
        in.get();
        const std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        const std::string schema = "project-graph-generation-v" + std::to_string(version);
        if (graph_checksum(schema, body) != expected) return std::nullopt;
        std::istringstream parser(body);
        return parse_graph_body(parser, version);
    }
    if (magic == "DRYC_PROJECT_GRAPH_V1") return parse_graph_body(in, 1);
    return std::nullopt;
}

std::string write_project_transaction_evidence(const ScanReport &report,
                                               const std::optional<ProjectGraph> &previous,
                                               std::string_view transaction_id,
                                               std::string_view generation_name) {
    std::map<std::string, std::string> old_files;
    if (previous) for (const auto &file : previous->source_files) old_files[normalized(file.path).string()] = file.content_fingerprint;
    std::size_t retained = 0, modified = 0, added = 0;
    std::set<std::string> current_paths;
    for (const auto &file : report.files) {
        const std::string path = normalized(file.path).string(); current_paths.insert(path);
        const auto old_file = old_files.find(path);
        if (old_file == old_files.end()) ++added; else if (old_file->second == file.content_fingerprint) ++retained; else ++modified;
    }
    std::size_t removed = 0; for (const auto &[path, fp] : old_files) { (void)fp; if (!current_paths.contains(path)) ++removed; }
    const std::string previous_source = previous ? previous->source_tree_fingerprint : std::string{};
    const auto directory = transaction_evidence_directory(report.root); std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    if (ec) throw std::runtime_error("cannot create project transaction evidence directory");
    const std::string filename = std::string(transaction_id) + ".json";
    const auto path = directory / filename; auto temporary = path; temporary += ".tmp";
    {
        std::ofstream out(temporary, std::ios::trunc);
        if (!out) throw std::runtime_error("cannot write project transaction evidence");
        out << "{\n  \"schema\":\"dryc.project-transaction.v5\",\n"
            << "  \"transaction_id\":\"" << escape_json(transaction_id) << "\",\n"
            << "  \"previous_source_tree\":\"" << escape_json(previous_source) << "\",\n"
            << "  \"current_source_tree\":\"" << escape_json(report.source_tree_fingerprint) << "\",\n"
            << "  \"analysis_fingerprint\":\"" << escape_json(report.analysis_fingerprint) << "\",\n"
            << "  \"commit\":{\"retrieval_generation\":\"" << escape_json(report.token_retrieval_generation)
            << "\",\"canonical_generation\":\"" << escape_json(report.canonical_generation)
            << "\",\"graph_generation\":\"" << escape_json(generation_name)
            << "\",\"atomic_pointer\":\"intelligence-v1/current\",\"durability\":\""
            << escape_json(transaction_durability_status()) << "\"},\n"
            << "  \"source\":{\"retained\":" << retained << ",\"modified\":" << modified << ",\"added\":" << added << ",\"removed\":" << removed << "},\n"
            << "  \"retrieval\":{\"transaction_fingerprint\":\"" << escape_json(report.token_retrieval_transaction_fingerprint)
            << "\",\"files_reused\":" << report.token_retrieval_files_reused << ",\"files_rebuilt\":" << report.token_retrieval_files_rebuilt
            << ",\"files_removed\":" << report.token_retrieval_files_removed << ",\"pairs_reconsidered\":" << report.token_retrieval_pairs_reconsidered
            << ",\"candidates_reused\":" << report.token_retrieval_candidates_reused << ",\"candidates_rebuilt\":" << report.token_retrieval_candidates_rebuilt << "},\n"
            << "  \"canonical\":{\"transaction_fingerprint\":\"" << escape_json(report.canonical_transaction_fingerprint)
            << "\",\"findings_reused\":" << report.canonical_findings_reused << ",\"findings_rebuilt\":" << report.canonical_findings_rebuilt
            << ",\"support_invalidations\":" << report.canonical_support_invalidations << ",\"support_records\":" << report.detector_support.size() << "},\n"
            << "  \"detector_execution\":{\"lexical_executed\":" << (report.lexical_detector_executed ? "true" : "false")
            << ",\"token_executed\":" << (report.token_detector_executed ? "true" : "false")
            << ",\"semantic_executed\":" << (report.semantic_detector_executed ? "true" : "false")
            << ",\"contributions_replayed\":" << report.detector_contributions_replayed
            << ",\"contributions_executed\":" << report.detector_contributions_executed
            << ",\"predicted_support\":" << report.detector_predicted_support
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
            << ",\"actual_native_bodies\":" << report.detector_actual_native_bodies << "}},\n"
            << "  \"graph\":{\"functions\":" << report.semantic.functions.size() << ",\"call_edges\":" << report.semantic.call_edges.size()
            << ",\"dependency_edges\":" << report.semantic.dependency_edges.size() << ",\"detector_support\":" << report.detector_support.size()
            << ",\"findings\":" << report.findings.size() << "}\n}\n";
        if (!out) throw std::runtime_error("cannot finalize project transaction evidence");
    }
    std::filesystem::rename(temporary, path, ec);
    if (ec) { ec.clear(); std::filesystem::remove(path, ec); ec.clear(); std::filesystem::rename(temporary, path, ec); if (ec) throw std::runtime_error("cannot install project transaction evidence"); }
    transaction_fault_point("after-transaction-evidence");
    return filename;
}

} // namespace

ProjectGraph graph_from_report(const ScanReport &report) {
    ProjectGraph graph;
    graph.root = normalized(report.root);
    graph.source_tree_fingerprint = report.source_tree_fingerprint;
    graph.analysis_fingerprint = report.analysis_fingerprint;
    graph.backend = backend_name(report.semantic.backend);
    graph.source_files = report.files;
    graph.excluded_directories = report.settings.excluded_directories;
    graph.functions = report.semantic.functions;
    graph.call_edges = report.semantic.call_edges;
    graph.dependency_edges = report.semantic.dependency_edges;
    graph.detector_support = report.detector_support;
    graph.detector_execution.lexical_fingerprint = report.lexical_detector_fingerprint;
    graph.detector_execution.semantic_fingerprint = report.semantic_detector_fingerprint;
    graph.detector_execution.lexical_executed = report.lexical_detector_executed;
    graph.detector_execution.token_executed = report.token_detector_executed;
    graph.detector_execution.semantic_executed = report.semantic_detector_executed;
    graph.detector_execution.contributions_replayed = report.detector_contributions_replayed;
    graph.detector_execution.contributions_executed = report.detector_contributions_executed;
    graph.detector_execution.predicted_support = report.detector_predicted_support;
    graph.detector_execution.actual_support_invalidations = report.canonical_support_invalidations;
    graph.detector_execution.actual_contributions_rebuilt = report.canonical_contributions_rebuilt;
    graph.detector_execution.closure_authorized = report.detector_closure_authorized;
    graph.detector_execution.partial_execution = report.detector_partial_execution;
    graph.detector_execution.closure_fallback_reason = report.detector_closure_fallback_reason;
    graph.detector_execution.semantic_support_sliced = report.semantic_support_sliced;
    graph.detector_execution.predicted_lexical_keys = report.detector_predicted_lexical_keys;
    graph.detector_execution.actual_lexical_keys = report.detector_actual_lexical_keys;
    graph.detector_execution.predicted_token_pairs = report.detector_predicted_token_pairs;
    graph.detector_execution.actual_token_pairs = report.detector_actual_token_pairs;
    graph.detector_execution.predicted_semantic_tus = report.detector_predicted_semantic_tus;
    graph.detector_execution.actual_semantic_tus = report.detector_actual_semantic_tus;
    graph.detector_execution.actual_native_bodies = report.detector_actual_native_bodies;
    graph.findings.reserve(report.findings.size());
    for (const auto &finding : report.findings) {
        GraphFinding stored;
        stored.id = finding.id;
        stored.fingerprint = finding.fingerprint;
        stored.correspondence_key = finding.correspondence_key;
        stored.concept_label = finding.concept_label;
        stored.locations = finding.locations;
        stored.semantic_roles = finding.semantic_roles;
        graph.findings.push_back(std::move(stored));
    }
    return graph;
}

std::string save_project_graph_impl(const ScanReport &report) {
    const auto previous = load_project_graph(report.root);
    const auto graph = graph_from_report(report);
    const auto directory = graph_generation_directory(report.root);
    std::error_code ec; std::filesystem::create_directories(directory, ec);
    if (ec) throw std::runtime_error("cannot create dryc project graph generation directory");
    const std::string body = graph_body(graph);
    const std::string checksum = graph_checksum("project-graph-generation-v6", body);
    // Execution provenance is part of graph_body().  Include its checksum in the
    // immutable generation identity so a cold execution and a hot replay cannot
    // alias merely because source/findings and lower-layer generations are equal.
    const std::string generation_id = stable_fingerprint(std::vector<std::string>{
        "project-graph-generation-v6", graph.source_tree_fingerprint, graph.analysis_fingerprint,
        report.token_retrieval_generation, report.token_retrieval_transaction_fingerprint,
        report.canonical_generation, report.canonical_transaction_fingerprint, checksum});
    const std::string generation_name = generation_id + ".idx";
    const auto generation_path = directory / generation_name;
    const bool generation_valid = load_graph_file(generation_path).has_value();
    if (!generation_valid) {
        ec.clear(); auto temporary_generation = generation_path; temporary_generation += ".tmp";
        { std::ofstream out(temporary_generation, std::ios::trunc | std::ios::binary); if (!out) throw std::runtime_error("cannot write dryc project graph generation"); out << "DRYC_PROJECT_GRAPH_V6\n" << std::quoted(checksum) << '\n' << body; if (!out) throw std::runtime_error("cannot finalize dryc project graph generation"); }
        std::filesystem::rename(temporary_generation, generation_path, ec);
        if (ec) { ec.clear(); std::filesystem::remove(generation_path, ec); ec.clear(); std::filesystem::rename(temporary_generation, generation_path, ec); if (ec) throw std::runtime_error("cannot install dryc project graph generation"); }
        if (!load_graph_file(generation_path)) throw std::runtime_error("dryc project graph generation failed integrity validation");
    }
    transaction_fault_point("after-graph-generation");
    const std::string previous_source = previous ? previous->source_tree_fingerprint : std::string{};
    const auto current = load_current_intelligence_manifest(report.root);
    if (current && current->source_tree_fingerprint == report.source_tree_fingerprint &&
        current->analysis_fingerprint == report.analysis_fingerprint &&
        current->retrieval_generation == report.token_retrieval_generation &&
        current->canonical_generation == report.canonical_generation &&
        current->graph_generation == generation_name) {
        // Recording an identical committed state is idempotent: do not grow history
        // merely because the user repeated a fully hot scan.
        return current->transaction_id;
    }
    const std::string parent_transaction = current ? current->transaction_id : std::string{};
    const std::string transaction_id = stable_fingerprint(std::vector<std::string>{
        "project-intelligence-transaction-v2", parent_transaction, previous_source,
        report.source_tree_fingerprint, report.analysis_fingerprint,
        report.token_retrieval_generation, report.token_retrieval_transaction_fingerprint,
        report.canonical_generation, report.canonical_transaction_fingerprint, generation_name});
    const std::string evidence = write_project_transaction_evidence(report, previous, transaction_id, generation_name);
    IntelligenceManifest manifest; manifest.transaction_id = transaction_id; manifest.source_tree_fingerprint = report.source_tree_fingerprint;
    manifest.parent_transaction_id = parent_transaction;
    manifest.analysis_fingerprint = report.analysis_fingerprint; manifest.retrieval_generation = report.token_retrieval_generation;
    manifest.canonical_generation = report.canonical_generation; manifest.graph_generation = generation_name; manifest.evidence_generation = evidence;
    commit_intelligence_manifest(report.root, manifest);
    return transaction_id;
}

void save_project_graph(const ScanReport &report) { (void)save_project_graph_impl(report); }
void save_project_graph(ScanReport &report) { report.project_transaction_id = save_project_graph_impl(report); }

std::optional<ProjectGraph> load_project_graph(const std::filesystem::path &root) {
    const auto current = current_graph_path(root);
    return load_graph_file(current);
}

bool project_graph_is_fresh(const ProjectGraph &graph) {
    std::set<std::string> expected;
    for (const auto &file : graph.source_files) {
        if (!std::filesystem::is_regular_file(file.path)) return false;
        if (file_fingerprint(file.path) != file.content_fingerprint) return false;
        expected.insert(normalized(file.path).string());
    }

    const auto ignored = [&](const std::filesystem::path &path) {
        const std::string name = path.filename().string();
        if (name == ".git" || name == ".dryc" || name == ".cache" ||
            name == "build" || name == "out" || name == "dist" || name == "node_modules") return true;
        if (name.rfind("cmake-build-", 0) == 0 || name.rfind("build-", 0) == 0) return true;
        return std::find(graph.excluded_directories.begin(), graph.excluded_directories.end(), name) !=
               graph.excluded_directories.end();
    };

    std::error_code ec;
    for (std::filesystem::recursive_directory_iterator it(graph.root, ec), end; it != end && !ec; it.increment(ec)) {
        if (it->is_directory(ec) && ignored(it->path())) { it.disable_recursion_pending(); continue; }
        if (!it->is_regular_file(ec)) continue;
        const auto ext = it->path().extension().string();
        if (ext != ".c" && ext != ".h") continue;
        if (!expected.contains(normalized(it->path()).string())) return false;
    }
    return !ec;
}

ProjectGraphStatus inspect_project_graph(const std::filesystem::path &root) {
    ProjectGraphStatus status;
    status.path = current_graph_path(root);
    const auto graph = load_project_graph(root);
    if (!graph) return status;
    status.available = true;
    status.graph = *graph;
    status.fresh = project_graph_is_fresh(status.graph);
    status.reverse_dependency_nodes = unique_dependency_targets(status.graph);
    status.reverse_call_nodes = unique_callees(status.graph);
    status.finding_file_nodes = unique_finding_files(status.graph);
    status.support_file_nodes = unique_support_files(status.graph);
    if (const auto manifest = load_current_intelligence_manifest(root); manifest) {
        status.transaction_id = manifest->transaction_id;
        status.retrieval_generation = manifest->retrieval_generation;
        status.canonical_generation = manifest->canonical_generation;
        status.graph_generation = manifest->graph_generation;
    }
    return status;
}

std::string project_graph_json(const ProjectGraphStatus &status) {
    std::ostringstream out;
    out << "{\n  \"schema\":\"dryc.project-graph.v6\",\n"
        << "  \"available\":" << (status.available ? "true" : "false") << ",\n"
        << "  \"fresh\":" << (status.fresh ? "true" : "false") << ",\n"
        << "  \"path\":\"" << escape_json(status.path.string()) << "\",\n";
    if (!status.available) {
        out << "  \"graph\":null\n}";
        return out.str();
    }
    const auto &graph = status.graph;
    out << "  \"graph\":{\n"
        << "    \"root\":\"" << escape_json(graph.root.string()) << "\",\n"
        << "    \"source_tree_fingerprint\":\"" << escape_json(graph.source_tree_fingerprint) << "\",\n"
        << "    \"analysis_fingerprint\":\"" << escape_json(graph.analysis_fingerprint) << "\",\n"
        << "    \"backend\":\"" << escape_json(graph.backend) << "\",\n"
        << "    \"source_files\":" << graph.source_files.size() << ",\n"
        << "    \"functions\":" << graph.functions.size() << ",\n"
        << "    \"call_edges\":" << graph.call_edges.size() << ",\n"
        << "    \"dependency_edges\":" << graph.dependency_edges.size() << ",\n"
        << "    \"detector_support\":" << graph.detector_support.size() << ",\n"
        << "    \"findings\":" << graph.findings.size() << ",\n"
        << "    \"reverse_dependency_nodes\":" << status.reverse_dependency_nodes << ",\n"
        << "    \"reverse_call_nodes\":" << status.reverse_call_nodes << ",\n"
        << "    \"finding_file_nodes\":" << status.finding_file_nodes << ",\n"
        << "    \"support_file_nodes\":" << status.support_file_nodes << ",\n"
        << "    \"detector_execution\":{\"lexical_executed\":" << (graph.detector_execution.lexical_executed ? "true" : "false")
        << ",\"token_executed\":" << (graph.detector_execution.token_executed ? "true" : "false")
        << ",\"semantic_executed\":" << (graph.detector_execution.semantic_executed ? "true" : "false")
        << ",\"contributions_replayed\":" << graph.detector_execution.contributions_replayed
        << ",\"contributions_executed\":" << graph.detector_execution.contributions_executed
        << ",\"predicted_support\":" << graph.detector_execution.predicted_support
        << ",\"actual_support_invalidations\":" << graph.detector_execution.actual_support_invalidations
        << ",\"actual_contributions_rebuilt\":" << graph.detector_execution.actual_contributions_rebuilt
        << ",\"closure_authorized\":" << (graph.detector_execution.closure_authorized ? "true" : "false")
        << ",\"partial_execution\":" << (graph.detector_execution.partial_execution ? "true" : "false")
        << ",\"closure_fallback_reason\":\"" << escape_json(graph.detector_execution.closure_fallback_reason)
        << "\",\"semantic_support_sliced\":" << (graph.detector_execution.semantic_support_sliced ? "true" : "false")
        << ",\"work\":{\"predicted_lexical_keys\":" << graph.detector_execution.predicted_lexical_keys
        << ",\"actual_lexical_keys\":" << graph.detector_execution.actual_lexical_keys
        << ",\"predicted_token_pairs\":" << graph.detector_execution.predicted_token_pairs
        << ",\"actual_token_pairs\":" << graph.detector_execution.actual_token_pairs
        << ",\"predicted_semantic_tus\":" << graph.detector_execution.predicted_semantic_tus
        << ",\"actual_semantic_tus\":" << graph.detector_execution.actual_semantic_tus
        << ",\"actual_native_bodies\":" << graph.detector_execution.actual_native_bodies << "}}\n"
        << "  },\n"
        << "  \"transaction\":{\"transaction_id\":\"" << escape_json(status.transaction_id)
        << "\",\"retrieval_generation\":\"" << escape_json(status.retrieval_generation)
        << "\",\"canonical_generation\":\"" << escape_json(status.canonical_generation)
        << "\",\"graph_generation\":\"" << escape_json(status.graph_generation) << "\"},\n";

    out << "  \"dependency_edges\":[";
    for (std::size_t i = 0; i < graph.dependency_edges.size(); ++i) {
        if (i) out << ',';
        const auto &edge = graph.dependency_edges[i];
        out << "{\"translation_unit\":\"" << escape_json(edge.translation_unit.string())
            << "\",\"dependency\":\"" << escape_json(edge.dependency.string())
            << "\",\"system\":" << (edge.system ? "true" : "false") << "}";
    }
    out << "],\n  \"call_edges\":[";
    for (std::size_t i = 0; i < graph.call_edges.size(); ++i) {
        if (i) out << ',';
        const auto &edge = graph.call_edges[i];
        out << "{\"caller_symbol\":\"" << escape_json(edge.caller_symbol)
            << "\",\"caller_name\":\"" << escape_json(edge.caller_name)
            << "\",\"callee_symbol\":\"" << escape_json(edge.callee_symbol)
            << "\",\"callee_name\":\"" << escape_json(edge.callee_name) << "\"}";
    }
    out << "],\n  \"findings\":[";
    for (std::size_t i = 0; i < graph.findings.size(); ++i) {
        if (i) out << ',';
        const auto &finding = graph.findings[i];
        out << "{\"id\":" << finding.id
            << ",\"correspondence_key\":\"" << escape_json(finding.correspondence_key)
            << "\",\"concept\":\"" << escape_json(finding.concept_label) << "\",\"locations\":[";
        for (std::size_t j = 0; j < finding.locations.size(); ++j) {
            if (j) out << ',';
            const auto &location = finding.locations[j];
            out << "{\"path\":\"" << escape_json(location.path.string())
                << "\",\"line_begin\":" << location.line_begin
                << ",\"line_end\":" << location.line_end << "}";
        }
        out << "]}";
    }

    std::map<std::string, std::set<std::string>> reverse_dependencies;
    for (const auto &edge : graph.dependency_edges) {
        reverse_dependencies[normalized(edge.dependency).string()].insert(normalized(edge.translation_unit).string());
    }
    out << "],\n  \"reverse_dependencies\":[";
    bool first = true;
    for (const auto &[dependency, tus] : reverse_dependencies) {
        if (!first) out << ',';
        first = false;
        out << "{\"dependency\":\"" << escape_json(dependency) << "\",\"translation_units\":[";
        std::size_t index = 0;
        for (const auto &tu : tus) {
            if (index++) out << ',';
            out << '"' << escape_json(tu) << '"';
        }
        out << "]}";
    }

    std::map<std::string, std::set<std::string>> reverse_calls;
    for (const auto &edge : graph.call_edges) {
        if (!edge.callee_symbol.empty()) reverse_calls[edge.callee_symbol].insert(edge.caller_symbol);
    }
    out << "],\n  \"reverse_calls\":[";
    first = true;
    for (const auto &[callee, callers] : reverse_calls) {
        if (!first) out << ',';
        first = false;
        out << "{\"callee_symbol\":\"" << escape_json(callee) << "\",\"caller_symbols\":[";
        std::size_t index = 0;
        for (const auto &caller : callers) {
            if (index++) out << ',';
            out << '"' << escape_json(caller) << '"';
        }
        out << "]}";
    }
    out << "],\n  \"reverse_support\":[";
    std::map<std::string, std::set<std::string>> reverse_support;
    for (const auto &support : graph.detector_support)
        for (const auto &path : support.source_paths) reverse_support[normalized(path).string()].insert(support.support_identity);
    first = true;
    for (const auto &[path, identities] : reverse_support) {
        if (!first) out << ',';
        first = false;
        out << "{\"path\":\"" << escape_json(path) << "\",\"support\":[";
        std::size_t index = 0; for (const auto &identity : identities) { if (index++) out << ','; out << '"' << escape_json(identity) << '"'; }
        out << "]}";
    }
    out << "]\n}";
    return out.str();
}

bool validate_project_graph_generation(const std::filesystem::path &path) {
    return load_graph_file(path).has_value();
}

} // namespace dryc
