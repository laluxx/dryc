#pragma once

#include "dryc/model.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace dryc {

struct GraphFinding {
    std::size_t id{};
    std::string fingerprint;
    std::string correspondence_key;
    std::string concept_label;
    std::vector<CloneLocation> locations;
    std::vector<std::string> semantic_roles;
};

struct DetectorExecutionRecord {
    std::string lexical_fingerprint;
    std::string semantic_fingerprint;
    bool lexical_executed{true};
    bool token_executed{true};
    bool semantic_executed{true};
    std::size_t contributions_replayed{};
    std::size_t contributions_executed{};
    std::size_t predicted_support{};
    std::size_t actual_support_invalidations{};
    std::size_t actual_contributions_rebuilt{};
    bool closure_authorized{};
    bool partial_execution{};
    bool semantic_support_sliced{};
    std::string closure_fallback_reason;
    std::size_t predicted_lexical_keys{};
    std::size_t actual_lexical_keys{};
    std::size_t predicted_token_pairs{};
    std::size_t actual_token_pairs{};
    std::size_t predicted_semantic_tus{};
    std::size_t actual_semantic_tus{};
    std::size_t actual_native_bodies{};
};

struct ProjectGraph {
    std::string schema{"dryc.project-graph.v6"};
    std::filesystem::path root;
    std::string source_tree_fingerprint;
    std::string analysis_fingerprint;
    std::string backend;
    std::vector<SourceFile> source_files;
    std::vector<std::string> excluded_directories;
    std::vector<FunctionFact> functions;
    std::vector<CallEdge> call_edges;
    std::vector<DependencyEdge> dependency_edges;
    std::vector<DetectorContributionSupport> detector_support;
    DetectorExecutionRecord detector_execution;
    std::vector<GraphFinding> findings;
};

struct ProjectGraphStatus {
    bool available{};
    bool fresh{};
    std::filesystem::path path;
    ProjectGraph graph;
    std::size_t reverse_dependency_nodes{};
    std::size_t reverse_call_nodes{};
    std::size_t finding_file_nodes{};
    std::size_t support_file_nodes{};
    std::string transaction_id;
    std::string retrieval_generation;
    std::string canonical_generation;
    std::string graph_generation;
};

[[nodiscard]] ProjectGraph graph_from_report(const ScanReport &report);
void save_project_graph(const ScanReport &report);
void save_project_graph(ScanReport &report);
[[nodiscard]] std::optional<ProjectGraph> load_project_graph(const std::filesystem::path &root);
[[nodiscard]] bool project_graph_is_fresh(const ProjectGraph &graph);
[[nodiscard]] ProjectGraphStatus inspect_project_graph(const std::filesystem::path &root);
[[nodiscard]] std::string project_graph_json(const ProjectGraphStatus &status);
[[nodiscard]] bool validate_project_graph_generation(const std::filesystem::path &path);

} // namespace dryc
