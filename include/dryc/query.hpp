#pragma once

#include "dryc/graph.hpp"

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace dryc {

struct GraphQueryFunction {
    std::string name;
    std::string symbol_id;
    CloneLocation location;
};

struct GraphQueryResult {
    std::string schema{"dryc.graph-query.v1"};
    std::string expression;
    std::string selector;
    std::string term;
    std::size_t limit{50};
    bool truncated{};
    std::vector<std::filesystem::path> files;
    std::vector<GraphQueryFunction> functions;
    std::vector<std::size_t> finding_ids;
    std::vector<CallEdge> call_edges;
    std::vector<DependencyEdge> dependency_edges;
};

[[nodiscard]] GraphQueryResult query_project_graph(const ProjectGraph &graph,
                                                   std::string expression,
                                                   std::size_t limit = 50);
[[nodiscard]] std::string graph_query_json(const GraphQueryResult &result);

} // namespace dryc
