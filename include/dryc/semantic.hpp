#pragma once

#include "dryc/model.hpp"

#include <filesystem>
#include <vector>

namespace dryc {

[[nodiscard]] bool clang_backend_compiled();
[[nodiscard]] const char *clang_backend_status();
[[nodiscard]] bool clang_dependency_scanner_compiled();
[[nodiscard]] const char *clang_dependency_scanner_status();
[[nodiscard]] SemanticIndex build_semantic_index(
    const std::filesystem::path &root,
    const std::filesystem::path &compilation_database,
    const std::vector<SourceFile> &files,
    const std::filesystem::path &cache_directory = {});
[[nodiscard]] std::vector<CloneCluster> semantic_clone_clusters(
    const SemanticIndex &index);

} // namespace dryc
