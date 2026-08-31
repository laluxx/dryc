#pragma once

#if defined(DRYC_HAVE_CLANG_DEPENDENCY_SCANNER)

#include "clang_dependency_service_compat.hpp"

#include <clang/Tooling/CompilationDatabase.h>
#include <clang/Tooling/DependencyScanningTool.h>

#include <filesystem>
#include <memory>
#include <optional>
#include <set>
#include <string>

namespace dryc::clang_compat {

class DependencyPreflight {
public:
    DependencyPreflight();
    ~DependencyPreflight();

    DependencyPreflight(const DependencyPreflight &) = delete;
    DependencyPreflight &operator=(const DependencyPreflight &) = delete;

    std::optional<std::set<std::string>> project_dependencies(
        const clang::tooling::CompilationDatabase &database,
        const std::filesystem::path &source,
        const std::filesystem::path &root);

private:
    std::unique_ptr<clang::dependencies::DependencyScanningService> service_;
    std::unique_ptr<clang::tooling::DependencyScanningTool> tool_;
};

} // namespace dryc::clang_compat

#endif
