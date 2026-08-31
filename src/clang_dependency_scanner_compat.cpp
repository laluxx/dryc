#include "clang_dependency_scanner_compat.hpp"

#if defined(DRYC_HAVE_CLANG_DEPENDENCY_SCANNER)

#include <clang/Basic/Diagnostic.h>
#include <clang/DependencyScanning/ModuleDepCollector.h>
#include <llvm/ADT/DenseSet.h>

#include <system_error>

namespace dryc::clang_compat {
namespace {

std::filesystem::path normalized_absolute_path(const std::filesystem::path &path) {
    std::error_code ec;
    auto value = std::filesystem::weakly_canonical(path, ec);
    if (!ec) return value.lexically_normal();
    ec.clear();
    value = std::filesystem::absolute(path, ec);
    return ec ? path.lexically_normal() : value.lexically_normal();
}

bool path_within(const std::filesystem::path &path, const std::filesystem::path &root) {
    const auto normalized_path = normalized_absolute_path(path);
    const auto normalized_root = normalized_absolute_path(root);
    auto p = normalized_path.begin();
    auto r = normalized_root.begin();
    for (; r != normalized_root.end(); ++r, ++p) {
        if (p == normalized_path.end() || *p != *r) return false;
    }
    return true;
}

} // namespace

DependencyPreflight::DependencyPreflight()
    : service_(make_dependency_scanning_service()),
      tool_(std::make_unique<clang::tooling::DependencyScanningTool>(*service_)) {}

DependencyPreflight::~DependencyPreflight() = default;

std::optional<std::set<std::string>> DependencyPreflight::project_dependencies(
    const clang::tooling::CompilationDatabase &database,
    const std::filesystem::path &source,
    const std::filesystem::path &root) {
    const auto commands = database.getCompileCommands(source.string());
    if (commands.empty()) return std::nullopt;

    clang::DiagnosticConsumer diagnostics;
    llvm::DenseSet<clang::dependencies::ModuleID> already_seen;
    const auto lookup_output = [](const clang::dependencies::ModuleDeps &,
                                  clang::dependencies::ModuleOutputKind) {
        return std::string{};
    };
    const auto deps = tool_->getTranslationUnitDependencies(
        commands.front().CommandLine, commands.front().Directory, diagnostics,
        already_seen, lookup_output);
    if (!deps) return std::nullopt;

    std::set<std::string> result;
    const auto source_key = normalized_absolute_path(source).string();
    for (const auto &dependency : deps->FileDeps) {
        const auto path = normalized_absolute_path(dependency);
        if (path.string() == source_key || !path_within(path, root)) continue;
        result.insert(path.string());
    }
    return result;
}

} // namespace dryc::clang_compat

#endif
