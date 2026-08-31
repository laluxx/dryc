#pragma once

#if !defined(DRYC_HAVE_CLANG_DEPENDENCY_SCANNER)
#error "clang_dependency_service_compat.hpp requires the Clang dependency scanner"
#endif

#include <clang/DependencyScanning/DependencyScanningService.h>

#include <memory>
#include <utility>

namespace dryc::clang_compat {

inline std::unique_ptr<clang::dependencies::DependencyScanningService>
make_dependency_scanning_service() {
#if defined(DRYC_CLANG_DEPS_OPTIONS_API)
    clang::dependencies::DependencyScanningServiceOptions options;
    options.Mode = clang::dependencies::ScanningMode::DependencyDirectivesScan;
    options.EmitWarnings = false;
    options.ReportAbsolutePaths = true;
    return std::make_unique<clang::dependencies::DependencyScanningService>(
        std::move(options));
#elif defined(DRYC_CLANG_DEPS_CONSTRUCTOR_API)
    return std::make_unique<clang::dependencies::DependencyScanningService>(
        clang::dependencies::ScanningMode::DependencyDirectivesScan,
        clang::dependencies::ScanningOutputFormat::Full);
#else
#error "dryc: no supported Clang dependency-scanner service API selected"
#endif
}

inline constexpr const char *dependency_scanner_api_name() {
#if defined(DRYC_CLANG_DEPS_OPTIONS_API)
    return "options";
#elif defined(DRYC_CLANG_DEPS_CONSTRUCTOR_API)
    return "constructor";
#else
    return "unsupported";
#endif
}

} // namespace dryc::clang_compat
