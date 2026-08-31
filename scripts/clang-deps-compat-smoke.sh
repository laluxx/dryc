#!/usr/bin/env bash
set -euo pipefail

compiler="${1:?usage: clang-deps-compat-smoke.sh <cxx> <source-root>}"
root_arg="${2:?usage: clang-deps-compat-smoke.sh <cxx> <source-root>}"
root="$(cd "$root_arg" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

write_options_header() {
  local dir="$1"
  mkdir -p "$dir/clang/DependencyScanning"
  cat > "$dir/clang/DependencyScanning/DependencyScanningService.h" <<'H'
#pragma once
namespace clang::dependencies {
enum class ScanningMode { CanonicalPreprocessing, DependencyDirectivesScan };
struct DependencyScanningServiceOptions {
    ScanningMode Mode{ScanningMode::DependencyDirectivesScan};
    bool EmitWarnings{true};
    bool ReportAbsolutePaths{true};
};
class DependencyScanningService {
public:
    explicit DependencyScanningService(DependencyScanningServiceOptions) {}
};
} // namespace clang::dependencies
H
}

write_constructor_header() {
  local dir="$1"
  mkdir -p "$dir/clang/DependencyScanning"
  cat > "$dir/clang/DependencyScanning/DependencyScanningService.h" <<'H'
#pragma once
namespace clang::dependencies {
enum class ScanningMode { CanonicalPreprocessing, DependencyDirectivesScan };
enum class ScanningOutputFormat { Make, Full, P1689 };
class DependencyScanningService {
public:
    DependencyScanningService(ScanningMode, ScanningOutputFormat) {}
};
} // namespace clang::dependencies
H
}

compile_factory_branch() {
  local name="$1"
  local macro="$2"
  local include_dir="$work/$name/include"
  mkdir -p "$work/$name"
  cat > "$work/$name/test.cpp" <<EOF_CPP
#define DRYC_HAVE_CLANG_DEPENDENCY_SCANNER 1
#define $macro 1
#include "clang_dependency_service_compat.hpp"
#include <string_view>
int main() {
    auto service = dryc::clang_compat::make_dependency_scanning_service();
    if (!service) return 1;
    return std::string_view(dryc::clang_compat::dependency_scanner_api_name()) == "$name" ? 0 : 2;
}
EOF_CPP
  "$compiler" -std=c++20 -Wall -Wextra -Wpedantic -Werror \
    -I"$include_dir" -I"$root/src" "$work/$name/test.cpp" -o "$work/$name/test"
  "$work/$name/test"
}

configure_detector_case() {
  local name="$1"
  local include_dir="$work/$name/include"
  local src_dir="$work/$name/cmake-src"
  local build_dir="$work/$name/cmake-build"
  mkdir -p "$src_dir"
  cat > "$src_dir/CMakeLists.txt" <<EOF_CMAKE
cmake_minimum_required(VERSION 3.20)
project(dryc_clang_deps_${name} LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
include("$root/cmake/DetectClangDependencyScanner.cmake")
dryc_detect_clang_dependency_scanner(DETECTED_API "$include_dir")
if(NOT DETECTED_API STREQUAL "$name")
    message(FATAL_ERROR "expected $name dependency-scanner API, detected '\${DETECTED_API}'")
endif()
EOF_CMAKE
  cmake -S "$src_dir" -B "$build_dir" -DCMAKE_CXX_COMPILER="$compiler" >/dev/null
}

write_options_header "$work/options/include"
compile_factory_branch options DRYC_CLANG_DEPS_OPTIONS_API
configure_detector_case options

write_constructor_header "$work/constructor/include"
compile_factory_branch constructor DRYC_CLANG_DEPS_CONSTRUCTOR_API
configure_detector_case constructor

echo "clang dependency-scanner compatibility smoke: options + constructor APIs ok"
