#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${1:-$root/build-native}"

find_llvm_config() {
  if [[ -n "${LLVM_CONFIG:-}" ]] && command -v "$LLVM_CONFIG" >/dev/null 2>&1; then
    printf '%s\n' "$LLVM_CONFIG"
    return 0
  fi
  local candidate
  for candidate in llvm-config llvm-config-23 llvm-config-22 llvm-config-21 llvm-config-20 llvm-config-19 llvm-config-18 llvm-config-17 llvm-config-16 llvm-config-15 llvm-config-14; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return 0
    fi
  done
  return 1
}

llvm_config="$(find_llvm_config || true)"
if [[ -z "$llvm_config" ]]; then
  echo "dryc: llvm-config was not found; install LLVM/Clang development packages" >&2
  exit 2
fi

llvm_dir="$($llvm_config --cmakedir)"
llvm_prefix="$($llvm_config --prefix)"
clang_dir="${Clang_DIR:-$llvm_prefix/lib/cmake/clang}"
if [[ ! -f "$clang_dir/ClangConfig.cmake" ]]; then
  clang_dir="$(find "$llvm_prefix" -path '*/cmake/clang/ClangConfig.cmake' -print -quit 2>/dev/null | xargs -r dirname)"
fi
if [[ -z "$clang_dir" || ! -f "$clang_dir/ClangConfig.cmake" ]]; then
  echo "dryc: ClangConfig.cmake was not found under $llvm_prefix" >&2
  exit 2
fi

cmake -S "$root" -B "$build_dir" -G Ninja \
  -DDRYC_ENABLE_CLANG=ON \
  -DDRYC_REQUIRE_CLANG=ON \
  -DDRYC_WARNINGS_AS_ERRORS=ON \
  -DLLVM_DIR="$llvm_dir" \
  -DClang_DIR="$clang_dir" \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo

echo "dryc: configured native Clang build"
echo "  LLVM_DIR  $llvm_dir"
echo "  Clang_DIR $clang_dir"
echo "  build     $build_dir"
