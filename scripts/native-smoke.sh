#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${1:-$root/build-native}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cat > "$work/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(dryc_native_smoke C)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
add_library(smoke STATIC sample.c)
CMAKE

cat > "$work/sample.c" <<'C'
#define DRYC_STEP(X) ((X) * 2 + 1)
static int alpha(int x) {
    int y = DRYC_STEP(x);
    y *= 2;
    if (y > 20) y -= 3;
    return y;
}

static int beta(int value) {
    int result = value + 1;
    result *= 2;
    if (result > 20) result -= 3;
    return result;
}

int smoke(int x) { return alpha(x) + beta(x); }
C

cmake -S "$work" -B "$work/build" -G Ninja >/dev/null
cmake --build "$work/build" >/dev/null
cp "$work/build/compile_commands.json" "$work/compile_commands.json"

json="$($build_dir/dryc scan "$work" --backend clang --json --no-record)"
python3 -c '
import json, sys
r = json.loads(sys.stdin.read())["report"]
a = r["analysis"]
assert a["backend"] == "clang-ast", a
assert a["available"] is True, a
assert a["translation_units"] >= 1, a
assert a["functions"] >= 3, a
assert a["toolchain_identity"], a
assert a["token_provenance_files"] >= 1, a
assert r["token_provenance"], r
assert r["token_provenance"][0]["macro_expansions"] >= 1, r["token_provenance"]
assert r["token_provenance"][0]["spelled_fingerprint"], r["token_provenance"]
assert r["token_provenance"][0]["expanded_fingerprint"], r["token_provenance"]
assert r["analysis_fingerprint"], r
print("native clang smoke: cold scan ok")
' <<<"$json"

doctor="$($build_dir/dryc doctor --ascii)"
second="$($build_dir/dryc scan "$work" --backend clang --json --no-record)"
if grep -q 'dependency-directives preflight compiled in' <<<"$doctor"; then
  grep -Eq 'dependency-directives preflight compiled in \((constructor|options) API\)' <<<"$doctor"
  python3 -c '
import json, sys
r = json.loads(sys.stdin.read())["report"]["analysis"]
assert r["dependency_preflight_scans"] >= 1, r
assert r["dependency_preflight_invalidations"] == 0, r
assert r["dependency_preflight_failures"] == 0, r
assert r["translation_units_reused"] >= 1, r
print("native clang dependency preflight: hot reuse ok")
' <<<"$second"
else
  echo "native clang dependency preflight: SDK has no supported moved scanner API"
fi

oracle="$($build_dir/dryc oracle "$work" --backend clang --json --no-record)"
python3 -c '
import json, sys
r = json.loads(sys.stdin.read())
assert r["schema"] == "dryc.incremental-oracle-run.v3", r
assert r["checked"] is True, r
assert r["equal"] is True, r
assert r["missing"] == 0 and r["extra"] == 0 and r["changed"] == 0, r
print("native clang oracle: ok")
' <<<"$oracle"
