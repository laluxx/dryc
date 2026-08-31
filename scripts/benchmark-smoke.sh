#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${1:-$root/build/dryc}"

positive="$($bin scan "$root/benchmarks/fixtures/type2-positive" --backend lexical --json --no-record --no-cache)"
negative="$($bin scan "$root/benchmarks/fixtures/adversarial-negative" --backend lexical --json --no-record --no-cache)"
near="$($bin scan "$root/benchmarks/fixtures/near-miss" --backend lexical --json --no-record --no-cache)"
exact="$($bin scan "$root/benchmarks/fixtures/exact-positive" --backend lexical --json --no-record --no-cache)"
exact_capped="$($bin scan "$root/benchmarks/fixtures/exact-positive" --backend lexical --json --no-record --no-cache --token-max-candidates 1)"

python3 - "$positive" "$negative" "$near" "$exact" "$exact_capped" <<'PY'
import json, sys
positive, negative, near, exact, exact_capped = map(json.loads, sys.argv[1:])
assert positive["schema"] == "dryc.scan.v15", positive["schema"]
assert negative["schema"] == "dryc.scan.v15", negative["schema"]
assert near["schema"] == "dryc.scan.v15", near["schema"]
p = positive["report"]
n = negative["report"]
r = near["report"]
e = exact["report"]
ec = exact_capped["report"]
assert any(c["kind"] == "token-indexed" for c in p["clusters"]), p
assert n["duplicate_surface_lines"] == 0, n
assert any(c["kind"] == "token-indexed" for c in r["clusters"]), r
assert e["duplicate_surface_lines"] > 0, e
assert e["duplicate_surface_lines"] == ec["duplicate_surface_lines"], (e, ec)
print("benchmark smoke: positives found, adversarial negative clean, verified surface independent of advisory cap")
PY
