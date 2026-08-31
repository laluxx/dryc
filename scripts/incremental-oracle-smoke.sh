#!/usr/bin/env bash
set -euo pipefail

DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-oracle-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT

cat > "$work/a.c" <<'SRC'
static int fold_positive(int *xs, int n) {
  int total = 0;
  for (int i = 0; i < n; ++i) {
    if (xs[i] > 0) total += xs[i];
  }
  return total;
}
SRC
cp "$work/a.c" "$work/b.c"
mkdir -p "$work/.dryc"
cat > "$work/.dryc/settings" <<'SETTINGS'
verify_incremental = false
oracle_fail_closed = true
SETTINGS

check_oracle() {
  local label=$1
  local payload
  payload=$($DRYC oracle "$work" --backend lexical --json --no-record)
  python3 - "$label" "$payload" <<'PY'
import json, sys
label, raw = sys.argv[1], sys.argv[2]
data = json.loads(raw)
assert data["schema"] == "dryc.incremental-oracle-run.v3", (label, data)
assert data["checked"] is True, (label, data)
assert data["equal"] is True, (label, data)
assert data["missing"] == 0, (label, data)
assert data["extra"] == 0, (label, data)
assert data["changed"] == 0, (label, data)
assert data["finding_count"] >= 1, (label, data)
if label == "line-shift":
    maintenance = data["canonical_maintenance"]
    assert maintenance["snapshot_loaded"] is True, (label, maintenance)
    assert maintenance["findings_reused"] > 0, (label, maintenance)
print(f"oracle {label}: equal, {data['finding_count']} findings")
PY
}

check_oracle cold
check_oracle hot

# Shift physical line numbers without changing normalized program tokens. Support
# identity should survive and rematerialize current source locations.
{ printf '/* line drift */\n'; cat "$work/a.c"; } > "$work/a.c.tmp"
mv "$work/a.c.tmp" "$work/a.c"
check_oracle line-shift

# Modify one existing implementation.
printf '\n/* revision one */\n' >> "$work/a.c"
check_oracle modify

# Add another implementation and require the cached path to stay equivalent.
cp "$work/b.c" "$work/c.c"
check_oracle add

# Remove one implementation.
rm "$work/b.c"
check_oracle remove

# Corrupt both disposable contribution caches.  They must be rejected and rebuilt;
# cache state is acceleration only and must never become analysis truth.
window_shard=$(find "$work/.dryc/cache/windows-v3" -type f -name '*.win' | head -n 1 || true)
token_shard=$(find "$work/.dryc/cache/tokens-v1" -type f -name '*.tok' | head -n 1 || true)
canonical_shard="$work/.dryc/cache/canonical-v7/current.idx"
retrieval_shard="$work/.dryc/cache/retrieval-v1/current.idx"
[[ -n "$window_shard" ]]
[[ -n "$token_shard" ]]
[[ -n "$canonical_shard" ]]
[[ -n "$retrieval_shard" ]]
printf 'CORRUPTED WINDOW SHARD\n' > "$window_shard"
printf 'CORRUPTED TOKEN SHARD\n' > "$token_shard"
printf 'CORRUPTED CANONICAL TRANSACTION\n' > "$canonical_shard"
printf 'CORRUPTED RETRIEVAL TRANSACTION\n' > "$retrieval_shard"
check_oracle corrupt-cache

printf 'incremental oracle smoke: all transitions agree with clean recomputation\n'
