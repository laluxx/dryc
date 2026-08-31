#!/usr/bin/env bash
set -euo pipefail
DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-compaction.XXXXXX")
trap 'rm -rf "$work"' EXIT

cat > "$work/a.c" <<'C'
int f(int x) { return x + 1; }
C
cp "$work/a.c" "$work/b.c"
for i in 1 2 3 4; do
  printf '\n/* transaction %s */\n' "$i" >> "$work/a.c"
  "$DRYC" scan "$work" --backend lexical --json >/dev/null
done

current_before=$(cat "$work/.dryc/intelligence-v1/current")
count_before=$(find "$work/.dryc/intelligence-v1" -maxdepth 1 -name '*.txn' -type f | wc -l)
test "$count_before" -eq 4

preview=$("$DRYC" compact "$work" --retain 2 --json)
python3 - "$preview" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["schema"] == "dryc.transaction-compaction.v2"
assert d["retain"] == 2
assert d["requested_apply"] is False
assert d["applied"] is False
assert d["refused"] is False
assert d["manifests_pruned"] == 2, d
PY
test "$(find "$work/.dryc/intelligence-v1" -maxdepth 1 -name '*.txn' -type f | wc -l)" -eq 4

applied=$("$DRYC" compact "$work" --retain 2 --accept --json)
python3 - "$applied" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["requested_apply"] is True
assert d["applied"] is True
assert d["refused"] is False
assert d["manifests_pruned"] == 2, d
assert d["generation_files_removed"] > 0, d
assert d["after"]["healthy"] is True, d["after"]
assert d["after"]["manifests"]["total"] == 2, d["after"]
PY

test "$(cat "$work/.dryc/intelligence-v1/current")" = "$current_before"
test "$(find "$work/.dryc/intelligence-v1" -maxdepth 1 -name '*.txn' -type f | wc -l)" -eq 2
"$DRYC" audit "$work" --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["healthy"] is True; assert d["manifests"]["total"] == 2'

printf 'not a valid transaction\n' > "$work/.dryc/intelligence-v1/broken.txn"
set +e
refusal=$("$DRYC" compact "$work" --retain 1 --accept --json 2>/dev/null)
status=$?
set -e
test "$status" -ne 0
python3 - "$refusal" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["refused"] is True, d
assert d["applied"] is False, d
PY
test "$(cat "$work/.dryc/intelligence-v1/current")" = "$current_before"

printf 'transaction compaction: preview, explicit retention, current preservation, GC, and malformed-history refusal verified\n'
