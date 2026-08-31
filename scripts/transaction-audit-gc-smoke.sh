#!/usr/bin/env bash
set -euo pipefail
DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-audit-gc.XXXXXX")
trap 'rm -rf "$work"' EXIT

cat > "$work/a.c" <<'C'
int sum_positive(int *xs, int n) {
  int total = 0;
  for (int i = 0; i < n; ++i) {
    if (xs[i] > 0) total += xs[i];
  }
  return total;
}
C
cp "$work/a.c" "$work/b.c"

"$DRYC" scan "$work" --backend lexical --json >/dev/null
"$DRYC" audit "$work" --json | python3 -c '
import json,sys
d=json.load(sys.stdin)
assert d["schema"] == "dryc.transaction-audit.v2"
assert d["healthy"] is True
assert d["gc_safe"] is True
assert d["current"]["manifest_valid"] is True
'

# Manufacture generation-shaped crash debris without creating a manifest that
# references it.  A valid manifest set therefore proves these copies unreachable.
for dir in \
  "$work/.dryc/cache/retrieval-v2" \
  "$work/.dryc/cache/canonical-v9" \
  "$work/.dryc/graph-v6" \
  "$work/.dryc/transactions-v2"
do
  [[ -d "$dir" ]]
  src=$(find "$dir" -maxdepth 1 -type f | head -n 1)
  [[ -n "$src" ]]
  case "$src" in
    *.idx) ext=idx ;;
    *.json) ext=json ;;
    *) echo "unexpected generation extension: $src" >&2; exit 1 ;;
  esac
  cp "$src" "$dir/orphan-cycle17.$ext"
done

before=$("$DRYC" audit "$work" --json)
python3 - "$before" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["healthy"] is True
assert d["gc_safe"] is True
assert d["generations"]["unreachable"] == 4, d
assert len(d["unreachable_paths"]) == 4
PY

# Default GC is a preview and must not mutate anything.
preview=$("$DRYC" gc "$work" --json)
python3 - "$preview" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["schema"] == "dryc.transaction-gc.v2"
assert d["requested_apply"] is False
assert d["applied"] is False
assert d["refused"] is False
assert d["before"]["generations"]["unreachable"] == 4
assert d["after"]["generations"]["unreachable"] == 4
PY

applied=$("$DRYC" gc "$work" --accept --json)
python3 - "$applied" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["requested_apply"] is True
assert d["applied"] is True
assert d["refused"] is False
assert d["files_removed"] == 4, d
assert d["after"]["healthy"] is True
assert d["after"]["generations"]["unreachable"] == 0
PY

# An unreadable historical manifest means reachability is no longer provable.
# Audit may remain operationally healthy because current truth is intact, but GC
# must fail closed and refuse deletion.
printf 'not a manifest\n' > "$work/.dryc/intelligence-v1/corrupt-history.txn"
audit=$("$DRYC" audit "$work" --json)
python3 - "$audit" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["current"]["manifest_valid"] is True
assert d["manifests"]["invalid"] == 1
assert d["gc_safe"] is False
assert any(x["code"] == "gc-withheld" for x in d["issues"])
PY
set +e
refused=$("$DRYC" gc "$work" --accept --json)
code=$?
set -e
[[ $code -eq 5 ]]
python3 - "$refused" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["refused"] is True
assert d["applied"] is False
PY

printf 'transaction audit/gc: reachability preview, explicit apply, and malformed-manifest refusal verified\n'
