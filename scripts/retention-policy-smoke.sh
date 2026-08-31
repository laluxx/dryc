#!/usr/bin/env bash
set -euo pipefail
DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-retention-policy.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/.dryc"
cat > "$work/.dryc/settings" <<'CFG'
retain_transactions = 2
CFG
cat > "$work/a.c" <<'C'
int f(int x) {
  x += 1;
  x *= 2;
  x -= 3;
  x += 4;
  x ^= 5;
  x += 6;
  return x;
}
C
cp "$work/a.c" "$work/b.c"
for n in 1 2 3 4; do
  printf '\nint version_%s(void) { return %s; }\n' "$n" "$n" >> "$work/a.c"
  "$DRYC" scan "$work" --backend lexical --json >/dev/null
done

config=$("$DRYC" config show "$work" --json)
python3 - "$config" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["schema"] == "dryc.configuration.v3"
assert d["effective"]["retain_transactions"] == 2
origin=[o for o in d["origins"] if o["key"]=="retain_transactions"][-1]
assert origin["source"] == "project", origin
PY

preview=$("$DRYC" compact "$work" --json)
python3 - "$preview" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["schema"] == "dryc.transaction-compaction.v2"
assert d["retain"] == 2
assert d["requested_apply"] is False
assert d["applied"] is False
assert d["manifests_pruned"] >= 1
PY

override=$("$DRYC" compact "$work" --retain 1 --json)
python3 - "$override" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["retain"] == 1, d
PY

applied=$("$DRYC" compact "$work" --accept --json)
python3 - "$applied" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["retain"] == 2
assert d["requested_apply"] is True
assert d["applied"] is True
assert d["refused"] is False
assert d["after"]["healthy"] is True
PY

printf 'retention policy: project setting is durable, CLI overrides it, mutation remains explicit\n'
