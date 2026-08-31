#!/usr/bin/env bash
set -euo pipefail
DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-detector-replay.XXXXXX")
trap 'rm -rf "$work"' EXIT

cat > "$work/a.c" <<'C'
int score(int *xs, int n) {
  int total = 0;
  for (int i = 0; i < n; ++i) {
    if (xs[i] > 0) total += xs[i];
  }
  return total;
}
C
cp "$work/a.c" "$work/b.c"

cold=$("$DRYC" scan "$work" --backend lexical --verify-incremental --json)
python3 - "$cold" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
r=d["report"]
e=r["detector_execution"]
assert d["schema"] == "dryc.scan.v15"
assert e["lexical_executed"] is True
assert e["token_executed"] is True
assert e["contributions_executed"] > 0
assert r["incremental"]["oracle_checked"] is True
assert r["incremental"]["oracle_passed"] is True
PY

hot=$("$DRYC" scan "$work" --backend lexical --verify-incremental --json)
python3 - "$hot" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
r=d["report"]
e=r["detector_execution"]
assert e["lexical_executed"] is False, e
assert e["token_executed"] is False, e
assert e["semantic_executed"] is False, e
assert e["contributions_replayed"] == r["canonical_maintenance"]["contributions"], (e,r["canonical_maintenance"])
assert e["contributions_executed"] == 0, e
assert r["lexical_contributions"]["window_cache_hits"] == 0
assert r["incremental"]["oracle_checked"] is True
assert r["incremental"]["oracle_passed"] is True
PY

hot_changes=$("$DRYC" changes "$work" --json)
python3 - "$hot_changes" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
e=d["last_execution"]
assert e["lexical_executed"] is False, e
assert e["token_executed"] is False, e
assert e["semantic_executed"] is False, e
assert e["contributions_replayed"] > 0, e
PY

printf '\n/* changed input forces detector execution */\n' >> "$work/a.c"
dirty=$("$DRYC" scan "$work" --backend lexical --verify-incremental --json)
python3 - "$dirty" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
r=d["report"]
e=r["detector_execution"]
assert e["lexical_executed"] is True, e
assert e["token_executed"] is True, e
assert e["closure_authorized"] is True, e
assert e["partial_execution"] is True, e
assert r["incremental"]["source_changes"] >= 1
assert r["incremental"]["oracle_checked"] is True
assert r["incremental"]["oracle_passed"] is True
PY

changes=$("$DRYC" changes "$work" --json)
python3 - "$changes" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["schema"] == "dryc.incremental-plan.v6"
assert "last_execution" in d
assert "prediction" in d
assert d["last_execution"]["contributions_executed"] >= 0
PY

printf 'detector replay: cold execution, hot evidence replay, dirty reverse-support execution, and clean-oracle equality verified\n'
