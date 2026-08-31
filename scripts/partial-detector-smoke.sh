#!/usr/bin/env bash
set -euo pipefail
DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-partial-detector.XXXXXX")
trap 'rm -rf "$work"' EXIT

cat > "$work/a.c" <<'C'
int score(int *xs, int n) {
  int total = 0;
  for (int i = 0; i < n; ++i) {
    if (xs[i] > 0) {
      total += xs[i];
    }
  }
  total += n;
  total -= 1;
  return total;
}
C
cp "$work/a.c" "$work/b.c"
cp "$work/a.c" "$work/c.c"

cold=$("$DRYC" scan "$work" --backend lexical --verify-incremental --json)
python3 - "$cold" <<'PY'
import json,sys
r=json.loads(sys.argv[1])["report"]
assert r["incremental"]["oracle_checked"] is True
assert r["incremental"]["oracle_passed"] is True
assert r["detector_execution"]["partial_execution"] is False
assert r["detector_execution"]["contributions_executed"] > 0
PY

cat > "$work/c.c" <<'C'
int unrelated(int x) {
  x ^= 17;
  x += 4;
  x *= 3;
  if (x < 0) x = -x;
  x += 9;
  x /= 2;
  x -= 6;
  return x;
}
C

dirty=$("$DRYC" scan "$work" --backend lexical --verify-incremental --json)
python3 - "$dirty" <<'PY'
import json,sys
r=json.loads(sys.argv[1])["report"]
e=r["detector_execution"]
assert r["incremental"]["source_changes"] == 1, r["incremental"]
assert r["incremental"]["oracle_checked"] is True
assert r["incremental"]["oracle_passed"] is True
assert e["closure_authorized"] is True, e
assert e["partial_execution"] is True, e
assert e["lexical_executed"] is True, e
assert e["token_executed"] is True, e
# a/b token support is untouched and must be replayable while the lexical
# 3-location contribution is rebuilt as the surviving a/b contribution.
assert e["contributions_replayed"] > 0, e
assert e["contributions_executed"] > 0, e
assert r["token_index"]["retrieval"]["files_reused"] >= 2, r["token_index"]["retrieval"]
assert r["token_index"]["retrieval"]["files_rebuilt"] >= 1, r["token_index"]["retrieval"]
assert any(len(c["locations"]) >= 2 for c in r["clusters"]), r["clusters"]
PY

changes=$("$DRYC" changes "$work" --json)
python3 - "$changes" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["schema"] == "dryc.incremental-plan.v6"
e=d["last_execution"]
assert e["closure_authorized"] is True, e
assert e["partial_execution"] is True, e
assert e["contributions_replayed"] > 0, e
assert e["contributions_executed"] > 0, e
PY

printf 'partial detector execution: dirty reverse-support closure replay + rebuild equals clean oracle\n'
