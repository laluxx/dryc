#!/usr/bin/env bash
set -euo pipefail
DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-work-budget.XXXXXX")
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
for name in b c d; do cp "$work/a.c" "$work/$name.c"; done

cold=$("$DRYC" scan "$work" --backend lexical --verify-incremental --json)
python3 - "$cold" <<'PY'
import json,sys
r=json.loads(sys.argv[1])["report"]
w=r["detector_execution"]["work"]
assert w["actual_lexical_keys"] > 0, w
assert w["predicted_token_pairs"] >= w["actual_token_pairs"] > 0, w
assert r["incremental"]["oracle_passed"] is True
PY

hot=$("$DRYC" scan "$work" --backend lexical --verify-incremental --json)
python3 - "$hot" <<'PY'
import json,sys
r=json.loads(sys.argv[1])["report"]
w=r["detector_execution"]["work"]
assert w["actual_lexical_keys"] == 0, w
assert w["actual_token_pairs"] == 0, w
assert r["detector_execution"]["contributions_executed"] == 0
assert r["detector_execution"]["contributions_replayed"] > 0
assert r["incremental"]["oracle_passed"] is True
PY

cat > "$work/d.c" <<'C'
int unrelated(int x) {
  x += 17;
  x *= 3;
  x -= 2;
  x ^= 5;
  x += 9;
  x /= 2;
  x -= 4;
  return x;
}
C

dirty=$("$DRYC" scan "$work" --backend lexical --verify-incremental --json)
python3 - "$dirty" <<'PY'
import json,sys
r=json.loads(sys.argv[1])["report"]
e=r["detector_execution"]
w=e["work"]
assert e["partial_execution"] is True, e
assert w["predicted_lexical_keys"] > 0, w
assert 0 < w["actual_lexical_keys"] <= w["predicted_lexical_keys"], w
assert 0 < w["actual_token_pairs"] <= w["predicted_token_pairs"], w
assert w["actual_token_pairs"] < 10, w  # cold four-file upper bound was 10
assert r["incremental"]["oracle_checked"] is True
assert r["incremental"]["oracle_passed"] is True
PY

changes=$("$DRYC" changes "$work" --json)
python3 - "$changes" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["schema"] == "dryc.incremental-plan.v6"
w=d["last_execution"]["work"]
assert w["actual_token_pairs"] <= w["predicted_token_pairs"], w
assert w["actual_lexical_keys"] <= w["predicted_lexical_keys"], w
PY

printf 'work budgets: cold/hot/dirty measured detector work and prediction bounds verified\n'
