#!/usr/bin/env bash
set -euo pipefail
DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-retrieval-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT

# Two independent families make the reuse contract visible: editing one file
# should reconsider only pairs that can actually involve the changed source.
for i in 1 2 3 4; do
cat > "$work/a${i}.c" <<'C'
int sum_positive(int *xs, int n) {
  int total = 0;
  for (int i = 0; i < n; ++i) {
    if (xs[i] > 0) total += xs[i];
  }
  return total;
}
C
done
for i in 1 2 3 4; do
cat > "$work/b${i}.c" <<'C'
int count_negative(int *xs, int n) {
  int count = 0;
  for (int i = 0; i < n; ++i) {
    if (xs[i] < 0) ++count;
  }
  return count;
}
C
done

run() {
  "$DRYC" oracle "$work" --backend lexical --json --no-record
}

cold=$(run)
hot=$(run)
printf '\n/* retrieval edit */\n' >> "$work/a1.c"
edit=$(run)

python3 - "$cold" "$hot" "$edit" <<'PY'
import json, sys
cold, hot, edit = map(json.loads, sys.argv[1:])
for name, data in [('cold', cold), ('hot', hot), ('edit', edit)]:
    assert data['schema'] == 'dryc.incremental-oracle-run.v3', (name, data)
    assert data['equal'] is True, (name, data)
r0 = cold['retrieval_transaction']
r1 = hot['retrieval_transaction']
r2 = edit['retrieval_transaction']
assert r0['files_rebuilt'] == 8 and r0['files_reused'] == 0, r0
assert r1['files_reused'] == 8 and r1['files_rebuilt'] == 0, r1
assert r1['candidates_reused'] == r1['candidates_total'] and r1['candidates_rebuilt'] == 0, r1
assert r2['files_reused'] == 7 and r2['files_rebuilt'] == 1, r2
assert r2['candidates_reused'] > 0, r2
assert r2['candidates_rebuilt'] > 0, r2
assert r2['candidates_reused'] + r2['candidates_rebuilt'] == r2['candidates_total'], r2
print('differential retrieval: partial candidate reuse preserved oracle equality')
PY

# File-set changes must not renumber unrelated candidate identity. Build two
# four-file clone families, then add/remove/rename one endpoint and require the
# untouched family to remain reusable while the clean oracle stays equal.
fileset="$work/fileset"
mkdir "$fileset"
for i in 1 2 3 4; do
  cp "$work/a${i}.c" "$fileset/a${i}.c"
  cp "$work/b${i}.c" "$fileset/b${i}.c"
done
fileset_run() { "$DRYC" oracle "$fileset" --backend lexical --json --no-record; }
base=$(fileset_run)
cp "$fileset/a1.c" "$fileset/a5.c"
added=$(fileset_run)
rm "$fileset/a5.c"
removed=$(fileset_run)
mv "$fileset/b4.c" "$fileset/z4.c"
renamed=$(fileset_run)
python3 - "$base" "$added" "$removed" "$renamed" <<'PY2'
import json, sys
base, added, removed, renamed = map(json.loads, sys.argv[1:])
for x in (base, added, removed, renamed): assert x['equal'] is True, x
ra=added['retrieval_transaction']; rr=removed['retrieval_transaction']; rn=renamed['retrieval_transaction']
assert ra['files_reused'] == 8 and ra['files_rebuilt'] == 1, ra
assert ra['candidates_reused'] > 0 and ra['candidates_rebuilt'] > 0, ra
assert rr['files_removed'] == 1 and rr['candidates_reused'] > 0, rr
assert rn['files_removed'] == 1 and rn['files_rebuilt'] == 1 and rn['candidates_reused'] > 0, rn
print('file-set retrieval: add/remove/rename preserve untouched candidate identity')
PY2

# Global high-frequency suppression is the subtle cross-file dependency. Four
# identical one-line files are suppressed at max-frequency 3; deleting one file
# crosses the boundary and must create candidates among three otherwise untouched
# files. The incremental transaction must widen exactly enough to match batch truth.
sup="$work/suppression"
mkdir "$sup"
cat > "$sup/a.c" <<'C'
int f(int x) { int y = x + 1; y = y * 2; y = y - 3; return y + x; }
C
cp "$sup/a.c" "$sup/b.c"
cp "$sup/a.c" "$sup/c.c"
cp "$sup/a.c" "$sup/d.c"
args=(--backend lexical --json --no-record --token-max-frequency 3 --token-min-tokens 28 --token-min-lines 1)
before=$($DRYC oracle "$sup" "${args[@]}")
rm "$sup/d.c"
after=$($DRYC oracle "$sup" "${args[@]}")
python3 - "$before" "$after" <<'PY'
import json, sys
before, after = map(json.loads, sys.argv[1:])
assert before['equal'] is True and after['equal'] is True
assert before['finding_count'] == 0, before
assert after['finding_count'] == 3, after
r = after['retrieval_transaction']
assert r['files_removed'] == 1, r
assert r['pairs_reconsidered'] == 3, r
assert r['candidates_rebuilt'] == 3, r
print('suppression-boundary invalidation: unchanged pairs rebuilt exactly when required')
PY

# A valid path containing garbage must never become truth. Corrupt the complete
# retrieval generation and require the next oracle run to rebuild it safely.
retrieval="$work/.dryc/cache/retrieval-v1/current.idx"
[[ -f "$retrieval" ]]
printf 'CORRUPTED RETRIEVAL GENERATION\n' > "$retrieval"
repaired=$(run)
python3 - "$repaired" <<'PY'
import json, sys
x=json.loads(sys.argv[1])
assert x['equal'] is True, x
r=x['retrieval_transaction']
assert r['snapshot_loaded'] is False, r
assert r['snapshot_written'] is True, r
print('corrupt retrieval generation: rejected and rebuilt')
PY
