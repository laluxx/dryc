#!/usr/bin/env bash
set -euo pipefail
DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-concurrency.XXXXXX")
trap 'rm -rf "$work"' EXIT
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
ready="$work/writer-ready"

DRYC_FAULT_INJECT=before-current-switch \
DRYC_FAULT_MODE=pause \
DRYC_FAULT_PAUSE_MS=1800 \
DRYC_FAULT_READY_FILE="$ready" \
  "$DRYC" scan "$work" --backend lexical --json >"$work/first.json" 2>"$work/first.err" &
first_pid=$!
for _ in $(seq 1 200); do
  [[ -f "$ready" ]] && break
  sleep 0.01
done
if [[ ! -f "$ready" ]]; then
  kill "$first_pid" 2>/dev/null || true
  wait "$first_pid" 2>/dev/null || true
  echo 'first writer did not reach commit pause' >&2
  exit 1
fi

set +e
second=$("$DRYC" scan "$work" --backend lexical --json 2>&1)
second_status=$?
set -e
if [[ $second_status -eq 0 ]]; then
  echo 'concurrent writer unexpectedly committed' >&2
  exit 1
fi
grep -q 'another dryc writer is committing project intelligence' <<<"$second"
wait "$first_pid"

audit=$("$DRYC" audit "$work" --json)
python3 - "$audit" <<'PY'
import json,sys
d=json.loads(sys.argv[1])
assert d["schema"] == "dryc.transaction-audit.v2"
assert d["healthy"] is True, d
assert d["current"]["manifest_valid"] is True, d
assert "flock" in d["durability"] and "fsync" in d["durability"], d["durability"]
PY

# The OS releases flock on process exit; a subsequent writer must succeed.
"$DRYC" scan "$work" --backend lexical --json >/dev/null
printf 'transaction concurrency: losing writer refused, durable current state healthy, lock released\n'
