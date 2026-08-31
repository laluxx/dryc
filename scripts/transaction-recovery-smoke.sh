#!/usr/bin/env bash
set -euo pipefail
DRYC=${1:?dryc executable required}
work=$(mktemp -d "${TMPDIR:-/tmp}/dryc-transaction-recovery.XXXXXX")
trap 'rm -rf "$work"' EXIT

write_fixture() {
  local dir=$1
  mkdir -p "$dir"
  cat > "$dir/a.c" <<'C'
int fold(int *xs, int n) {
  int total = 0;
  for (int i = 0; i < n; ++i) {
    if (xs[i] > 0) total += xs[i];
  }
  return total;
}
C
  cp "$dir/a.c" "$dir/b.c"
}

run_case() {
  local point=$1
  local expect_switch=$2
  local dir="$work/${point}"
  write_fixture "$dir"
  "$DRYC" scan "$dir" --backend lexical --json >/dev/null
  local pointer="$dir/.dryc/intelligence-v1/current"
  [[ -f "$pointer" ]]
  local before
  before=$(cat "$pointer")
  printf '\n/* transaction mutation: %s */\n' "$point" >> "$dir/a.c"

  set +e
  DRYC_FAULT_INJECT="$point" DRYC_FAULT_MODE=exit \
    "$DRYC" scan "$dir" --backend lexical --json >/dev/null 2>&1
  local code=$?
  set -e
  [[ $code -eq 86 ]]
  local after
  after=$(cat "$pointer")

  if [[ "$expect_switch" == yes ]]; then
    [[ "$after" != "$before" ]]
    "$DRYC" graph "$dir" --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["available"] and d["fresh"]'
  else
    [[ "$after" == "$before" ]]
    "$DRYC" graph "$dir" --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["available"] and not d["fresh"]'
  fi

  "$DRYC" scan "$dir" --backend lexical --json >/dev/null
  "$DRYC" graph "$dir" --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["available"] and d["fresh"] and d["transaction"]["transaction_id"]'
}

for point in \
  after-retrieval-generation \
  after-canonical-generation \
  after-graph-generation \
  after-transaction-evidence \
  after-manifest-generation \
  before-current-switch
do
  run_case "$point" no
done
run_case after-current-switch yes
printf 'transaction recovery: all staged boundaries fail closed; atomic current switch defines visibility\n'
