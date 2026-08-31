#!/usr/bin/env bash
set -euo pipefail

DRYC=${1:?dryc executable required}

help=$($DRYC --help)
grep -q 'CORE WORKFLOW' <<<"$help"
grep -q 'PROJECT MEMORY' <<<"$help"
grep -q 'dryc mission' <<<"$help"
grep -q 'workflow' <<<"$help"

help_json=$($DRYC --help-json)
grep -q '"schema":"dryc.cli.v5"' <<<"$help_json"
grep -q '"name":"scan"' <<<"$help_json"
grep -q '"name":"oracle"' <<<"$help_json"
grep -q '"command_actions"' <<<"$help_json"
grep -q '"value_domains"' <<<"$help_json"
grep -q '"syntax":"--token-gram <n>"' <<<"$help_json"
grep -q '"environment"' <<<"$help_json"
grep -q '"name":"DRYC_CALL_DEPTH"' <<<"$help_json"
grep -q '"name":"DRYC_UI"' <<<"$help_json"
grep -q '"name":"DRYC_VERIFY_INCREMENTAL"' <<<"$help_json"
grep -q '"name":"DRYC_ORACLE_FAIL_CLOSED"' <<<"$help_json"

oracle_help_json=$($DRYC oracle --help-json)
grep -q '"focus":"oracle"' <<<"$oracle_help_json"
grep -q -- '--oracle-warn' <<<"$oracle_help_json"

scan_help_json=$($DRYC scan --help-json)
grep -q '"focus":"scan"' <<<"$scan_help_json"
grep -q -- '--token-gram <n>' <<<"$scan_help_json"
! grep -q -- '--ui <mode>' <<<"$scan_help_json"
explore_help_json=$($DRYC explore --help-json)
grep -q -- '--ui <mode>' <<<"$explore_help_json"
grep -q '"commands":\["explore"\]' <<<"$explore_help_json"

all_help=$($DRYC --help-all)
for flag in \
  --help --help-all --help-json --version --format --json --backend --compdb \
  --record --no-record --cache --no-cache --verify-incremental --oracle-warn --token-index --no-token-index \
  --exact-only --all-findings --strict --accept --retain --quiet --color --animation \
  --hyperlinks --width --plain --window-lines --min-nonblank-lines \
  --max-findings --token-gram --token-winnow --token-min-lines \
  --token-min-tokens --token-max-frequency --token-max-candidates --exclude \
  --include-system --max-deps --no-color --no-animate --no-hyperlinks \
  --config --no-config --force --memory --unicode --ascii --ui --call-depth --limit; do
  grep -q -- "$flag" <<<"$all_help"
done

for command in \
  scan oracle inspect brief evidence mission gate status trace deps impact graph changes query explore config baseline guard \
  sarif init verify completion doctor audit gc compact; do
  command_help=$($DRYC "$command" --help)
  grep -q "dryc $command" <<<"$command_help"
done

scan_help=$($DRYC scan --help-all)
grep -q -- '--token-gram' <<<"$scan_help"
grep -q -- '--compdb' <<<"$scan_help"
grep -q -- '--color <mode>' <<<"$scan_help"
grep -q -- '--record / --no-record' <<<"$scan_help"
grep -q -- '--json' <<<"$scan_help"

deps_help=$($DRYC deps --help)
grep -q 'compiler-observed' <<<"$deps_help"
grep -q -- '--include-system' <<<"$deps_help"

impact_help=$($DRYC impact --help)
grep -q 'blast radius' <<<"$impact_help"
grep -q -- '--memory' <<<"$impact_help"

changes_help=$($DRYC changes --help)
grep -q 'dryc.incremental-plan.v6' <<<"$changes_help"

graph_help=$($DRYC graph --help)
grep -q 'persisted' <<<"$graph_help"

audit_help=$($DRYC audit --help)
grep -q 'transaction' <<<"$audit_help"
grep -q 'dryc.transaction-audit.v2' <<<"$audit_help"

gc_help=$($DRYC gc --help)
grep -q 'proven-unreachable' <<<"$gc_help"
grep -q -- '--accept' <<<"$gc_help"

compact_help=$($DRYC compact --help)
grep -q -- '--retain <n>' <<<"$compact_help"
grep -q 'dryc.transaction-compaction.v2' <<<"$compact_help"

config_help=$($DRYC config --help)
grep -q 'precedence' <<<"$config_help"

completion=$($DRYC completion bash)
grep -q '_dryc_complete' <<<"$completion"
grep -q -- '--config' <<<"$completion"
grep -q 'graph' <<<"$completion"
grep -q 'changes' <<<"$completion"
grep -q 'explore' <<<"$completion"
query_completion=$(grep '      query)' <<<"$completion")
grep -q -- '--limit' <<<"$query_completion"
! grep -q -- '--token-gram' <<<"$query_completion"
printf '%s\n' "$completion" > "${TMPDIR:-/tmp}/dryc-cli-smoke-completion.bash"
bash -n "${TMPDIR:-/tmp}/dryc-cli-smoke-completion.bash"

ascii_doctor=$($DRYC doctor --ascii)
! grep -q '●' <<<"$ascii_doctor"
! grep -q '○' <<<"$ascii_doctor"
grep -q -- '- terminal' <<<"$ascii_doctor"

version=$($DRYC --version)
grep -q '^dryc 0.22.0$' <<<"$version"

set +e
typo=$($DRYC scan . --bakend lexical 2>&1)
status=$?
set -e
[[ $status -eq 2 ]]
grep -q "did you mean '--backend'" <<<"$typo"

set +e
bad_number=$($DRYC scan . --token-gram nope 2>&1)
status=$?
set -e
[[ $status -eq 2 ]]
grep -q 'expects an integer' <<<"$bad_number"


set +e
missing_retain=$($DRYC compact . --json 2>&1)
status=$?
set -e
[[ $status -eq 2 ]]
grep -q 'requires explicit --retain' <<<"$missing_retain"

set +e
wrong_scope=$($DRYC query symbol:parse . --token-gram 40 2>&1)
status=$?
set -e
[[ $status -eq 2 ]]
grep -q "does not apply to .*dryc query" <<<"$wrong_scope"

printf 'dryc cli smoke: ok\n'
