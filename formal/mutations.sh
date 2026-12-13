#!/usr/bin/env bash
# Mutation checks: remove one required check at a time and confirm the prover
# finds the attack. "falsified" (all-traces) or "verified" (exists-trace
# witness) means the attack was found, which is the expected result.
# Usage: formal/mutations.sh   (TIMEOUT per run, default 600; JOBS, default 3)
set -uo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8
here="$(cd "$(dirname "$0")" && pwd)"
timeout_s="${TIMEOUT:-600}"
tamarin="${TAMARIN:-tamarin-prover}"
outdir="${OUTDIR:-$here/out}"
mkdir -p "$outdir"

# flag theory lemma sources-lemma expected
cases=(
  "NO_OWNER_CHECK emcl_gateway.spthy request_agreement gateway_inputs_known falsified"
  "NO_CLIENTID emcl_gateway.spthy token_issued_for_iss gateway_inputs_known falsified"
  "NO_MIRROR emcl_gateway.spthy authorized_equals_forwarded gateway_inputs_known falsified"
  "NO_RQH emcl_gateway.spthy rqh_mutation_witness gateway_inputs_known verified"
  "NO_RQH emcl_gateway.spthy response_bound_unless_agent_compromised gateway_inputs_known verified"
  "NO_TOOL_OWNER emcl_e2e.spthy e2e_request_agreement tool_inputs_known falsified"
  "NO_TOOL_REPLAY emcl_e2e.spthy e2e_request_injective tool_inputs_known falsified"
)

run_case() {
  read -r flag theory lemma src expected <<<"$1"
  log="$outdir/mut_${flag}__${lemma}.txt"
  timeout "$timeout_s" "$tamarin" --derivcheck-timeout=1 "-D$flag" \
    --prove="$lemma" --prove="$src" "$here/$theory" +RTS -M3g -RTS >"$log" 2>&1
  res=$(grep -E "^  $lemma \(" "$log" | tail -1 | sed -E 's/^ +//')
  srcres=$(grep -E "^  $src \(" "$log" | tail -1 | sed -E 's/.*: //')
  ok=NO; [[ "$res" == *": $expected"* ]] && ok=yes
  printf '%-15s %-70s sources: %-20s as expected: %s\n' "$flag" "${res:-TIMEOUT or error, see $log}" "${srcres:-?}" "$ok"
  [[ "$ok" == yes && "$srcres" == verified* ]]
}
export -f run_case
export outdir timeout_s tamarin here
status=0
printf '%s\n' "${cases[@]}" | xargs -P "${JOBS:-3}" -I{} bash -c 'run_case "$1"' _ {} || status=1
if [ "$status" -ne 0 ]; then
  echo "FAIL: at least one mutation did not give its expected result (logs in $outdir)" >&2
fi
exit "$status"
