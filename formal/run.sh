#!/usr/bin/env bash
# Prove every lemma of a Tamarin theory, one prover run per lemma, and print a
# one-line result for each. Usage:
#   formal/run.sh [THEORY.spthy] [-DFLAG ...]
# Environment: TIMEOUT (seconds per lemma, default 600), JOBS (parallel runs,
# default 2), TAMARIN (prover binary, default tamarin-prover).
set -euo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8

here="$(cd "$(dirname "$0")" && pwd)"
theory="${1:-$here/emcl_gateway.spthy}"
shift || true
flags=("$@")
timeout_s="${TIMEOUT:-600}"
jobs="${JOBS:-2}"
tamarin="${TAMARIN:-tamarin-prover}"
outdir="${OUTDIR:-$here/out}"
mkdir -p "$outdir"
tag="$(basename "$theory" .spthy)${flags:+_$(IFS=_; echo "${flags[*]#-D}")}"

lemmas=$(grep -E '^lemma ' "$theory" | grep -v '_mutation_' | sed -E 's/^lemma ([A-Za-z0-9_]+).*/\1/')
sources=$(grep -E '^lemma [A-Za-z0-9_]+ \[sources' "$theory" | sed -E 's/^lemma ([A-Za-z0-9_]+).*/\1/' | head -1)

prove_one() {
  local lemma="$1" log="$outdir/${tag}__$1.txt" start end rc res steps
  start=$(date +%s)
  set +e
  timeout "$timeout_s" "$tamarin" --derivcheck-timeout=1 \
    "${flags[@]}" --prove="$lemma" --prove="$sources" "$theory" \
    +RTS -M6g -RTS >"$log" 2>&1
  rc=$?
  set -e
  end=$(date +%s)
  res=$(grep -E "^  $lemma \(" "$log" | tail -1 | sed -E 's/^ +//')
  typing=$(grep -E "^  $sources \(" "$log" | tail -1 | sed -E 's/.*: //')
  if [ "$rc" = 124 ]; then res="$lemma: TIMEOUT after ${timeout_s}s"; fi
  [ -n "$res" ] || res="$lemma: ERROR (exit $rc, see $log)"
  printf '%-70s sources: %-20s %4ss\n' "$res" "${typing:-?}" "$((end - start))"
  # Fail unless both the lemma and the sources lemma verified.
  [[ "$res" == *": verified ("* && "$typing" == verified* ]]
}
export -f prove_one
export theory timeout_s tamarin outdir tag sources
export FLAGS_STR="${flags[*]:-}"

status=0
printf '%s\n' $lemmas | xargs -P "$jobs" -I{} bash -c 'flags=($FLAGS_STR); prove_one "$@"' _ {} || status=1
if [ "$status" -ne 0 ]; then
  echo "FAIL: at least one lemma did not verify (logs in $outdir)" >&2
fi
exit "$status"
