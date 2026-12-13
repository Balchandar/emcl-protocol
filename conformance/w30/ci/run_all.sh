#!/usr/bin/env bash
# Run every W30 harness (JOSE-level and primitive-level) and score the results.
# Usage: ci/run_all.sh WYCHEPROOF_TESTVECTORS_DIR PYTHON
# Run from conformance/w30. Writes cases.json, prim/vectors.json and out/.
set -euo pipefail
WP=$1
PY=${2:-python3}

rm -rf out && mkdir -p out
"$PY" gen/gen.py "$WP" cases.json
"$PY" py/run_joserfc.py cases.json out/joserfc.json
"$PY" py/run_jwcrypto.py cases.json out/jwcrypto.json
(cd ts && npm ci --ignore-scripts --no-audit --no-fund && node run_jose.mjs ../cases.json ../out/jose.json)
(cd go/gojose && go run . ../../cases.json ../../out/gojose.json)
(cd go/jwx && go run . ../../cases.json ../../out/jwx.json && CRIT=1 go run . ../../cases.json ../../out/jwx-crit.json)
(cd java && mvn -q -B dependency:copy-dependencies -DoutputDirectory=lib && mkdir -p classes \
   && javac -d classes -cp "lib/*" src/main/java/w30/Run.java && java -cp "classes:lib/*" w30.Run ../cases.json ../out)
"$PY" gen/score.py cases.json out | tee out/score.txt

"$PY" prim/extract.py "$WP" prim/vectors.json
"$PY" prim/prim_py.py prim/vectors.json out/prim_py.json
node prim/prim_node.mjs prim/vectors.json out/prim_node.json
(cd prim/go && go run . ../vectors.json ../../out/prim_go.json)
(cd prim/java && javac -cp "../../java/lib/*" -d . Prim.java && java -cp ".:../../java/lib/*" Prim ../vectors.json ../../out/prim_java.json)
