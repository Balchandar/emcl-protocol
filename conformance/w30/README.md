# W30 JOSE library qualification harness

Evidence for [`docs/protocol-design/W30-JOSE-LIBRARY-QUALIFICATION.md`](../../docs/protocol-design/W30-JOSE-LIBRARY-QUALIFICATION.md).

`gen/gen.py` builds 977 language-neutral cases (`cases.json`) from pyca/cryptography primitives and Wycheproof vectors, with fresh test keys on each run. Each harness verifies or decrypts every case with its library and writes `results/<lib>.json`. `gen/score.py` scores the results and checks the tokens each library produced against the reference implementation.

## Run

```sh
git clone https://github.com/C2SP/wycheproof.git /tmp/wycheproof   # tested at c0cfeee
WP=/tmp/wycheproof/testvectors_v1
python3 -m venv venv && venv/bin/pip install joserfc==1.8.0 jwcrypto==1.6.3 cryptography
venv/bin/python gen/gen.py $WP cases.json
mkdir -p out
venv/bin/python py/run_joserfc.py cases.json out/joserfc.json
venv/bin/python py/run_jwcrypto.py cases.json out/jwcrypto.json
(cd ts && npm install && node run_jose.mjs ../cases.json ../out/jose.json)
(cd go/gojose && go run . ../../cases.json ../../out/gojose.json)
(cd go/jwx && go run . ../../cases.json ../../out/jwx.json && CRIT=1 go run . ../../cases.json ../../out/jwx-crit.json)
(cd java && mvn -q dependency:copy-dependencies -DoutputDirectory=lib && mkdir -p classes \
   && javac -d classes -cp "lib/*" src/main/java/w30/Run.java && java -cp "classes:lib/*" w30.Run ../cases.json ../out)
venv/bin/python gen/score.py cases.json out
```

Primitive-level vectors:

```sh
venv/bin/python prim/extract.py $WP prim/vectors.json
venv/bin/python prim/prim_py.py prim/vectors.json out/prim_py.json
node prim/prim_node.mjs prim/vectors.json out/prim_node.json
(cd prim/go && go run . ../vectors.json ../../out/prim_go.json)
(cd prim/java && javac -cp "../../java/lib/*" -d . Prim.java && java -cp ".:../../java/lib/*" Prim ../vectors.json ../../out/prim_java.json)
```

`results/` holds the scored output from the 2026-12-13 run (`summary.json`, `score.txt`, `primitives-summary.json`, `overhead.json`).

Expectations: `accept`/`reject` must match; `either` is recorded but not scored (for example high-S ECDSA, Wycheproof "acceptable" X25519 vectors with a non-zero shared secret). An all-zero X25519 shared secret is always expected to be rejected (ADR-004).
