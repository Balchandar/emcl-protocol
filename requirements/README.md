# Pinned dependencies

Every file here is a lockfile with exact versions and SHA-256 hashes, installed with
`pip install --require-hashes`. Edit the `.in` file, then regenerate:

```sh
uv pip compile --generate-hashes --universal --python-version 3.11 runtime.in -o runtime.txt
uv pip compile --generate-hashes --universal --python-version 3.11 dev.in -o dev.txt
```

(`pip-compile --generate-hashes` from pip-tools produces the same format.)

- `runtime.txt`: the v0.1 gateway and examples. `pycryptodome` provides the `Crypto`
  namespace, so the abandoned `pycrypto` can no longer be picked up (gap V15).
- `dev.txt`: pytest, Bandit and pip-audit for CI. Constrained by `runtime.txt`.
- `../conformance/w30/requirements.txt`: the W30 harness, pinned to the qualified versions.

Dependabot proposes weekly updates for these, the GitHub Actions SHAs, the container base
image digest and the W30 Go, npm and Maven dependencies.
