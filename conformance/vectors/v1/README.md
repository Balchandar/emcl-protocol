# EMCL v1.0 shared test vectors

Vectors for [`spec/EMCL-v1.0.md`](../../../spec/EMCL-v1.0.md) §11. Every implementation of EMCL v1 (W17 and later) runs the same file.

| File | What it is |
| --- | --- |
| `vectors.json` | The vectors: 141 cases, 146 envelope steps |
| `gen.py` | Deterministic generator. `python3 gen.py vectors.json` reproduces the file byte for byte. |
| `emcl_ref.py` | Non-normative reference checker (receiver S1 to S12, agent A1 to A9). It shows the vectors agree with the spec text; it is not emcl-core. |
| `check.py` | Runs every vector through `emcl_ref.py`. `python3 check.py vectors.json` must report 0 failures. |

Requires Python 3.10+ and `cryptography` 44 or later (for RFC 6979 deterministic ECDSA).

**Every private key in `vectors.json` is public. Never accept these keys outside tests.**

## Format

```jsonc
{
  "token": "...",                 // the bearer token used by gateway cases
  "keys": { ... },                // private JWKs, for implementations that want to re-seal
  "contexts": { "<name>": { ... } },
  "cases": [
    {
      "id": "s4-aud-mismatch",
      "description": "...",
      "spec": "§7 S4",            // section of spec/EMCL-v1.0.md the case tests
      "context": "gateway",       // key into contexts
      "inputs": {"token": "...", "http_headers": {...}},   // per-case receiver inputs, optional
      "steps": [
        {"envelope": "<exact envelope text>",
         "expect": {"result": "reject", "error": "EMCL_WRONG_AUDIENCE", "step": "S4"}}
      ]
    }
  ]
}
```

- **steps** run in order against one fresh state (empty replay store, or a fresh copy of the agent's exchange). Multi-step cases test replay and streams.
- **expect.result** is `accept` or `reject`. For accepts, `plaintext` is the exact JSON-RPC text the receiver must deliver; `forwarded: true` means a gateway accepts an `e2e` envelope without decrypting it. For receiver rejects, `error` is the `error.data.emcl.code` the receiver must return. `step` is the verification step that must fail (S1 to S12, A1 to A9); agent-side rejects have no error code.
- **envelope** is the exact text to feed to the receiver, encoded as UTF-8. Some invalid cases contain bytes a normal serializer would never produce (duplicate members, padding).

## Contexts

Each context is the receiver context of spec §1.3, already authenticated:

| Context | Who verifies | Notes |
| --- | --- | --- |
| `gateway` | Multi-tool gateway for tenant `acme-health`, MCP profile | Token validation (S3) is assumed done: `client_id` and `tenant` are its result. `inputs.token` is the token string for the `ath` check. |
| `tool` | `e2e` tool `ehr-notes` behind the gateway | No token, no `aud` check (spec §7.3). |
| `stdio` | stdio server `ehr-notes` as its own endpoint | No token: `ath` must be absent. Checks `aud`. |
| `agent-gateway` | The agent that sent `req-valid-es256-p256` | `exchange` is the stored state of spec §8.3. |
| `agent-e2e` | The agent that sent `req-valid-e2e` | Responder is the tool. |

Context fields: `now`; `tenant`; `client_id` (null when none); `aud` (own identifier); `check_aud`; `token_profile` (`bearer`: the receiver saw the token and checks `ath`; `none`: `ath` must be absent; `relayed`: a tool behind a gateway, `ath` not checked); `profile`; allow-lists `sig_algs`, `curves`, `majors`, `extensions` (understood critical extensions); `sig_keys` (the key registry: `tnt`, `kid`, `owner`, `alg`, `status`, `nbf`, `exp`, `jwk`); `tools` (destination registry with pinned `mode` and, for `e2e`, `enc_kid`); `enc_keys` (own decryption keys, private).

## Coverage

| Area | Cases |
| --- | --- |
| Valid requests and notifications (both algorithms, both curves, string ids, minor version, extensions, `apu`/`apv`, `resources/read`, e2e at gateway and tool, stdio, boundary times) | 16 |
| S1 envelope and JWS header | 14 |
| S2 JWE structure, header profile, `emcl` fields, extensions | 43 |
| S4 to S12 (including a two-step replay case) | 48 |
| Responses: valid single, stream, sealed error, e2e; and A2 to A8 rejects | 20 |

## Adding a vector

Add it to `gen.py`, regenerate, and run `check.py`. If the reference checker disagrees, decide which of the spec, the vector or the checker is wrong before changing any of them. A vector that changes an expected error code is a spec change.
