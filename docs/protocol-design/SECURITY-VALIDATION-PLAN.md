# EMCL v1 Security Validation Plan (Proposed)

| | |
| --- | --- |
| Status | **Proposed. No test in this plan has been implemented or run.** No results are reported here. |
| Date | 2026-12-10 |
| Validates | `EMCL-V1-PROTOCOL-DESIGN.md` (sections §, steps S0–S17), threats in `THREAT-MODEL.md` (TH-xx) |

---

## 1. Principles

1. **Every MUST has a test.** Each normative requirement maps to at least one positive or negative test.
2. **Negative tests dominate.** A security protocol fails by accepting what it should reject. For each rejection the test checks: the request is rejected; the exact error code and HTTP status from §14.3; the expected audit event and reason; **no** side effect (tool not called, replay store unchanged where specified, no plaintext in logs).
3. **Order is tested.** Where §13.3 fixes an order, tests check that a later step did not run (for example, no decryption attempt when the signature is invalid, observed through instrumentation in test builds).
4. **Cross-implementation.** Known-answer and negative vectors are shared data files consumed by every implementation (W17). A test passes only if all implementations agree.
5. **No test hooks in production builds.** Deterministic ephemeral keys for vectors are injectable only in test builds.
6. **The v0.1 probes become regression tests.** The 20 probes in the assessment (§3.3 there) are re-expressed against v1 and must all produce the correct rejection.

## 2. Test levels

| Level | Target | Harness |
| --- | --- | --- |
| L1 Core unit | `emcl-core` seal/open, header validation, binding logic | Language test framework plus shared vector files |
| L2 Vector conformance | Every core implementation | Shared JSON vector files (positive and negative) |
| L3 Gateway integration | Gateway with test IdP, registry, replay store, policy, mock tools | Containerised environment; fault injection |
| L4 Interoperability | Official MCP SDK clients and servers behind EMCL | MCP SDKs at 2026-07-28; legacy SDK for UD-7 if adopted |
| L5 Adversarial | Fuzzing, concurrency, timing | Coverage-guided fuzzers; load generators |
| L6 Assurance | Formal model, external review, penetration test | W24 |

---

## 3. Test matrix

Common fixtures: tenants `T1`, `T2`; agents `A` and `B` in `T1`, `C` in `T2`; gateway `G` with per-tenant keys; tools `tool-x` (gateway mode), `tool-e` (e2e mode) in `T1`, `tool-y` in `T2`. `V` denotes a valid request from `A` to `tool-x` that succeeds when unmodified.

### 3.1 Cryptographic known-answer tests (KAT)

| ID | Test | Expected | Acceptance criteria |
| --- | --- | --- | --- |
| ST-KAT-01 | Seal a fixed JSON-RPC request with fixed `epk`, IV, signing key (Ed25519, deterministic) and header | Byte-identical envelope to the vector | All implementations produce identical bytes |
| ST-KAT-02 | Seal with ES256 (randomised) | Envelope verifies under the vector key; signature differs per run | All implementations verify each other's output |
| ST-KAT-03 | Open each vector envelope with the vector recipient key | Plaintext equals vector plaintext byte-for-byte | 100% of positive vectors pass in every implementation |
| ST-KAT-04 | `rqh`, `ath` and RFC 7638 thumbprint computations | Equal to vector values | Exact match |
| ST-KAT-05 | Response sealed to a fixed `rpk` | Opens with the fixed `rpk` private key | Exact match |
| ST-KAT-06 | Primitive-level vectors (ECDSA, Ed25519, ECDH P-256/X25519, AES-GCM) from Project Wycheproof (now maintained under C2SP) run against each chosen library | All expected-valid accepted, all expected-invalid rejected | Zero mismatches; library rejected otherwise (W30) |

### 3.2 Tampered protected header

Parametrised family **ST-HDR-01..20**: for each field below, take `V`, change only that field in the JWE protected header, and re-encode.

Sub-variants per field: (a) **not re-signed** (signature now invalid); (b) **re-signed by A** (signature valid, AAD changed so GCM fails or a semantic check fails); (c) field **removed**; (d) field **duplicated** in the JSON.

| ID | Field | Expected with (b) re-signed |
| --- | --- | --- |
| ST-HDR-01 | `alg` | `EMCL_UNSUPPORTED_ALG` or `EMCL_DECRYPT_FAILED` |
| ST-HDR-02 | `enc` | `EMCL_UNSUPPORTED_ALG` |
| ST-HDR-03 | `kid` (JWE) | `EMCL_UNKNOWN_DESTINATION` / `EMCL_MODE_MISMATCH` |
| ST-HDR-04 | `epk` | `EMCL_DECRYPT_FAILED` |
| ST-HDR-05 | `typ` | `EMCL_MALFORMED` |
| ST-HDR-06 | `crit` | `EMCL_MALFORMED` |
| ST-HDR-07 | `emcl.v` | `EMCL_UNSUPPORTED_VERSION` (major) or `EMCL_DECRYPT_FAILED` (minor, AAD changed) |
| ST-HDR-08 | `emcl.iss` | `EMCL_UNAUTHENTICATED` |
| ST-HDR-09 | `emcl.skid` | `EMCL_UNAUTHENTICATED` |
| ST-HDR-10 | `emcl.aud` | `EMCL_WRONG_AUDIENCE` |
| ST-HDR-11 | `emcl.tnt` | `EMCL_UNAUTHENTICATED` |
| ST-HDR-12 | `emcl.rpk` | `EMCL_DECRYPT_FAILED` (AAD), and if the attacker cannot re-sign, `EMCL_UNAUTHENTICATED` |
| ST-HDR-13 | `emcl.jti` | `EMCL_DECRYPT_FAILED` |
| ST-HDR-14 | `emcl.iat` / `exp` | `EMCL_EXPIRED` or `EMCL_DECRYPT_FAILED` |
| ST-HDR-15 | `emcl.mode` | `EMCL_MODE_MISMATCH` |
| ST-HDR-16 | `emcl.dst` | `EMCL_UNKNOWN_DESTINATION` or `EMCL_DECRYPT_FAILED` |
| ST-HDR-17 | `emcl.rpc.m` | `EMCL_DECRYPT_FAILED` or `EMCL_HEADER_MISMATCH` |
| ST-HDR-18 | `emcl.rpc.id` | as ST-HDR-17 |
| ST-HDR-19 | `emcl.rpc.n` | as ST-HDR-17 |
| ST-HDR-20 | `emcl.ath` | `EMCL_UNAUTHENTICATED` |

Acceptance criteria for the whole family: for every field and every sub-variant (a) to (d), the envelope is rejected; for (a) the error is `EMCL_UNAUTHENTICATED`; for (c) and (d) the error is `EMCL_MALFORMED` or the field-specific code; the tool is never called; for (a), (c) and (d) the replay store is not written.

### 3.3 Ciphertext and signature manipulation

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-CT-01 | Flip one bit in ciphertext, not re-signed | `EMCL_UNAUTHENTICATED` at S6 | No decryption attempted (instrumented) |
| ST-CT-02 | Flip one bit in ciphertext, re-signed by A | `EMCL_DECRYPT_FAILED` at S10 | Tool not called |
| ST-CT-03 | Truncate tag; wrong IV length | `EMCL_MALFORMED` | — |
| ST-CT-04 | Empty ciphertext; non-empty encrypted-key segment | `EMCL_MALFORMED` | — |
| ST-CT-05 | Splice ciphertext from envelope X into header of envelope Y (both from A), re-signed | `EMCL_DECRYPT_FAILED` | — |
| ST-CT-06 | `epk` point not on P-256; `epk` with wrong `crv` | `EMCL_DECRYPT_FAILED` or `EMCL_MALFORMED` | No ECDH computed with the invalid point |
| ST-CT-07 | X25519 low-order `epk` | Rejected | All-zero shared secret detected |
| ST-SIG-01 | Bit flip in signature | `EMCL_UNAUTHENTICATED` | — |
| ST-SIG-02 | ECDSA signature with high-S (malleated) | Accepted or rejected consistently by all implementations; `rqh` unaffected | Behaviour documented and identical across implementations |
| ST-SIG-03 | DER-encoded ECDSA signature instead of JOSE raw R‖S | `EMCL_UNAUTHENTICATED` | — |
| ST-SIG-04 | Strip A's signature; B re-signs with B's key; JWS `kid` = B's key | Rejected (JWS `kid` ≠ `emcl.skid`, or `iss` ≠ token) | Rejected whether B uses A's or B's token |

### 3.4 Cross-agent impersonation

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-IMP-01 | B sends envelope with `iss` = A, signed with B's key, B's token | `EMCL_UNAUTHENTICATED` (S4) | Audit `emcl.binding.failed` names B's token client |
| ST-IMP-02 | B sends `iss` = A, `skid` = A's kid, signed with B's key | Rejected (S4 or S6) | — |
| ST-IMP-03 | B uses `iss` = B, `skid` = A's kid | `EMCL_KEY_INVALID` (owner mismatch) | — |
| ST-IMP-04 | Attacker with A's token, own unregistered key | `EMCL_KEY_INVALID` | Also rejected when `cnf.jkt` present and mismatched |
| ST-IMP-05 | Attacker with A's key, B's token | `EMCL_UNAUTHENTICATED` | — |
| ST-IMP-06 | B obtains A's request envelope and tries to decrypt it or A's response with B's keys | Decryption fails | Demonstrates no shared key (v0.1 regression) |

### 3.5 Cross-tenant access

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-TEN-01 | C (T2) token at T1 audience | 401 `EMCL_UNAUTHENTICATED` | — |
| ST-TEN-02 | C sends `tnt` = T1 with a key registered only in T2 | `EMCL_KEY_INVALID` / `EMCL_UNAUTHENTICATED` | Registry query issued only in T2's partition |
| ST-TEN-03 | Valid T1 envelope replayed to T2 audience | `EMCL_WRONG_AUDIENCE` | — |
| ST-TEN-04 | A requests `dst` = `tool-y` (T2) | `EMCL_UNKNOWN_DESTINATION` | — |
| ST-TEN-05 | Same `(iss, jti)` value used in T1 and T2 by distinct agents | Both accepted once | Replay namespaces independent |
| ST-TEN-06 | T2 admin queries audit for T1 records | Denied | Zero T1 records returned |
| ST-TEN-07 | T2 floods; T1 latency and success rate | T1 unaffected within agreed tolerance | Per-tenant limits enforced |
| ST-TEN-08 | Exhaustive matrix: every combination of token tenant, header tenant, key tenant, tool tenant where not all equal | Rejected | 100% of mismatched combinations rejected |

### 3.6 Replay and concurrent replay

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-REP-01 | Send `V` twice | First accepted, second `EMCL_REPLAY` | Tool called exactly once |
| ST-REP-02 | 100 identical copies of `V` sent concurrently across 3 gateway instances | Exactly 1 accepted | Holds over 1,000 repetitions with zero double acceptances |
| ST-REP-03 | Send `V` after store TTL expiry | `EMCL_EXPIRED` | Never accepted |
| ST-REP-04 | Replay store unavailable | `EMCL_UNAVAILABLE` (503) | Tool not called; no fail-open path exists |
| ST-REP-05 | B tries to pre-register A's future `jti` | Not possible: B's message with `iss` = A fails S4/S6 before S8 | Store contains no entry for A |
| ST-REP-06 | e2e: gateway replays envelope directly to `tool-e` | Tool rejects | Tool-side store works independently |

### 3.7 Request-response substitution and streams

| ID | Test | Expected (at agent) | Acceptance |
| --- | --- | --- | --- |
| ST-RSP-01 | Two concurrent requests; responses swapped | Both rejected (`rjti`/`rqh` mismatch) | No response delivered to the application |
| ST-RSP-02 | Replay a previously accepted response | Rejected (exchange closed) | — |
| ST-RSP-03 | Reflect the request envelope as a response | Rejected (`typ`, signer) | v0.1 regression |
| ST-RSP-04 | Response for agent A delivered to agent B | B rejects (`aud`, unknown `rjti`, cannot decrypt) | — |
| ST-RSP-05 | Response signed by a key not in G's published set for T1 | Rejected | Including G's T2 key |
| ST-STR-01 | SSE: drop `seq` 1 of 0..3 | Rejected at `seq` 2 | Request fails |
| ST-STR-02 | SSE: reorder | Rejected | — |
| ST-STR-03 | SSE: stream ends without `fin` | Request fails | Exchange state erased |
| ST-STR-04 | SSE: message after `fin` | Rejected | — |

### 3.8 Wrong audience, expired credentials, revoked keys

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-AUD-01 | `emcl.aud` = other gateway | `EMCL_WRONG_AUDIENCE` | — |
| ST-AUD-02 | Token `aud` ≠ T1 resource URI | 401 | `WWW-Authenticate` includes `resource_metadata` |
| ST-EXP-01 | Token expired; not yet valid | 401 | — |
| ST-EXP-02 | `iat` 31 s in future; `iat` 121 s old; `exp` ≤ now; `exp − iat` = 301 s | `EMCL_EXPIRED` | Boundary values at 30/120/300 s accepted |
| ST-KEY-01 | Signing key revoked | `EMCL_KEY_INVALID` within the revocation bound | Measured propagation ≤ agreed bound (proposed 5 min) on every instance |
| ST-KEY-02 | Key `pending` / past `not_after` | `EMCL_KEY_INVALID` | — |
| ST-KEY-03 | Key `retiring` | Accepted | — |
| ST-KEY-04 | Rotation under load | Zero failed requests attributable to rotation | Drill per W13 |
| ST-KEY-05 | Gateway encryption key rotation: agents with cached old metadata | Accepted while old key `retiring` | — |
| ST-KEY-06 | Retired gateway encryption key destroyed | Old captured requests no longer decryptable by the gateway | Verified via KMS state |

### 3.9 Algorithm downgrade and confusion

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-ALG-01 | JWS `alg: none`, empty signature | `EMCL_UNSUPPORTED_ALG` | — |
| ST-ALG-02 | JWS `HS256` keyed with the agent's public key bytes | `EMCL_UNSUPPORTED_ALG` | — |
| ST-ALG-03 | `ES256` header with an Ed25519-registered key, and vice versa | Rejected (key `alg` mismatch) | — |
| ST-ALG-04 | JWE `alg: dir`, `RSA1_5`, `ECDH-ES+A128KW`; `enc: A128GCM`, `A256CBC-HS512` | `EMCL_UNSUPPORTED_ALG` | — |
| ST-ALG-05 | `zip: DEF` present | Rejected | — |
| ST-ALG-06 | Tenant allow-list excludes Ed25519; Ed25519 envelope | Rejected | Allow-list is per tenant |
| ST-ALG-07 | JWS header carries `jwk`, `jku`, `x5u` or `x5c` | `EMCL_MALFORMED` | Key never fetched or used |

### 3.10 Unknown critical extensions and versions

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-EXT-01 | `xcrit: ["com.example.unknown"]` | `EMCL_UNSUPPORTED_EXTENSION` | — |
| ST-EXT-02 | Unknown non-critical extension | Accepted, ignored | — |
| ST-EXT-03 | `xcrit` names an extension absent from `ext` | `EMCL_MALFORMED` | — |
| ST-EXT-04 | JOSE `crit` missing `emcl`; or lists an unknown parameter | Rejected | A generic JOSE library without EMCL configuration also rejects |
| ST-VER-01 | `v: "2.0"` | `EMCL_UNSUPPORTED_VERSION` with `supported` list | — |
| ST-VER-02 | `v: "1.7"` with unknown non-critical members | Accepted | — |
| ST-VER-03 | v0.1 envelope (`params_encrypted`, `meta`, `sig`, `keyId`) signed with the `keys.py` keys | Rejected | Never accepted |

### 3.11 Malformed envelopes

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-MAL-01 | Body above size limit; header above 8 KiB | 413 / `EMCL_MALFORMED` before decoding | Memory bounded |
| ST-MAL-02 | Not JSON; JSON array; extra members; unprotected `header` member | `EMCL_MALFORMED` | Never 500 |
| ST-MAL-03 | Padded or non-URL-safe base64; whitespace inside values | `EMCL_MALFORMED` | — |
| ST-MAL-04 | JSON nested 10,000 levels | `EMCL_MALFORMED` | No crash, bounded time |
| ST-MAL-05 | Duplicate member names in header or plaintext | `EMCL_MALFORMED` | — |
| ST-MAL-06 | Integer `rpc.id` above 2^53 | `EMCL_MALFORMED` | — |
| ST-MAL-07 | Invalid UTF-8; BOM in plaintext | `EMCL_MALFORMED` | — |
| ST-MAL-08 | Wrong types for every `emcl` field | `EMCL_MALFORMED` | Never 500; never reaches S6 |
| ST-FUZZ-01 | Coverage-guided fuzzing of envelope parser, header decoder and plaintext validator | No crash, hang, 500 or unbounded allocation | ≥ 24 h CPU per release with zero findings open |

### 3.12 JSON-RPC mismatch

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-RPC-01 | Header `rpc.m` = `tools/list`, plaintext `tools/call` | `EMCL_HEADER_MISMATCH` | Authorization never evaluated with mismatched input |
| ST-RPC-02 | Header `rpc.n` = `ehr.read_vitals`, plaintext name `ehr.delete_record` | `EMCL_HEADER_MISMATCH` | Tool not called |
| ST-RPC-03 | `rpc.id` = `42`, plaintext `"42"` | `EMCL_HEADER_MISMATCH` | Type-exact comparison |
| ST-RPC-04 | `typ: emcl-request` with plaintext notification (no `id`) and vice versa | `EMCL_MALFORMED` | — |
| ST-RPC-05 | Plaintext batch array | `EMCL_MALFORMED` | — |
| ST-RPC-06 | `jsonrpc` ≠ `"2.0"`; missing `method` | `EMCL_MALFORMED` | — |
| ST-RPC-07 | Tool returns response with a different `id` | Sealed `EMCL_UPSTREAM_ERROR`; original reply not delivered | — |
| ST-RPC-08 | Forwarded bytes equal decrypted plaintext bytes | Byte equality at the mock tool | 100% across vector corpus |

### 3.13 MCP interoperability

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-MCP-01 | Official MCP SDK client (via EMCL agent adapter) → gateway → unmodified official MCP SDK server (2026-07-28): `server/discover`, `tools/list`, `tools/call` | Results identical to a direct, non-EMCL run | For TypeScript and Python SDKs at minimum |
| ST-MCP-02 | `tools/call` with SSE response carrying `notifications/progress` then result | All messages delivered in order with `seq`, final `fin` | — |
| ST-MCP-03 | MRTR: `InputRequiredResult` then retried request | Retry is a new exchange; succeeds | — |
| ST-MCP-04 | `Mcp-Method` / `Mcp-Name` on the EMCL hop differ from signed header | `EMCL_HEADER_MISMATCH` | Router-visible headers never trusted |
| ST-MCP-05 | Client sends `Mcp-Param-*` on the EMCL hop | Rejected | — |
| ST-MCP-06 | Gateway's downstream request passes MCP server-side header validation (`HeaderMismatch` not triggered) for tools with `x-mcp-header` parameters | Accepted by the MCP server | — |
| ST-MCP-07 | Plain `application/json` MCP request at an EMCL-required endpoint | 415 with metadata pointer | Plain MCP client fails clearly, not with a parse error |
| ST-MCP-08 | Cancellation: agent closes SSE stream | Gateway closes downstream stream | Observed at mock server |
| ST-MCP-09 | `subscriptions/listen` long-lived stream for ≥ 1 h | Notifications delivered and verified; no exchange-state leak | — |
| ST-MCP-10 | stdio profile: host and server exchange `tools/call` over EMCL lines with no gateway | Succeeds; tampering rejected | Demonstrates gateway independence |
| ST-MCP-11 | MCP tool errors (e.g. -32602) pass through sealed and unchanged | Delivered unchanged | — |

### 3.14 End-to-end mode

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-E2E-01 | Agent sends `mode: gateway` to a tool pinned `e2e` (and vice versa) | `EMCL_MODE_MISMATCH` | No fallback path exists |
| ST-E2E-02 | Gateway process memory and logs during an e2e request | No plaintext | Verified by canary strings |
| ST-E2E-03 | Gateway serves a substituted tool key | Agent rejects (key not signed by tenant key authority) | Requires UD-15 |
| ST-E2E-04 | Tool receives envelope whose plaintext disagrees with mirror | Tool rejects | — |

### 3.15 Gateway, errors, audit, availability

| ID | Test | Expected | Acceptance |
| --- | --- | --- | --- |
| ST-AZ-01 | Agent without scope for `tools/call ehr.write` | 403, `insufficient_scope`, `scope` param | — |
| ST-AZ-02 | No policy defined for tool | Denied | Deny-by-default |
| ST-AZ-03 | Policy service unavailable | `EMCL_UNAVAILABLE` | Fail closed |
| ST-AZ-04 | Agent-by-scope-by-tool matrix | Every cell matches the policy oracle | 100% |
| ST-GW-04 | Inspect downstream request | Agent token absent; gateway credential present | — |
| ST-GW-05 | Tool presents wrong mTLS identity | Gateway refuses to forward | — |
| ST-ERR-01 | Every error path | No exception text, hostnames, stack traces, key IDs of other tenants | Automated scan of all error bodies |
| ST-ERR-02 | Post-auth errors | Sealed to `rpk` and signed | — |
| ST-ERR-03 | Pre-auth errors | Plain JSON-RPC, `id: null` | — |
| ST-ERR-04 | Timing: decrypt failure vs mirror mismatch vs authorization deny | No statistically significant difference at agreed confidence | Measurement method agreed in W24 |
| ST-AUD-LOG-01 | Every request (accepted or rejected after S3) | Exactly one terminal audit record; no payload or token | 100% over test corpus |
| ST-AUD-LOG-02 | Audit record fields | Include tenant, `iss`, `sub`, `skid`, `jti`, `rqh`, method, tool, mode, decision, reason, policy version | — |
| ST-AUD-LOG-03 | Modify or delete one audit record | Detected | Requires W15 |
| ST-DOS-01 | Flood of invalid signatures with valid-looking tokens | Gateway stays within latency SLO for legitimate traffic | Thresholds set in W18 |
| ST-DOS-02 | Flood of unknown `kid` values | Registry/JWKS fetch rate bounded | — |
| ST-FAIL-01..05 | IdP, registry, KMS, policy, replay store each unavailable or slow | Behaviour as in §13.3 fail-closed list | 100% match |

---

## 4. Traceability

| Design area | Tests |
| --- | --- |
| §5 Envelope | ST-MAL-*, ST-CT-03/04, ST-KAT-* |
| §6–7 Headers | ST-HDR-*, ST-RPC-* |
| §8 Algorithms | ST-ALG-*, ST-CT-06/07, ST-SIG-*, ST-KAT-06 |
| §9 Keys | ST-KEY-* |
| §10 Identity | ST-IMP-*, ST-AUD-02, ST-EXP-01 |
| §11 Authorization | ST-AZ-* |
| §12 Replay | ST-REP-*, ST-EXP-02 |
| §13 Binding and order | ST-RSP-*, ST-STR-*, ST-CT-01, order instrumentation |
| §14 Errors | ST-ERR-* |
| §16 Profiles | ST-MCP-* |
| §17 Tenancy | ST-TEN-* |
| §18 Extensions, §4 versions | ST-EXT-*, ST-VER-* |
| ADR-007 modes | ST-E2E-* |

## 5. Release gates (proposed)

| Gate | Condition |
| --- | --- |
| G1 Spec freeze | W24 formal model of the envelope, binding and replay properties completed without open counterexamples; UD-1, UD-2, UD-8, UD-9, UD-13 decided |
| G2 Core release | ST-KAT, ST-HDR, ST-CT, ST-SIG, ST-ALG, ST-EXT, ST-VER, ST-MAL, ST-RPC, ST-RSP, ST-STR pass in two independent implementations; fuzzing criterion met |
| G3 First single-tenant deployment | G2, plus ST-IMP, ST-REP, ST-AUD-01/02, ST-EXP, ST-KEY-01..03, ST-AZ, ST-ERR, ST-GW, ST-FAIL, ST-MCP-01..08, ST-MCP-10 pass; external review with no open critical or high findings |
| G4 Multi-tenant deployment | G3, plus all ST-TEN pass |
| G5 Regulated data (e.g. PHI) | G4, plus ST-AUD-LOG-01..03, ST-KEY-04..06, and compliance review by qualified parties (not claimed here) |
| G6 e2e mode | ST-E2E-* pass with UD-15 resolved |

## 6. What has been verified so far

Nothing in this plan has been executed. The only checks performed during this review were standard-library experiments supporting the evidence in `ARCHITECTURE-DECISIONS.md` §1.6 (timestamp parsing, nonce entropy, Python JSON serialisation). They test the v0.1 code's assumptions, not v1.
