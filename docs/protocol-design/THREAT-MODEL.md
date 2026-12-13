# EMCL v1 Threat Model (Proposed)

| | |
| --- | --- |
| Status | **Proposed. Not approved.** Models the *proposed* v1 design in `EMCL-V1-PROTOCOL-DESIGN.md`, not the current code. |
| Date | 2026-12-10 |
| Method | Asset and trust-boundary analysis, attacker capabilities, scenario walk-through with STRIDE categories |

Section and step references (for example §12, S8) point to `EMCL-V1-PROTOCOL-DESIGN.md`. Test IDs (for example ST-REP-02) point to `SECURITY-VALIDATION-PLAN.md`.

**What this is not.** It is not evidence that the design is secure. It identifies the threats the design claims to address so they can be tested (`SECURITY-VALIDATION-PLAN.md`), formally modelled (W24) and externally reviewed.

---

## 1. System context

```mermaid
flowchart LR
  subgraph AgentHost["Agent host (TB-5)"]
    A[Agent / MCP client<br/>signing key, rpk]
  end
  subgraph GW["Gateway (per tenant or pooled)"]
    G[EMCL gateway<br/>data plane]
  end
  subgraph CP["Control plane (TB-3)"]
    IdP[Identity provider]
    KR[Key registry]
    KMS[KMS / HSM]
    POL[Policy]
    RS[Replay store]
    AU[Audit]
    TR[Tool registry]
  end
  subgraph Tools["Tool network (TB-2)"]
    T1[Tool server, gateway mode]
    T2[EMCL-aware tool, e2e mode]
  end
  A -- "TB-1: TLS + EMCL envelope + bearer token" --> G
  G -- "mTLS, plaintext JSON-RPC" --> T1
  G -- "mTLS, EMCL envelope" --> T2
  G --- IdP & KR & KMS & POL & RS & AU & TR
  A -. token issuance .- IdP
```

TB-4 (tenant boundary) cuts across the gateway and every control-plane store.

---

## 2. Assets

| ID | Asset | Security property | Where it exists |
| --- | --- | --- | --- |
| AS-1 | JSON-RPC payloads (tool arguments and results, possibly PHI) | Confidentiality, integrity | Agent; in transit; gateway memory (gateway mode); tool |
| AS-2 | Protected header metadata (method, tool name, identities, tenant) | Integrity; *not* confidentiality | Everywhere the envelope travels |
| AS-3 | Agent signing private keys | Confidentiality, integrity | Agent runtime |
| AS-4 | Gateway signing and encryption private keys | Confidentiality | KMS or HSM; gateway memory if unwrapped |
| AS-5 | Tool keys (end-to-end mode) | Confidentiality | Tool runtime |
| AS-6 | Access tokens | Confidentiality | Agent; in transit; gateway memory |
| AS-7 | Key registry and tool registry contents | Integrity, availability | Control plane |
| AS-8 | Policy | Integrity, availability | Control plane |
| AS-9 | Replay state | Integrity, availability | Replay store |
| AS-10 | Audit records | Integrity, completeness, confidentiality between tenants | Audit store |
| AS-11 | Tool capabilities (the ability to act, for example write to an EHR) | Authorized use only | Tool |
| AS-12 | Ephemeral keys (`epk`, `rpk` private parts) | Confidentiality, then erasure | Memory |

---

## 3. Trust boundaries

| ID | Boundary | Assumption |
| --- | --- | --- |
| TB-1 | Agent ↔ gateway network | Untrusted. TLS is required, but EMCL assumes TLS may terminate at an intermediary or be misconfigured. |
| TB-2 | Gateway ↔ tool network | Private, mTLS. In gateway mode, plaintext crosses it. |
| TB-3 | Gateway ↔ control plane | Trusted services over authenticated channels. Their compromise is out of scope for protocol-level defences but in scope for residual risk. |
| TB-4 | Tenant ↔ tenant | Every tenant is potentially hostile to every other. |
| TB-5 | Agent runtime | The agent host protects the key and token. The agent's *decisions* are not trusted (LLM behaviour, prompt injection). |
| TB-6 | Gateway operator ↔ tool owner (end-to-end mode only) | The gateway operator is not trusted with payloads. |

---

## 4. Attacker capabilities

| ID | Attacker | Capabilities | Does not have |
| --- | --- | --- | --- |
| AT-1 | Network attacker | Full control of TB-1 traffic where TLS is absent or terminated early: read, modify, drop, delay, replay, inject, reorder. | Any private key or valid token |
| AT-2 | Malicious agent, same tenant | Valid token and registered key for its own identity; can craft arbitrary envelopes. | Other agents' keys or tokens |
| AT-3 | Malicious tenant | Full control of its own agents, tokens, keys and tool registrations. | Anything of another tenant |
| AT-4 | Token thief | A valid access token of a victim agent (for example from logs or a compromised proxy). | Victim's signing key |
| AT-5 | Key thief | A victim agent's signing key. | Victim's token (unless also stolen) |
| AT-6 | Compromised tool | Plaintext for requests routed to it; can return arbitrary responses. | Gateway or agent keys |
| AT-7 | Malicious gateway insider | Gateway configuration, logs, memory (gateway mode). | Tool keys in end-to-end mode |
| AT-8 | Malicious gateway (end-to-end threat) | Everything AT-7 has, and control of what it forwards and what metadata it serves. | Tool private keys; tenant key-authority signing key **[UD-15]** |
| AT-9 | Unauthenticated DoS | Can send unlimited malformed or expensive requests. | Credentials |
| AT-10 | Manipulated agent (prompt injection) | Causes a legitimate agent to send legitimate-looking but harmful requests under its own identity. | Nothing beyond the agent's authority |

---

## 5. Attack scenarios, mitigations and residual risk

STRIDE: S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege.

### 5.1 Spoofing and impersonation

| ID | Scenario | STRIDE | Attacker | Mitigation in v1 | Tests | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| TH-01 | Agent B sets `emcl.iss` to agent A | S, E | AT-2 | `iss` must equal token `client_id` (S4) and own `skid` (S5); signature verified with A's key (S6) | ST-IMP-01..03 | None identified at protocol level |
| TH-02 | Agent B signs with its own key but presents A's stolen token | S | AT-2 + AT-4 | `iss` vs token `client_id` vs key owner must all agree; `ath` binds token to message | ST-IMP-04 | None if registry binding holds |
| TH-03 | Stolen token used with attacker's own key | S | AT-4 | Key must be registered to the token's `client_id` (S5); `cnf.jkt` if issued | ST-IMP-04 | Attacker who can also register a key for A (registry compromise) — out of protocol scope |
| TH-04 | Stolen signing key used with attacker's token | S | AT-5 | Token `client_id` must own the key | ST-IMP-05 | If attacker obtains both: full impersonation until revocation (bounded by §9.2.5) |
| TH-05 | Strip agent signature, re-sign ciphertext as another identity | S, R | AT-2 | `skid` and `iss` in JWE header (AAD); JWS `kid` must equal `skid` | ST-SIG-04 | None identified |
| TH-06 | Forged response from network attacker | S, T | AT-1 | Responses signed by responder key from metadata; `aud`, `rjti`, `rqh` checks | ST-RSP-01..05 | Metadata substitution if TLS to metadata is compromised; `signed_metadata` reduces this |
| TH-07 | Gateway substitutes tool key so it can read e2e traffic | I, S | AT-8 | Tool keys signed by tenant key authority and verified by the agent independently of the gateway **[UD-15]** | ST-E2E-03 | **High if UD-15 is not resolved**: without independent key distribution, e2e mode does not protect against a malicious gateway |
| TH-08 | Tool impersonated to gateway | S | AT-1 on TB-2 | mTLS / workload identity to tool | ST-GW-05 | Depends on deployment PKI |

### 5.2 Tampering and binding

| ID | Scenario | STRIDE | Attacker | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| TH-10 | Modify any header field (e.g. `dst`, `rpc.m`, `tnt`) | T, E | AT-1 | Signature covers the whole JWE; GCM AAD covers the header | ST-HDR-01..20 | None identified |
| TH-11 | Modify ciphertext, IV or tag | T | AT-1 | Signature, then GCM tag | ST-CT-01..04 | None identified |
| TH-12 | Header says `tools/call ehr.read`, plaintext calls `ehr.delete` | E | AT-2 | Mirror check S12 before authorization S13 (gateway mode); tool performs S12 in e2e | ST-RPC-01..06 | In e2e, a non-conforming tool that skips S12 would execute the mismatch; tool conformance testing required |
| TH-13 | JSON parser differentials (duplicate keys, number precision) let header and plaintext be read differently by gateway and tool | T, E | AT-2 | I-JSON with duplicate rejection; gateway forwards exact bytes; integer range limits | ST-MAL-05..08 | Tool parser behaviour outside EMCL's control |
| TH-14 | Move a valid ciphertext under a different header | T | AT-1 | Header is the AAD; signature over both | ST-CT-05 | None identified |
| TH-15 | MCP `Mcp-*` HTTP headers disagree with signed header, misleading an L7 router | T | AT-2 | Gateway ignores them before S6 and rejects mismatches | ST-MCP-04 | Intermediaries before the gateway that route on unverified headers |

### 5.3 Replay and freshness

| ID | Scenario | STRIDE | Attacker | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| TH-20 | Replay captured request | T, E | AT-1 | `jti` store, atomic, fail closed (S8) | ST-REP-01 | None within one consistent store |
| TH-21 | Concurrent replay racing across gateway instances | T | AT-1 | Atomic insert-if-absent in a linearizable store | ST-REP-02 | Async multi-region replication during failover, unless tenant pinned (§12.2.5) |
| TH-22 | Replay after store TTL expiry | T | AT-1 | TTL ≥ acceptance window; `exp` checked | ST-REP-03 | Clock skew beyond tolerance |
| TH-23 | Replay to a different gateway or tenant | T | AT-1 | `aud` and `tnt` checks; tenant-specific audience | ST-AUD-01, ST-TEN-03 | None identified |
| TH-24 | Replay of an old response | T | AT-1 | `rjti` must be outstanding; `seq`; exchange closed after `fin` | ST-RSP-02 | None identified |
| TH-25 | Gateway replays e2e ciphertext to tool | T | AT-8 | Tool keeps its own replay store | ST-E2E-04 | Tool non-conformance |
| TH-26 | Replay store outage exploited to replay | T, D | AT-1 | Fail closed (`EMCL_UNAVAILABLE`) | ST-REP-04 | Availability impact (by design) |
| TH-27 | Attacker burns victim's `jti` values | D | AT-2 | Replay key includes `iss`; insert only after signature check | ST-REP-05 | None identified |

### 5.4 Request-response substitution

| ID | Scenario | STRIDE | Attacker | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| TH-30 | Swap responses between two concurrent requests | T | AT-1 | `rjti` and `rqh` per request; `rpc.id` matches | ST-RSP-01 | None identified |
| TH-31 | Reflect request ciphertext back as a response (works in v0.1) | T | AT-1 | `typ`, direction-specific keys (`rpk`), responder signature | ST-RSP-03 | None identified |
| TH-32 | Deliver response meant for agent A to agent B | I, T | AT-1 | Encrypted to A's `rpk`; `aud` = A | ST-RSP-04 | None identified |
| TH-33 | Drop, reorder or truncate SSE stream messages | T | AT-1 | `seq`, `fin`; missing `fin` fails request | ST-STR-01..04 | Truncation causes failure, not silent loss; tools that took side effects before truncation remain (application concern) |
| TH-34 | Substitute `rpk` to read the response | I | AT-1 | `rpk` is in the signed header | ST-HDR-12 | None identified |

### 5.5 Information disclosure

| ID | Scenario | STRIDE | Attacker | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| TH-40 | Read payload on the network | I | AT-1 | ECDH-ES + A256GCM per message | ST-KAT-03 | Harvest-now-decrypt-later by a future quantum adversary **[UD-16]**; matters for PHI with long confidentiality needs |
| TH-41 | Agent in the same tenant reads another agent's traffic (possible in v0.1 via the shared key) | I | AT-2 | No shared keys; per-recipient encryption; responses to per-request `rpk` | ST-IMP-06 | None identified |
| TH-42 | Recipient static key compromised; past requests decrypted | I | AT-7 | Key in HSM/KMS; short lifetime; destroy retired keys | ST-KEY-06 | **Accepted:** no forward secrecy for requests (non-goal); TLS provides it on the wire |
| TH-43 | Tool arguments leaked via `Mcp-Param-*` headers | I | AT-1 | Forbidden on the EMCL hop (§16.3.3) | ST-MCP-05 | Clients that don't conform |
| TH-44 | Error messages leak internals or act as a decryption oracle | I | AT-9 | Coarse codes; no exception text; uniform post-auth errors | ST-ERR-01..04 | Timing side channels; requires measurement |
| TH-45 | Payloads in logs, traces or audit | I | AT-7 | Audit excludes payloads and tokens; trace context must not carry payload | ST-AUD-LOG-01 | Operational discipline |
| TH-46 | Metadata visible (method, tool, sizes, timing) | I | AT-1, AT-7 | **Non-goal** | — | Accepted; sensitive tool names may reveal clinical context |
| TH-47 | Gateway reads payload in gateway mode | I | AT-7 | **By design** in gateway mode; e2e mode available | — | Accepted for gateway mode |
| TH-48 | Invalid-curve attack on `epk` recovers gateway private key | I | AT-1 | `epk` validation mandatory (§8.4) | ST-CT-06, ST-CT-07 | Library defects; W30 checks |

### 5.6 Elevation of privilege and authorization

| ID | Scenario | STRIDE | Attacker | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| TH-50 | Call a tool outside granted scopes | E | AT-2 | Deny-by-default authorization S13 | ST-AZ-01..04 | Policy errors |
| TH-51 | Downgrade e2e to gateway mode | E, I | AT-1, AT-2 | `mode` signed; pinned per destination | ST-E2E-01 | None identified |
| TH-52 | Prompt-injected agent performs harmful but authorized calls | E | AT-10 | Least-privilege scopes; argument policy in gateway mode; audit | — | **Not mitigable by EMCL**; out of protocol scope |
| TH-53 | Token passthrough lets a tool reuse the agent's token elsewhere | E | AT-6 | Gateway never forwards agent token (§10.6) | ST-GW-04 | None at protocol level |
| TH-54 | Algorithm confusion (`alg: none`, HS256 with public key as secret) | S, E | AT-1 | Strict allow-list; key-bound `alg` (§8.1, §8.2) | ST-ALG-01..06 | Library defects |
| TH-55 | Unknown critical extension ignored by old receiver | E | AT-2 | `crit` and `xcrit` rules | ST-EXT-01..04 | None identified |

### 5.7 Tenant isolation

| ID | Scenario | STRIDE | Attacker | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| TH-60 | Token of tenant A used at tenant B | E | AT-3 | Tenant-specific audience; token tenant = `tnt` | ST-TEN-01 | Shared audience deployments rely only on S4 |
| TH-61 | `kid` of tenant A resolved in tenant B | E | AT-3 | Tenant-scoped key lookup | ST-TEN-02 | Implementation bug in data layer; mitigated by dedicated cells |
| TH-62 | Route to tenant B's tool | E | AT-3 | Tool registry scoped by tenant | ST-TEN-04 | None identified |
| TH-63 | Replay namespace collision across tenants | T | AT-3 | Replay key includes `tnt` | ST-TEN-05 | None identified |
| TH-64 | Read another tenant's audit | I | AT-3 | Tenant-scoped audit queries | ST-TEN-06 | Operator access |
| TH-65 | Noisy-neighbour exhaustion | D | AT-3 | Per-tenant rate limits and quotas | ST-TEN-07 | Pooled deployments share capacity |

### 5.8 Denial of service

| ID | Scenario | STRIDE | Attacker | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| TH-70 | Huge envelopes or headers | D | AT-9 | Size limits before decoding (S0, §5.1.5) | ST-MAL-01 | None at protocol level |
| TH-71 | Signature-verification flood | D | AT-9 | Token check (S3) and cheap binding checks (S4) before signature; pre-auth rate limits | ST-DOS-01 | Token validation itself costs CPU; caching |
| TH-72 | Deeply nested JSON | D | AT-9 | Parser depth limits | ST-MAL-04 | None identified |
| TH-73 | Unknown `kid` flood forcing registry or JWKS fetches | D | AT-9 | Negative caching; fetch rate limits | ST-DOS-02 | None identified |
| TH-74 | Dependency outage (fail closed) | D | — | By design; HA for stores | ST-FAIL-01..05 | Availability vs safety trade-off **[UD-10]** |

### 5.9 Repudiation

| ID | Scenario | STRIDE | Attacker | Mitigation | Tests | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| TH-80 | Agent denies sending a request | R | AT-2 | Asymmetric signatures; audit records `skid`, `jti`, `rqh` and decision | ST-AUD-LOG-02 | Evidence quality depends on retention of signed headers **[UD-12]**; no legal claim |
| TH-81 | Gateway insider alters audit | R | AT-7 | Tamper-evident audit (W15, W26) | ST-AUD-LOG-03 | Until W15 exists, audit integrity is not protected |

---

## 6. Residual risks requiring explicit acceptance

| ID | Risk | Owner decision needed |
| --- | --- | --- |
| RR-1 | No forward secrecy for requests against recipient static key compromise | Accept, given TLS and key rotation; or adopt an interactive key exchange in a future version |
| RR-2 | Metadata (method, tool name, identity, sizes) is not confidential | Accept for v1; consider padding and opaque tool IDs later |
| RR-3 | Gateway sees plaintext in gateway mode | Accept per tenant and tool, or require e2e mode |
| RR-4 | e2e mode depends on gateway-independent tool key distribution | Resolve UD-15 before claiming protection against a malicious gateway |
| RR-5 | Classical cryptography only | Accept for v1; plan hybrid post-quantum via JOSE-HPKE **[UD-16]** |
| RR-6 | Prompt-injected agents act within their authority | Accept as out of scope; enforce least privilege and argument-level policy |
| RR-7 | Multi-region replay window during failover | Pin tenants to a home region or accept documented risk |
| RR-8 | Correctness depends on JOSE library behaviour (`crit`, `epk` validation, algorithm handling) | Library qualification (W30) and Wycheproof-style tests |
| RR-9 | Security of the design is unproven | Formal model and external review (W24) before production |

---

## 7. Assumptions

1. Clocks at agents, gateways and tools are synchronised to within the skew in §12.1.
2. The IdP issues tokens only to correctly registered clients and includes `client_id`.
3. Key registration is authenticated and authorized (who may register a key for which `client_id`) — the registration process itself is outside the protocol and must be designed in W28.
4. KMS/HSM services enforce access control on gateway keys.
5. TLS with certificate validation protects metadata retrieval, unless `signed_metadata` with a pinned key is used.
6. The repository's `vitalSigns` example (`example_client.py:21`) suggests health data may be in scope. No specific regulatory regime was given; none is assumed satisfied.
