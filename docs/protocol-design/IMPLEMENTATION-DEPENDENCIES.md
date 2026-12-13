# EMCL v1 Implementation Dependencies (Proposed)

| | |
| --- | --- |
| Status | **W1 and W30 complete (2026-12-13)**: see [`DECISION-LOG.md`](DECISION-LOG.md) and [`W30-JOSE-LIBRARY-QUALIFICATION.md`](W30-JOSE-LIBRARY-QUALIFICATION.md). The rest of this plan is accepted with the ADRs; no other item has started. |
| Date | 2026-12-10 |
| Input | Roadmap W1–W26 in `EMCL-security-gap-analysis.md` §14 (the assessment) |
| Basis for changes | `ARCHITECTURE-DECISIONS.md`, `EMCL-V1-PROTOCOL-DESIGN.md` |

This document re-derives the dependency graph for W1–W26 from the proposed architecture. It identifies items to reorder, split or modify, and proposes four new items (W27, W28, W30 and a split of W24). Original IDs are kept so the two documents can be compared. W29 is intentionally unused.

---

## 1. Summary of changes

| Change | Items | Reason |
| --- | --- | --- |
| **Pull protocol fields forward into the v1 envelope** | Parts of W12 (tenant), W21 (extension rule), W22 (version rule), W23 (mode field) into W1/W2 | Fields that change the wire format cannot be added compatibly later. The *implementation* of each can stay later. |
| **Split** | W12 → W12a (P0) + W12b (P1); W21 → mechanism in W2 + adapters (P2); W22 → rules in W1/W2 + registry and deprecation policy (P2); W24 → W24a design model (P0, before spec freeze) + W24b external review (release gate) | Each original item mixes a day-one protocol commitment with later work. |
| **Move earlier** | W17 (core library and vectors) to P0 alongside W2; W20 (CI) to P0 as an enabler | Every P0 acceptance criterion needs automated tests and shared vectors. |
| **Raise conditionally** | W15 (audit) to P0 for any tenant handling regulated data; W12b to P0 for any multi-tenant launch | Audit and isolation are preconditions for those deployments, not enhancements. |
| **New** | W27 discovery metadata and key publication; W28 agent key provisioning and registration; W30 JOSE library qualification | Gaps in the assessment's roadmap that the proposed design depends on. |
| **Modify scope or acceptance** | W2, W3, W4, W6, W8, W9, W16, W23 | Align with ADR decisions; W16's "complete initialize" criterion is obsolete for MCP 2026-07-28. |

---

## 2. Revised dependency graph

```mermaid
flowchart TD
  W1["W1 Normative v1 spec + ADR approval"] --> W30["W30 JOSE library qualification (new)"]
  W1 --> W2["W2 Envelope incl. tnt, mode, dst, rpk, xcrit, v"]
  W30 --> W2
  W1 --> W10["W10 Strict validation, error mapper, limits"]
  W1 --> W24a["W24a Formal model of design (split)"]
  W2 --> W24a
  W2 --> W17["W17 emcl-core + shared vectors (moved to P0)"]
  W30 --> W17
  W2 --> W3["W3 Per-agent signatures"]
  W30 --> W3
  W2 --> W5["W5 Tenant-scoped key registry"]
  W1 --> W28["W28 Agent key provisioning (new)"]
  W5 --> W28
  W2 --> W9["W9 Full JSON-RPC payload + mirror"]
  W5 --> W27["W27 Discovery metadata + key publication (new)"]
  W2 --> W27
  W3 --> W8["W8 Signed, rpk-encrypted responses"]
  W27 --> W8
  W3 --> W4["W4 Token validation + binding"]
  W5 --> W4
  W2 --> W12a["W12a Tenant enforcement in core paths (split, P0)"]
  W4 --> W12a
  W5 --> W12a
  W4 --> W6["W6 Replay store"]
  W12a --> W6
  W4 --> W7["W7 Deny-by-default authorization"]
  W9 --> W7
  W11["W11 TLS + mTLS, tools private"]
  W20["W20 CI, pinned deps, scanning (moved earlier)"] --> W17
  W6 --> G3{{"Gate G3: first single-tenant deployment"}}
  W7 --> G3
  W8 --> G3
  W10 --> G3
  W11 --> G3
  W28 --> G3
  W24b["W24b External review + pen test (split)"] --> G3
  W12a --> W12b["W12b Full isolation suite, quotas, audit partitions"]
  W6 --> W12b
  W12b --> G4{{"Gate G4: multi-tenant"}}
  W12b --> W13["W13 KMS/HSM lifecycle, rotation, revocation"]
  W27 --> W13
  W5 --> W13
  W7 --> W14["W14 Policy engine, rate and size limits"]
  W12b --> W14
  W4 --> W15["W15 Tamper-evident audit"]
  W12a --> W15
  W15 --> G5{{"Gate G5: regulated data"}}
  W13 --> G5
  G4 --> G5
  W9 --> W16["W16 MCP profiles (2026-07-28)"]
  W8 --> W16
  W27 --> W16
  W6 --> W18["W18 Production runtime"]
  W10 --> W18
  W18 --> W19["W19 Observability"]
  W17 --> W21["W21 Framework adapters"]
  W27 --> W22["W22 Algorithm registry + deprecation policy"]
  W8 --> W23["W23 e2e mode implementation"]
  W17 --> W23
  W27 --> W23
  W4 --> W25["W25 Delegation chains"]
  W12b --> W25
  W15 --> W26["W26 External audit anchoring"]
  W19 --> W26
```

---

## 3. Item-by-item changes

| ID | Original priority | Original dependencies | Revised priority | Revised dependencies | Change and reason |
| --- | --- | --- | --- | --- | --- |
| W1 | P0 | — | P0 | — | **Modify scope.** Includes approval of ADR-001 to ADR-015, the error code registry (UD-9), the MCP profile rules, and the version, extension, mode and tenant rules. Output: approved `EMCL-V1-PROTOCOL-DESIGN.md`. |
| W2 | P0 | W1 | P0 | W1, W30 | **Modify scope.** Envelope per design §5–§7, including `tnt`, `mode`, `dst`, `rpk`, `ath`, `prof`, `ext`/`xcrit` and `v`. Algorithm choices depend on W30 evidence (UD-1, UD-2, UD-8). |
| W3 | P0 | W2 | P0 | W2, W30 | ES256 MTI / Ed25519 SHOULD per ADR-003; remove HMAC and `keys.py` as a key source. |
| W4 | P0 | W3, W5 | P0 | W3, W5 | **Modify acceptance.** Binding is `token.client_id == emcl.iss`, not `sub == sender` (ADR-006). Add `ath` and optional `cnf.jkt` checks. Tenant derivation per UD-5. |
| W5 | P0 | W2 | P0 | W2 | Tenant-scoped from the first version (absorbs registry part of W12). Key states `pending/active/retiring/revoked`. |
| W6 | P0 | W2 | P0 | W4, W12a | **Reorder.** The replay key `(tnt, iss, jti)` needs an authenticated sender and tenant, which W4 and W12a provide. Concurrency acceptance criterion kept (100 copies, 3 instances, exactly 1). |
| W7 | P0 | W4, W9 | P0 | W4, W9 | Unchanged. Placement per design §11 (after mirror check). |
| W8 | P0 | W2, W3 | P0 | W3, W27 | **Modify scope.** Response encryption to per-request `rpk`; `rqh` over the JWS signing input; `seq`/`fin` for streams (ADR-005). Needs W27 so agents can obtain gateway signing keys. |
| W9 | P0 | W2 | P0 | W2 | Mirror includes `n` (tool/prompt name or resource URI). Byte-exact forwarding. |
| W10 | P0 | W1 | P0 | W1 | Uses the error codes and status mapping from design §14. |
| W11 | P0 | — | P0 | — | Unchanged. Can start immediately. |
| W12 | P1 | W4, W5, W6 | **Split** | | |
| W12a | — | — | **P0** | W2, W4, W5 | Tenant in header, token-derived tenant, tenant-specific audience, tenant-first keys in registry and replay store. |
| W12b | — | — | P1 (**P0 for a multi-tenant launch**) | W12a, W6 | Full cross-tenant test suite (ST-TEN-*), per-tenant quotas, audit partitions, per-tenant KMS keys. |
| W13 | P1 | W5, W12 | P1 (P0 for G5) | W5, W12b, W27 | Rotation publishes through W27 metadata. Includes destroying retired encryption keys (ST-KEY-06). |
| W14 | P1 | W7, W12 | P1 | W7, W12b | Unchanged. |
| W15 | P1 | W4, W12 | P1 (**P0 for regulated data**) | W4, W12a | Audit events as named in design §13.3; never payloads or tokens. Evidence retention per UD-12. |
| W16 | P1 | W9 | P1 | W9, W8, W27 | **Modify acceptance.** Target MCP 2026-07-28: `server/discover`, `tools/list`, `tools/call`, SSE with progress, MRTR retry, `subscriptions/listen`. Replace "complete initialize". Add `Mcp-Param-*` prohibition on the EMCL hop and header regeneration downstream. Legacy support per UD-7. |
| W17 | P1 | W2 | **P0** | W2, W30, W20 | **Move earlier.** Gate G2 needs two independent implementations passing shared vectors. Starts with W2 so spec and vectors evolve together. |
| W18 | P1 | W6, W10 | P1 | W6, W10 | Unchanged. |
| W19 | P1 | W18 | P1 | W18 | Unchanged. Trace context MUST NOT carry payload data. |
| W20 | P1 | — | **P0 enabler** | — | **Move earlier.** CI must exist before the first core code so every P0 criterion is tested automatically. |
| W21 | P2 | W17 | **Split** | | Extension *mechanism* (`ext`, `xcrit`) moves into W2 (P0). Framework *adapters* stay P2, depending on W17. |
| W22 | P2 | W1, W2 | **Split** | | Version field and rules move into W1/W2 (P0). Algorithm registry and deprecation policy stay P2, depending on W27 (metadata is how algorithms are advertised). |
| W23 | P2 | W8, W17 | P2 | W8, W17, W27, UD-15 | `mode` field and rules are in W2 from v1.0; implementation stays P2. Cannot claim protection against a malicious gateway until UD-15 (tool key authority) is resolved. |
| W24 | P2 | W2, W8 | **Split** | | |
| W24a | — | — | **P0, gate G1** | W1, W2 | Symbolic model (for example Tamarin or ProVerif) of the envelope, cross-layer binding, request-response binding and replay rule, **before** the spec and vectors freeze, when design changes are still cheap. |
| W24b | — | — | Release gate G3 | W3–W11 | External cryptographic review of the frozen spec and penetration test of the gateway. |
| W25 | P3 | W4, W12 | P3 | W4, W12b | Uses the extension mechanism (`act` extension). |
| W26 | P3 | W15, W19 | P3 | W15, W19 | Unchanged. |
| **W27** | — | — | **P0 (new)** | W2, W5 | Discovery metadata and key publication: RFC 9728 Protected Resource Metadata per tenant with `jwks_uri` and EMCL parameters (design §16.1), optional `signed_metadata`. Without it agents have no authenticated way to learn gateway keys, versions or modes. |
| **W28** | — | — | **P0 (new)** | W1, W5 | Agent key provisioning and registration: who may register a key for which `client_id` in which tenant; approval or workload attestation; key generation guidance (non-exportable keys). The assessment's roadmap has a registry (W5) but no registration process, which is where impersonation would move once the protocol is fixed. |
| **W30** | — | — | **P0 (new)** | W1 (draft) | JOSE library qualification for each target language: `crit` handling, `Ed25519` (RFC 9864) identifier, ECDH-ES on P-256 and X25519 with `epk` validation, rejection of `none`/`HS*`/`zip`, RFC 7797 support, Wycheproof results. Produces the evidence to close UD-1, UD-2 and UD-8. |

---

## 4. Proposed phases

| Phase | Items | Exit criterion |
| --- | --- | --- |
| A. Specification | W1, W30, W2 (spec text), W24a, W20 | Gate G1: spec frozen, formal model shows no open counterexamples, UD-1/2/8/9/13 decided |
| B. Core | W17, W3, W8, W9, W2 (implementation), W10 | Gate G2: two implementations pass shared vectors and negative tests |
| C. Gateway P0 | W5, W27, W28, W4, W12a, W6, W7, W11 | Gate G3 (with W24b): first single-tenant deployment |
| D. Enterprise | W12b, W13, W14, W15, W16, W18, W19 | Gates G4 (multi-tenant) and G5 (regulated data) |
| E. Extensions | W21, W22, W23, W25, W26 | Per item |

W11 and W20 have no dependencies and can start on day one.

## 5. Critical path

W1 → W30 → W2 → W3 → W8 → (with W5 → W27 feeding W8) → W4 → W12a → W6 → G3.

The longest risk on this path is W30: if no qualified JOSE library exists for a required language, ADR-002 has to be revisited (see its "what would change this recommendation").

## 6. Items from the assessment that this review did not change

W7, W11, W14, W18, W19 and W26 keep their scope and dependencies. Their acceptance criteria in the assessment remain reasonable, with the test IDs in `SECURITY-VALIDATION-PLAN.md` as the concrete form.
