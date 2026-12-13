# EMCL v1 Decision Log

This log records architectural sign-off on the EMCL v1 design. It is the record for roadmap item W1. Where this log and a "Proposed" label in another document disagree, this log wins.

| | |
| --- | --- |
| Date | 2026-12-13 |
| Approver | Bala (`@Balchandar`), repository owner |
| Evidence | `ARCHITECTURE-DECISIONS.md`, [`W30-JOSE-LIBRARY-QUALIFICATION.md`](W30-JOSE-LIBRARY-QUALIFICATION.md) |

## 1. Architecture decisions

ADR-001 to ADR-015 are **Accepted as written**. That includes the MCP profile rules (ADR-008), versioning and extensions (ADR-009), trust modes (ADR-007) and tenancy (ADR-010), which W1 requires.

| ADR | Title | Status |
| --- | --- | --- |
| ADR-001 | Scope: EMCL protects JSON-RPC 2.0; MCP is a profile | Accepted |
| ADR-002 | Constrained JOSE envelope, encrypt-then-sign | Accepted |
| ADR-003 | Per-agent asymmetric signatures | Accepted |
| ADR-004 | Recipient confidentiality: ECDH-ES + A256GCM | Accepted |
| ADR-005 | Response protection and request-response binding | Accepted |
| ADR-006 | Identity and trust model | Accepted |
| ADR-007 | Gateway-terminated and end-to-end trust modes | Accepted |
| ADR-008 | MCP and JSON-RPC interoperability | Accepted |
| ADR-009 | Versioning and extensions | Accepted |
| ADR-010 | Multi-tenancy | Accepted |
| ADR-011 | Replay protection | Accepted |
| ADR-012 | Separation of EMCL core and gateway | Accepted |
| ADR-013 | Error model | Accepted |
| ADR-014 | No JSON canonicalization in the signature path | Accepted |
| ADR-015 | Algorithm agility without downgrade | Accepted |

## 2. Unresolved decisions

### 2.1 Decisions that block spec freeze (gate G1): all closed

| ID | Decision | Outcome | Basis |
| --- | --- | --- | --- |
| UD-1 | Signature algorithms | **Decided.** Verifiers MUST implement ES256; SHOULD implement Ed25519 with the RFC 9864 `Ed25519` identifier. | W30: all four recommended libraries support both; jose4j and go-jose lack `Ed25519`. KMS/HSM coverage is checked per deployment. |
| UD-2 | ECDH-ES curve | **Decided.** P-256 MUST; X25519 SHOULD. | W30: both curves correct in all four recommended libraries, including `epk` validation and zero-secret rejection. |
| UD-8 | JWS payload encoding | **Decided.** Standard base64url in v1.0. RFC 7797 is deferred to a later minor version as an option advertised in metadata. | W30: measured 1.78× overhead vs ~1.33×. Attached unencoded form unreliable in 3 libraries; JWE compact contains `.`. |
| UD-9 | Numeric error codes | **Decided.** EMCL block -33000 to -33099. The string code in `error.data.emcl.code` remains the stable identifier. | Avoids JSON-RPC reserved range (-32768 to -32000) and MCP's block (-32020 to -32099). |
| UD-13 | Freshness window | **Decided.** Accept if `iat <= now + 30 s`, `now - iat <= 120 s`, `exp > now`, `exp - iat <= 300 s`. Tenants may tighten, never loosen the 300 s maximum. | Covers normal NTP skew and short queues. Revisit with measured skew. |

### 2.2 Other decisions: adopted as provisional defaults

These do not block the freeze. The recommendation in `ARCHITECTURE-DECISIONS.md` §17 is adopted as the v1 default. Items marked *provisional* depend on facts about customers, IdPs or regulators, and must be revisited when that evidence arrives.

| ID | Default adopted | Provisional? | Revisit when |
| --- | --- | --- | --- |
| UD-3 | End-to-end mode defined in v1.0, implemented after P0 (W23) | | A first customer requires gateway-blind payloads |
| UD-4 | `cnf.jkt` optional in v1.0; required when the IdP supports it | Yes | IdP survey (DPoP / `cnf` support) |
| UD-5 | Tenant from a per-issuer mapping or a configured claim per issuer | Yes | IdPs and tenant-claim conventions are known |
| UD-6 | Hybrid pooled/dedicated; dedicated for PHI tenants | Yes | Customer contracts and regulatory requirements |
| UD-7 | MCP 2026-07-28 primary; legacy 2025-11-25 limited to request-scoped streams | Yes | Day-one client and server list |
| UD-10 | No fail-open for replay store outage | | Availability targets demand otherwise |
| UD-11 | Independent spec with an MCP profile; consider an MCP extension identifier later | | Maintainer decision on MCP extension process |
| UD-12 | Retain signed headers and signatures in audit, never payloads | Yes | Legal and compliance retention requirements |
| UD-14 | 4 MiB envelope, 8 KiB decoded header | | Measured MCP tool output sizes |
| UD-15 | Tenant key authority signs tool key sets for end-to-end mode | | Before W23 claims protection against a malicious gateway |
| UD-16 | Post-quantum out of v1; track JOSE-HPKE hybrid KEMs | Yes | Confidentiality lifetime of protected data is known |
| UD-17 | Tool signs end-to-end responses; gateway verifies and forwards | | Audit requires gateway countersignature |

## 3. New requirements from W30

The library evidence adds one implementation rule. It is already implied by design §13.3 S1/S2, and is now explicit:

- emcl-core MUST enforce the header profile itself, on the decoded header bytes, before calling any JOSE library: reject duplicate member names, require `crit == ["emcl"]` exactly, reject `zip`, and check `alg` and `enc` against the allow-list. No tested library enforces all of these.
- Recommended libraries per language: joserfc (Python), jose (TypeScript), lestrrat-go/jwx v3 with `WithCritValidation(true)` (Go), nimbus-jose-jwt (Java). go-jose is not usable for EMCL.

## 4. What this unblocks

With W1 and W30 complete, the next items on the critical path are W2 (envelope implementation per design §5–§7) and W17 (emcl-core plus shared vectors), alongside W20 (CI), W11 (TLS/mTLS) and W24a (formal model, gate G1).
