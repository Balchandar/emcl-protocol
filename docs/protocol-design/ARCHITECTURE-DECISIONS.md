# EMCL v1 Architecture Decision Records

| | |
| --- | --- |
| Status | **Accepted 2026-12-13.** ADR-001 to ADR-015 approved as written; UD outcomes are recorded in [`DECISION-LOG.md`](DECISION-LOG.md). |
| Date | 2026-12-10 |
| Applies to | EMCL v1 protocol design (`EMCL-V1-PROTOCOL-DESIGN.md`) |
| Repository baseline | `main` at commit `6bcebb0` |

This document records the major EMCL v1 design choices: what was considered, the trade-offs, the recommendation, and what is still open. Section 1 sets out the evidence the decisions rest on. Sections 2 to 16 are the decision records. Section 17 lists the decisions that remain open and the evidence needed to close them.

Conventions:

- **Repository evidence** cites a file and line in commit `6bcebb0`.
- **Assessment** means `EMCL-security-gap-analysis.md` (2026-12-10), the earlier gap analysis that defines work items W1 to W26. It is an input here, not an authority.
- **Recommendation** marks an architectural judgement that is not established fact.
- External claims cite standards. Where a claim about library or product support could not be verified for this review, it says so.

---

## 1. Evidence base

### 1.1 What the repository contains

The repository has 11 commits on `main`, all by one author between 2025-07-15 and 2025-12-03, and 508 lines in total. There are no tests, no CI, no dependency manifest and no tags. An earlier `EMCL-v0.1.md` was created in the repository root (`85e8fb3`), then deleted (`3831f92`) and recreated under `spec/` (`a9bcfed`). The only later changes are the RFC (`36f8cec`, 2025-08-04) and a README rewrite (`6bcebb0`, 2025-12-03).

| File | Lines | What it actually does |
| --- | --- | --- |
| `gateway/server.py` | 67 | One Flask route. Verifies HMAC-SHA256 over `{method, params_encrypted, meta, keyId}`, checks a ±300 s timestamp window, decrypts AES-256-GCM, POSTs only `params` to a hardcoded tool URL, and encrypts the tool's reply with the same key. |
| `examples/example_client.py` | 45 | Builds and signs a request with the shared keys. Sends a placeholder bearer token. Never decrypts or verifies the response. |
| `examples/mock_tool_server.py` | 10 | Echoes the request body. No authentication. |
| `keys.py` | 3 | Two hardcoded 32-byte keys (AES and HMAC), used by every party. |
| `spec/EMCL-v0.1.md` | 158 | Envelope, crypto model, replay rules, JWT identity, policy, audit. Says EMCL is "built on top of" MCP. |
| `rfc/emcl-001.md` | 103 | A different envelope and identity header, optional RSA signing, SDK goals. |
| `README.md` | 101 | Feature list. Says MCP is optional and calls MCP "OpenAI's". |

### 1.2 Decisions worth keeping

These are sound and carry into v1 unchanged in intent:

| Decision | Evidence | Why it is kept |
| --- | --- | --- |
| AES-256-GCM as the content cipher, 96-bit random IV, 128-bit tag, verify-and-decrypt in one call | `server.py:12-23`, `example_client.py:7-11` | Correct primitive and correct API use. It is also `A256GCM` in JOSE ([RFC 7518 §5.3](https://www.rfc-editor.org/rfc/rfc7518#section-5.3)) and an HPKE AEAD ([RFC 9180 §7.3](https://www.rfc-editor.org/rfc/rfc9180#section-7.3)). |
| Authenticate before decrypting | `server.py:45-53` | Limits decryption-oracle exposure and wasted work. v1 keeps the ordering and makes it normative. |
| Constant-time comparison of MACs | `server.py:30` (`hexverify`) | Correct. v1 replaces the HMAC with signatures, but the rule applies to any secret-dependent comparison. |
| Separate keys for separate purposes | `keys.py:2-3` | Key separation is retained (signing and encryption keys are separate in v1). |
| Timestamp inside the authenticated data | `meta` is inside the HMAC, `server.py:43` | v1 keeps freshness claims in the signed, AAD-bound header. |
| EMCL wraps JSON-RPC and is not tied to MCP | `README.md:25-36` | Correct position. It becomes ADR-001. |
| Tool servers are private to the gateway; payloads are never logged | `spec/EMCL-v0.1.md:114-118` | Becomes the gateway-mode trust boundary and audit rule. |
| Audit field list | `spec/EMCL-v0.1.md:130-139` | Reasonable starting point; v1 extends it. |
| "Old keys for verification only" | `spec/EMCL-v0.1.md:91-95` | Becomes the `retiring` key state. |

### 1.3 Contradictory protocol definitions

| Topic | `spec/EMCL-v0.1.md` | `rfc/emcl-001.md` | `README.md` | Code |
| --- | --- | --- | --- | --- |
| Envelope fields | `method, params_encrypted, sig, keyId, meta{agentId,timestamp,nonce}` (l. 25-37) | `emcl_version, enc, sig, nonce, ts` (l. 62-70) | Points to spec | Spec format |
| Version | `v0.1` (l. 158) | `"emcl_version": "1.0"` (l. 64) | None | None |
| Identity header | `Authorization: Bearer` (l. 101) | `x-emcl-agent-token` (l. 50) | "JWT-based" | Neither is read |
| Signature | HMAC-SHA256 | HMAC or RSA-SHA256 (l. 43) | HMAC | HMAC only |
| Relationship to MCP | "Built on top of MCP" (l. 5) | "Wraps ... MCP" (l. 5) | "Not tied to" MCP (l. 27) | No JSON-RPC structure at all |
| End-to-end | Not claimed | "Encrypt ... end-to-end", "verify ... tool authenticity" (l. 28-29) | "end-to-end encryption" (l. 13) | Gateway decrypts and sends plaintext to the tool (`server.py:58`) |
| Error format | `{"error": "<reason>"}` (l. 122-126) | Not defined | Not defined | Same as spec, plus leaked exception text (`server.py:55`, `61`) |

The README attributes MCP to OpenAI (`README.md:78`). MCP was introduced by Anthropic and is maintained at modelcontextprotocol.io.

### 1.4 Security assumptions that are invalid or unverified

| Assumption in the documents | Status | Evidence |
| --- | --- | --- |
| A shared symmetric key can identify an agent | **Invalid.** A MAC under a key shared by N parties authenticates membership of the group, not an individual. | `keys.py:2-3` is imported by client and gateway; `meta.agentId` is never read. |
| JWT identity is enforced | **Not implemented.** | No code reads `Authorization`. |
| Nonces are tracked for 300 s | **Not implemented.** | No nonce code in `server.py`. |
| `keyId` selects the key and enables rotation | **Not implemented.** | `CURRENT_KEY_ID` (`server.py:10`) is never used; `hmac_key` is always used. |
| Encryption is end-to-end | **Invalid** for the implemented design. | `server.py:57-58` forwards plaintext. |
| Responses are protected | **Partially.** Confidential to key holders only; not authenticated, not bound to the request, same key both directions. | `server.py:19-23`, `63-64`. |
| Canonical JSON makes signatures portable | **Unverified and likely false across languages.** | `json.dumps(sort_keys=True, separators=(',',':'))` escapes non-ASCII and keeps `1.0`, unlike RFC 8785 JCS; see 1.6. |
| HTTPS protects transport | **Not configured.** | `server.py:9`, `67` and `example_client.py:41` use plain `http://`. |
| The design is MCP-compatible | **Invalid.** | The JSON-RPC `jsonrpc`, `id` and `method` never reach the tool (`server.py:58`). |

### 1.5 Requirements missing from every document

No tenant concept; no audience or recipient; no request ID or response binding; no algorithm identifiers; no defined verification order; no error code set; no streaming, notification or server-initiated message handling (the RFC says streaming is "not yet defined", `rfc/emcl-001.md:87`); no key registration, revocation or distribution; no threat model; no conformance tests.

### 1.6 Independent validation of the assessment

The assessment was checked against the code and, where possible, against primary sources. Its runtime probes could **not** be reproduced in this review: Flask and pycryptodome are not installed in this environment and the review was not permitted to install packages. Probe results are therefore treated as *consistent with code reading*, not as independently re-verified.

| Assessment claim | Result of this review |
| --- | --- |
| 125 lines of code (67 + 45 + 10 + 3) | Confirmed by `wc -l`. |
| HMAC verified before decrypt, constant-time | Confirmed by reading `server.py:25-33`, `45-55`. Minor correction: pycryptodome's `verify` compares two BLAKE2s digests under a random key, not "a second keyed HMAC". The timing-safety conclusion stands. |
| Naive timestamp causes an unhandled error | Confirmed with the Python 3.13 standard library: subtracting a naive `fromisoformat` result from an aware `datetime.now(timezone.utc)` raises `TypeError`. A `Z` suffix parses on 3.13. |
| Nonce keeps about 52 random bits | Confirmed: `str(uuid.uuid4())[:16]` keeps 14 hex digits, one of which is the fixed version nibble. |
| Python canonical JSON is not portable | Confirmed: `json.dumps({"a":"é","b":1.0}, sort_keys=True, separators=(',',':'))` gives `{"a":"é","b":1.0}`. RFC 8785 JCS gives `{"a":"é","b":1}`. |
| Request ciphertext decrypts as a response | Consistent with code: same key both directions, empty AAD (`server.py:16`). Not re-run. |
| 20 probes (replay, unknown `keyId`, `agentId: admin`, missing token all accepted) | Consistent with code: none of those fields is read. Not re-run. |
| MCP checked against version 2026-07-28 | **Partly outdated.** The assessment's MCP sections describe pre-2026-07-28 mechanisms: an `initialize` handshake, `Mcp-Session-Id` passthrough, and server-to-client requests. In 2026-07-28 the handshake and protocol-level sessions are removed, servers no longer send JSON-RPC requests (replaced by Multi Round-Trip Requests), and Streamable HTTP adds required `Mcp-Method` and `Mcp-Name` headers with a `HeaderMismatch` (-32020) rule ([MCP changelog 2026-07-28](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/changelog.mdx), [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)). W16's acceptance criterion ("complete initialize") is obsolete for 2026-07-28 servers. |
| Recommended "JOSE" envelope sketch (§13.3) | **Not standard JOSE.** The sketch adds a `signature` member to a flattened JWE. JWE has no signature member ([RFC 7516 §7.2](https://www.rfc-editor.org/rfc/rfc7516#section-7.2)); standard JOSE needs nesting. ADR-002 resolves this. |
| `req_hash` = "SHA-256 of the request envelope" | **Underspecified.** It does not say which bytes. Hashing a signature value would also be unsafe because ECDSA signatures are malleable. ADR-005 fixes the input. |
| MCP header passthrough recommended | **Missing a confidentiality conflict.** MCP 2026-07-28 tells clients to mirror the tool name (`Mcp-Name`) and selected tool arguments (`Mcp-Param-*`, via `x-mcp-header`) into cleartext HTTP headers. Mirroring arguments outside the ciphertext would defeat payload encryption. ADR-008 addresses this. |
| Tenancy (W12) can wait until P1 | **Disagree in part.** The tenant must be a field of the v1 envelope from the start, or adding it later is a breaking change. See ADR-010 and `IMPLEMENTATION-DEPENDENCIES.md`. |
| Version negotiation (W22), extension mechanism (W21) and E2E (W23) are P2 | **Disagree in part.** The version field, the critical-extension rule and the trust-mode field must exist in v1.0, or they cannot be added compatibly. Their *implementation* can remain later. |
| Remaining findings V1 to V17 | Agreed on substance and severity, by code reading. |

---

## ADR-001 Scope: EMCL protects JSON-RPC 2.0; MCP is a profile

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Context.** The spec says EMCL is built on MCP, the README says it is independent, the RFC says it wraps MCP (section 1.3). The requirements ask for both generic JSON-RPC protection and MCP interoperability.

**Options.**

1. MCP-only extension: define EMCL as an MCP extension and nothing else.
2. Generic JSON-RPC protection layer, with MCP as a transport profile.
3. Generic message protection for any JSON payload.

**Trade-offs.** Option 1 ties EMCL to a specification that changes quickly: MCP 2026-07-28 removed sessions and server-initiated requests only eight months after 2025-11-25. Option 3 loses the request/response/notification semantics that request-response binding and authorization depend on. Option 2 keeps a stable core (JSON-RPC 2.0 has not changed since 2013) and isolates MCP-specific behaviour where it can version separately.

**Recommendation.** Option 2. The core protects exactly one JSON-RPC 2.0 message per envelope and knows about requests, notifications and responses. Transport and MCP behaviour live in profiles (HTTP, Streamable HTTP for MCP, stdio). `spec/EMCL-v0.1.md` and `rfc/emcl-001.md` are superseded by one normative v1 document.

---

## ADR-002 Cryptographic envelope: constrained JOSE, encrypt-then-sign

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Context.** v0.1 uses a bespoke `iv || tag || ct` layout plus an HMAC over Python-canonical JSON (section 1.4). v1 needs sender authentication, recipient confidentiality with AES-256-GCM, AAD binding of a protected header, key identification, interoperability across languages, and agility.

### Options compared

| Criterion | A. JOSE (JWS + JWE, RFC 7515/7516/7518) | B. HPKE (RFC 9180) | C. Custom envelope on standard primitives |
| --- | --- | --- | --- |
| **Sender authentication** | Not in JWE. Needs a JWS layer (nesting). Signatures are third-party verifiable, so they support audit evidence. | Base mode: none. Auth mode authenticates the sender's KEM key, but the recipient can forge such messages (no third-party verifiability), and DHKEM Auth mode is not resistant to key-compromise impersonation ([RFC 9180 §9.1.1](https://www.rfc-editor.org/rfc/rfc9180#section-9.1.1)). A signature is still needed for gateway-verifiable, auditable identity. | Whatever is designed. Typically a signature, as in A. |
| **Recipient confidentiality** | ECDH-ES to the recipient's public key with a fresh ephemeral key per message ([RFC 7518 §4.6](https://www.rfc-editor.org/rfc/rfc7518#section-4.6)). | Native: KEM to the recipient's public key. | Designed by EMCL. |
| **AES-256-GCM** | `enc: A256GCM` ([RFC 7518 §5.3](https://www.rfc-editor.org/rfc/rfc7518#section-5.3)). | AEAD `0x0002` AES-256-GCM. | Yes. |
| **AAD / protected header binding** | Built in: JWE AAD is `ASCII(BASE64URL(protected header))` ([RFC 7516 §5.1 step 14](https://www.rfc-editor.org/rfc/rfc7516#section-5.1)). JWS signs the header by construction. No JSON canonicalization needed. | `info` and `aad` inputs exist; the header format and its encoding must be designed. | Must be designed, including canonicalization. v0.1 shows the risk. |
| **Key distribution** | JWK and JWKS are already used by OAuth/OIDC; RFC 9728 Protected Resource Metadata has a `jwks_uri` for resource keys. | Needs its own key format and publication, or JOSE-HPKE once published. | Designed by EMCL. |
| **Cross-language interoperability** | Mature libraries in all mainstream languages. Support for less common features (`crit` handling, `Ed25519` alg identifier from [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864), X25519 ECDH-ES, RFC 7797) varies and must be checked per library (UD-8, W30). | RFC 9180 is in Go `crypto/hpke` (Go 1.26+), pyca/cryptography 47.0.0 (2026-04-24), OpenJDK (integrated November 2025, JDK-8325448), BoringSSL and OpenSSL. No standard envelope around it yet. | Every implementation must reproduce the format bit-for-bit. Highest risk. |
| **Implementation complexity** | Moderate. The main risks are known library pitfalls: `alg: none`, algorithm confusion, missing `epk` curve checks (invalid-curve attacks on ECDH-ES), compression. All are addressed by [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) and a strict profile. | Low for the crypto core, but the envelope, header, key IDs and signature layer are still custom. | High. |
| **Cryptographic agility** | `alg`/`enc` registry. HPKE is being added to JOSE: [draft-ietf-jose-hpke-encrypt](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/) is in the RFC Editor queue (draft -22, July 2026) with AES-256-GCM suites. That gives a standard path to HPKE and later post-quantum KEMs inside the same envelope. | KEM/KDF/AEAD identifiers. | Designed by EMCL. |
| **Security review and maturity** | Widely deployed and reviewed; known failure modes are documented. Nested sign/encrypt composition is EMCL's responsibility (see below). | Strong: CFRG standard with published analyses (Alwen et al., "Analysing the HPKE Standard", EUROCRYPT 2021). | None. Would need its own formal analysis and external review before trust. |
| **Size** | Nesting re-encodes base64url: about 1.78x the plaintext, or about 1.33x with RFC 7797 unencoded payloads (UD-8). | About 1.0x plus fixed overhead, if binary. | Can be minimal. |

### Why encrypt-then-sign

Two compositions are possible in JOSE: sign the plaintext and then encrypt (a JWS inside a JWE), or encrypt and then sign the JWE (a JWE inside a JWS).

- **Gateway policy on end-to-end traffic requires an outer signature.** In end-to-end mode (ADR-007) the gateway cannot decrypt. With sign-then-encrypt the agent's signature is inside the ciphertext, so the gateway could only authorize on fields any sender could have written, since anyone holding the tool's public key can produce a valid JWE. With encrypt-then-sign the gateway verifies the agent's signature over the routing header and ciphertext without decrypting.
- **Verify before decrypt.** Encrypt-then-sign lets every recipient authenticate the sender before touching the ciphertext, matching the ordering v0.1 already has.
- **The known weakness is closed by binding.** Encrypt-then-sign lets an attacker strip the signature and re-sign the ciphertext under their own key, claiming authorship of content they cannot read (Davis, "Defective Sign & Encrypt", USENIX 2001). EMCL places the sender identity and signing key ID inside the JWE protected header, which is the GCM AAD. A re-signed envelope then fails because the AAD names the original sender, and changing the header breaks the tag. The recipient is bound because the JWE is encrypted to its key and the header carries `aud`. The rule "JWS `kid` MUST equal the header `skid`, and the header `iss` MUST own that key" is normative in the spec.

### Recommendation

**Option A, as a constrained JOSE profile:** a JWS (flattened JSON serialization) whose payload is a JWE compact serialization. The JWE uses `ECDH-ES` direct key agreement with `A256GCM`. All EMCL claims sit in one `emcl` JWE protected-header parameter listed in `crit`. HPKE is the planned agility path, via JOSE-HPKE once it is published, as a new `alg` value rather than a new envelope.

**Rejected:** Option C, because it repeats v0.1's main problem (a format only its author's code can produce) and needs independent formal analysis before it could be trusted. **Not chosen for v1:** Option B as the envelope, because EMCL would still need a header format, key identifiers, a signature layer and key publication, which JOSE already provides, and HPKE Auth mode does not give gateway-verifiable sender identity.

**What would change this recommendation:** if measured overhead from double base64url encoding is unacceptable for target payloads and RFC 7797 is unavailable in required languages (UD-8), or if a required language has no JOSE library that passes the W30 capability checks.

---

## ADR-003 Sender authentication: per-agent asymmetric signatures

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Options.** Keep shared HMAC; per-agent HMAC keys shared with the gateway; per-agent asymmetric signatures.

**Trade-offs.** Shared HMAC cannot identify a sender (section 1.4). Per-agent HMAC keys identify the agent to the gateway, but the gateway can forge any agent's messages, there is no third-party verifiability for audit, and end-to-end mode would require every tool to hold every agent's secret. Asymmetric signatures avoid all three at a cost of tens of microseconds per operation.

**Recommendation.** Per-agent asymmetric signatures. Verifiers MUST implement ES256 (ECDSA P-256 with SHA-256, [RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)) and SHOULD implement Ed25519 ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)). ES256 is proposed as mandatory because it has the broadest HSM and cloud KMS support. Ed25519 is attractive because signing is deterministic. Both are in FIPS 186-5. HMAC is removed. The keys in `keys.py` are public in git history and must never be accepted by any v1 endpoint.

---

## ADR-004 Recipient confidentiality and content keys

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Options.** One static symmetric key (v0.1); per-tenant symmetric data keys from a KMS; per-message ECDH-ES to a recipient public key.

**Trade-offs.** A static key fails confidentiality between agents and hits the GCM random-IV usage limit of 2^32 invocations per key ([NIST SP 800-38D §8.3](https://csrc.nist.gov/pubs/sp/800/38/d/final)). KMS data keys need every agent to call the KMS, which couples agents to the gateway operator's cloud. ECDH-ES derives a fresh content key per message, so each AES-GCM key encrypts exactly one message and the IV-collision limit stops applying. Only the recipient's public key has to be distributed.

**Recommendation.** `alg: ECDH-ES` (direct key agreement, one recipient) with `enc: A256GCM`. P-256 is mandatory to implement and X25519 recommended. Recipient keys are per tenant (gateway mode) or per tool (end-to-end mode). Recipients MUST validate that `epk` is on the expected curve and reject all-zero X25519 shared secrets. JWE compression (`zip`) is forbidden.

**Accepted limitation.** Requests do not have forward secrecy against later compromise of the recipient's static private key (the same property as OHTTP, [RFC 9458](https://www.rfc-editor.org/rfc/rfc9458)). TLS provides forward secrecy on the wire. Short key lifetimes and destroying retired keys bound the exposure.

---

## ADR-005 Response protection and request-response binding

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Context.** v0.1 responses carry no signature, request reference or AAD, and use the request key (V6 in the assessment). The responder needs a way to encrypt to the requester, and the requester needs to know the response is authentic and answers this request.

**Options for response encryption.**

1. Agent registers a long-term encryption key; responses use ECDH-ES to it.
2. Agent includes a symmetric response key inside the encrypted request plaintext. Library-friendly, but the plaintext is no longer the bare JSON-RPC message and a custom framing is needed.
3. Derive a response key from the request's content key with HKDF, in the style of OHTTP ([RFC 9458 §4.4](https://www.rfc-editor.org/rfc/rfc9458#section-4.4)). Elegant, but most JOSE libraries do not expose the content key.
4. **Agent includes a fresh ephemeral public key (`rpk`) in the signed request header; responses use ECDH-ES to it.**

**Trade-offs.** Option 1 adds a second long-lived agent key with no forward secrecy for responses. Option 2 changes the payload format. Option 3 is not implementable with common libraries. Option 4 uses only standard JOSE, adds no long-term agent key, keeps the plaintext as the exact JSON-RPC message, and gives responses forward secrecy once the agent deletes the ephemeral private key. Because `rpk` sits inside the agent-signed header, an attacker cannot substitute it. The cost is one ephemeral key generation per request on the agent.

**Recommendation.** Option 4, plus:

- Every response-class message is a full EMCL envelope **signed by the responder** (gateway, or tool in end-to-end mode).
- The response header carries `rjti` (the request `jti`) and `rqh`, the SHA-256 of the request's **JWS signing input** (`ASCII(BASE64URL(JWS header) || '.' || BASE64URL(JWS payload))`). The signing input is chosen over the signature value because ECDSA signatures are malleable.
- Streams number their messages: `seq` starts at 0 and the final response carries `fin: true`. The client rejects gaps, duplicates and reordering, and treats a stream that ends without `fin` as failed.
- The client keeps per-request state (`jti`, `rqh`, JSON-RPC `id`, `rpk` private key, expected responder) and deletes it after `fin` or a timeout. That state is what blocks response replay; no shared store is needed on the client.

---

## ADR-006 Identity and trust model

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Context.** The assessment asks that token `sub` equal the envelope sender. That is wrong for the most common MCP flow: with a user-delegated token, `sub` is the **user** and the agent is the OAuth **client**. Only for `client_credentials` tokens are subject and client usually the same.

### Entities and their relationships

| Entity | Identifier | Credential | Who vouches for it |
| --- | --- | --- | --- |
| Agent (EMCL sender) | OAuth `client_id` ([RFC 9068 §2.2](https://www.rfc-editor.org/rfc/rfc9068#section-2.2)), for example a Client ID Metadata Document URL | Access token for the gateway's audience, plus one or more registered signing keys | Authorization server (client registration); key registry (key ownership) |
| Principal on whose behalf it acts | Token `sub` (user or workload) | Carried in the token | Authorization server |
| Agent signing key | `kid`, RECOMMENDED to be the RFC 7638 JWK thumbprint | Private key held by the agent runtime | Key registry entry `(tenant, client_id, kid)` |
| Gateway | Canonical resource URI per tenant, for example `https://gw.example.com/t/acme/mcp` (the RFC 8707 resource and the envelope `aud`) | TLS certificate; per-tenant signing and encryption keys | Web PKI for TLS; keys published through RFC 9728 metadata `jwks_uri` |
| Tool server | Tool ID in the tenant's tool registry (`dst`) | mTLS certificate or workload identity (gateway mode); also a registered encryption and signing key (end-to-end mode) | Tool registry under tenant administration |
| Tenant | `tnt` | Not a credential; derived from the token | Gateway configuration mapping issuer and claim to tenant |

### Token-to-key binding options

| Option | How it works | Strength | Cost |
| --- | --- | --- | --- |
| Registry binding | Gateway checks that `kid` is registered to `(tenant, client_id)` | Works with any IdP | Registry must be reachable and revocation-aware |
| Sender-constrained token (`cnf.jkt`) | IdP binds the token to the agent key thumbprint, as in DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)); gateway checks `cnf.jkt` equals the signing key thumbprint | A stolen token is useless without the key | Needs IdP support. MCP 2026-07-28 core authorization does not mention DPoP. |
| mTLS-bound token ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)) | Token bound to a TLS client certificate | Strong | Breaks where TLS terminates before the gateway; doesn't bind the envelope key |

**Recommendation.** Registry binding is mandatory. If the token carries `cnf.jkt`, the gateway MUST also check it. The envelope carries `ath`, the SHA-256 of the access token (the same construction as DPoP), so a signed message cannot be replayed with a different token.

### How impersonation is prevented

For agent B to be accepted as agent A, B would need all of:

1. A token whose `client_id` is A. The IdP issues that only to A.
2. A signature verifiable by a key registered to A in that tenant. Only A holds the private key.
3. A header naming A in `iss`, which is inside the signature and the AAD.

The gateway enforces `token.client_id == emcl.iss`, `registry(tnt, kid).owner == emcl.iss`, `JWS.kid == emcl.skid`, `token tenant == emcl.tnt`, and `ath == SHA-256(token)`. Stealing A's token alone, or A's key alone, is not enough (with `cnf.jkt`, the token is useless without the key). Stealing both is full compromise of A and is handled by revocation (W13).

Downstream, the gateway MUST NOT forward the agent's token to tools; MCP forbids token passthrough ([MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)). It authenticates to the tool with its own credential and conveys the verified identity in a token it obtains for the tool's audience (for example via token exchange, [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693), with `act` naming the agent).

---

## ADR-007 Encryption trust boundaries: gateway-terminated and end-to-end

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

| Concern | Gateway-terminated (`mode: "gateway"`) | End-to-end (`mode: "e2e"`) |
| --- | --- | --- |
| Who decrypts | Gateway | Destination tool only |
| Policy enforcement | Full: method, tool, arguments and content | Metadata only: method, tool name, sizes, identity. Argument-level policy must run in the tool. |
| Tool authorization | Gateway authorizes against verified plaintext | Gateway authorizes on the signed header mirror; the tool MUST check the mirror matches the plaintext and MAY apply its own policy |
| Payload inspection, DLP | Possible | Impossible at the gateway |
| Audit | Gateway records full metadata and decision; never the payload | Gateway records metadata; payload-level audit only in the tool |
| Key ownership | Gateway per-tenant encryption key, in KMS or HSM | Tool's encryption key, registered in the tenant's tool registry |
| Tool requirements | Any unmodified JSON-RPC or MCP server | Tool must implement EMCL core, its own replay check and response sealing |
| Replay | Gateway store | Gateway store **and** tool-side check, since a malicious gateway could replay ciphertext to the tool |
| Enterprise fit | Default for most deployments: central control and inspection | For tools whose data must not be visible to the gateway operator (for example a third-party-operated gateway in front of PHI) |
| Honest limit | The gateway is fully trusted with plaintext | Protection against a malicious gateway holds only if tool keys reach the agent through a channel the gateway cannot alter (signed by the tenant's key authority, or pinned). If the gateway distributes tool keys unsigned, it can substitute its own key. |

**Recommendation.** Support both, distinguished by an explicit, signed `mode` field and pinned per `(tenant, tool)` in gateway policy. The gateway rejects a request whose `mode` differs from the pinned mode. There is no fallback from end-to-end to gateway-terminated: a silent downgrade would be invisible to the agent. The JWE `kid` must name the gateway's tenant key in gateway mode and the destination tool's registered key in end-to-end mode. v1.0 MUST define the field and the rules even if W23 implements end-to-end later.

---

## ADR-008 MCP and JSON-RPC interoperability

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

### Facts that constrain the design (MCP 2026-07-28)

- Streamable HTTP: every client message is its own POST; the body **MUST be a single JSON-RPC request or notification**; responses are `application/json` or a request-scoped SSE stream; there is no session and no GET stream; streams are not resumable ([Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)).
- Servers do not send JSON-RPC requests; sampling, elicitation and roots use Multi Round-Trip Requests inside results ([Transports overview](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports)).
- Required headers: `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` (for `tools/call`, `resources/read`, `prompts/get`); tool parameters marked `x-mcp-header` must be mirrored as `Mcp-Param-*`; servers reject mismatches with HTTP 400 and `-32020 HeaderMismatch`.
- Authorization is OAuth 2.1 (draft) with `Authorization: Bearer` on every HTTP request, RFC 8707 resource indicators, RFC 9728 metadata and no token passthrough. On stdio, credentials come from the environment.
- stdio: newline-delimited JSON-RPC. Custom byte-stream transports SHOULD reuse stdio framing.
- Custom transports MAY exist if they preserve the JSON-RPC format, message patterns and per-request metadata.

### Options

1. **EMCL inside JSON-RPC:** a JSON-RPC message whose `params` hold an envelope. Every intermediary sees a valid MCP message, but `method`, `id` and the tool name stay in clear outside the envelope, and a plain MCP server would receive envelopes it cannot read.
2. **EMCL as a transport binding:** the HTTP body (or stdio line) is an EMCL envelope with media type `application/emcl+json`, terminated by an EMCL-aware endpoint, which delivers the inner JSON-RPC message to MCP unchanged.

**Recommendation.** Option 2. An EMCL hop is a custom transport in MCP's terms, so it is not "Streamable HTTP" to a plain MCP server. The gateway, or an EMCL-aware MCP server, terminates it and re-originates standard Streamable HTTP downstream. Specifically:

- **Core:** one JSON-RPC 2.0 message per envelope; JSON-RPC batches are not sealed in v1 (MCP has no batching in current versions); method, `id` and name are mirrored in the signed header and checked against the plaintext after decryption; notifications have no `rpk` and get no response.
- **HTTP profile:** POST with `application/emcl+json`; responses `application/emcl+json` (one envelope) or `text/event-stream` (one envelope per SSE event, with `seq`/`fin`); `Authorization: Bearer` on every request.
- **MCP Streamable HTTP profile:** the client MAY send `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` on the EMCL hop for L7 routing, but the gateway MUST NOT trust them before signature verification and MUST reject them if they differ from the signed header. **`Mcp-Param-*` headers MUST NOT be sent on an EMCL hop**, because they would expose encrypted arguments. The gateway regenerates all MCP headers from the verified plaintext when it forwards to a plain MCP server.
- **stdio profile:** one envelope per line (no embedded newlines), no gateway, keys and tenant from local configuration, in-memory replay cache for the life of the process. This is the reference case for using EMCL without a gateway.
- **Discovery:** advertise EMCL in RFC 9728 Protected Resource Metadata (additional parameters are allowed) and publish keys through its `jwks_uri`. A plain MCP client that sends `application/json` to an EMCL-required endpoint gets HTTP 415 with a JSON-RPC error pointing to the metadata.
- **Version negotiation** is out-of-band through metadata, never in-band, so an attacker cannot strip it.

The EMCL header deliberately exposes method and tool name to the gateway (and to anyone who can see inside TLS). That matches what MCP already exposes in `Mcp-Method` and `Mcp-Name`. Metadata confidentiality is a non-goal for v1.

---

## ADR-009 Versioning and extensions

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Recommendation.**

- `emcl.v` is `"MAJOR.MINOR"`. A receiver rejects an unsupported major version with the list of supported versions. A minor version may add optional fields only.
- Any new field whose being ignored would weaken security MUST be marked critical or shipped in a new major version.
- Extensions live in `emcl.ext` under namespaced names. `emcl.xcrit` lists the extensions the receiver must understand; an unknown critical extension is rejected and an unknown non-critical one is ignored. This mirrors JOSE `crit` ([RFC 7515 §4.1.11](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.11)).
- The JOSE header lists `"crit": ["emcl"]`, so a generic JOSE library that has not been told about EMCL rejects the message instead of half-processing it.
- `typ` values (`emcl+jws`; `emcl-request`, `emcl-notification`, `emcl-response`) give explicit typing against cross-protocol confusion ([RFC 8725 §3.11](https://www.rfc-editor.org/rfc/rfc8725#section-3.11)).

---

## ADR-010 Multi-tenancy

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

| Model | Isolation strength | Cost and operations | Failure blast radius |
| --- | --- | --- | --- |
| Logical (pooled) gateway | Depends on correct tenant scoping in every store, cache and policy evaluation | Lowest | A scoping bug or compromise exposes all tenants |
| Dedicated deployment ("cell") per tenant | Strong: separate processes, stores, KMS keys, possibly separate accounts or regions | Highest; fleet management needed | One tenant |
| Hybrid: pooled by default, dedicated cells on demand | Per tenant choice | Moderate | Depends on tier |

**Recommendation.** Hybrid, with the same protocol in both:

- The tenant is authenticated from the token (issuer-to-tenant mapping or a configured claim, never from the envelope alone) and repeated in the signed header (`tnt`). They must match.
- **Tenant-specific audience:** the gateway's resource URI includes the tenant, so a token or envelope for tenant A is invalid at tenant B's audience even when one IdP serves both.
- Per-tenant gateway signing and encryption keys, under per-tenant KMS keys.
- Every registry, replay namespace, policy set, rate limit, cache and audit partition is keyed by tenant first, enforced in the data-access layer rather than by convention.
- Cross-tenant calls are rejected in v1. Federation between tenants is future work via token exchange.
- For healthcare tenants handling PHI: dedicated cells, or at minimum dedicated KMS keys and dedicated replay and audit stores, are recommended. The final call depends on contractual and regulatory requirements this review does not have. No compliance claim is made.

---

## ADR-011 Replay protection

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Recommendation.** Mandatory 128-bit CSPRNG `jti`; `iat` and `exp` in the signed header; accept only if `iat <= now + 30 s`, `now - iat <= 120 s`, `exp > now` and `exp - iat <= 300 s` (proposed defaults). The replay check runs **after** signature verification (so unauthenticated traffic cannot fill the store or burn another agent's `jti`) and **before** decryption and forwarding. It is an atomic insert-if-absent on `(tnt, iss, jti)` with TTL at least the acceptance window. If the store is unavailable, the request is rejected with a retryable error (fail closed). Retries use a new `jti`. In multi-region deployments, a tenant's replay checks are pinned to a home region or a linearizable store, since asynchronous replication can admit a replay during failover. In end-to-end mode the tool also keeps its own replay check.

---

## ADR-012 Separation of EMCL core and gateway

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Recommendation.** The core (normative spec and library) covers envelope encoding and decoding, cryptographic operations, header validation, signature verification, request-response binding, version handling, the freshness check and error definitions. The replay *rule* is core; the replay *store* is an interface. Everything that needs deployment state or policy (IdP integration, registries, policy, replay store, tenancy, routing, rate limits, audit, observability, downstream credentials) belongs to the gateway.

The core must work without a gateway because:

1. MCP stdio servers run as subprocesses of the host, with no gateway in between.
2. End-to-end mode requires tools to run the core themselves.
3. Agent-to-agent JSON-RPC has no natural gateway.
4. A small, gateway-independent core can be formally modelled, fuzzed and covered by cross-language test vectors.
5. Coupling the core to one gateway would make EMCL a product feature rather than a protocol.

---

## ADR-013 Error model

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Recommendation.** Errors are JSON-RPC 2.0 error objects. The stable identifier is a string in `error.data.emcl.code` (for example `EMCL_REPLAY`). The numeric `error.code` comes from a proposed EMCL block of -33000 to -33099, which avoids the JSON-RPC reserved range (-32768 to -32000) and MCP's spec-reserved block (-32020 to -32099). Errors detected before the sender is authenticated are returned unsigned and unencrypted, with `id: null` and a coarse code, because nothing in the request is trusted yet. Errors after authentication are sealed to `rpk` and signed like any response. Detailed reasons go to the audit log, never to the caller. HTTP status codes follow MCP (401 with `WWW-Authenticate` for token failures, 403 with `insufficient_scope`).

---

## ADR-014 No JSON canonicalization in the signature path

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Recommendation.** Signatures cover base64url-encoded bytes (the JWS signing input), never re-serialized JSON. Headers and plaintext must be I-JSON ([RFC 7493](https://www.rfc-editor.org/rfc/rfc7493)): UTF-8, no duplicate member names, integers within ±(2^53 − 1). Comparisons between the header mirror and the decrypted JSON-RPC message are done on parsed values with type-exact rules (a string `"42"` does not equal the number `42`). The gateway forwards the decrypted plaintext bytes unchanged. RFC 8785 JCS is not needed.

---

## ADR-015 Algorithm agility without downgrade

**Status:** Accepted (2026-12-13). See [`DECISION-LOG.md`](DECISION-LOG.md).

**Recommendation.** Algorithms are named in the signed header and checked against a per-tenant allow-list before any cryptographic operation. Peers do not negotiate algorithms in-band; a sender picks from what the recipient publishes in metadata. A receiver rejects anything outside its allow-list, including `none`, any `HS*`, `RSA1_5`, `dir`, and any `zip`. A key may be used only with the single algorithm recorded for it in the registry (`alg` on the JWK), which blocks algorithm-confusion attacks. Deprecating an algorithm means removing it from allow-lists after a published notice period. Post-quantum protection is not provided by v1. The planned route is hybrid KEMs via JOSE-HPKE (UD-16).

---

## 17. Unresolved decisions

> **2026-12-13:** UD-1, UD-2, UD-8, UD-9 and UD-13 are decided; the rest are adopted as provisional defaults. Outcomes are in [`DECISION-LOG.md`](DECISION-LOG.md). The table below is kept as the original record.

None of these blocks writing the v1 specification text. Each blocks freezing it.

| ID | Decision | Recommendation | Evidence needed to decide | Blocks |
| --- | --- | --- | --- | --- |
| UD-1 | Mandatory signature algorithms | ES256 MTI for verifiers; Ed25519 SHOULD | Target KMS/HSM support for Ed25519 signing; FIPS module requirements of target customers; JOSE library support for the RFC 9864 `Ed25519` identifier | W3, W17 |
| UD-2 | Mandatory ECDH-ES curve | P-256 MTI; X25519 SHOULD | KMS/HSM support for ECDH key agreement on the gateway key, per curve; library `epk` validation behaviour | W2, W13 |
| UD-3 | End-to-end mode in v1.0 or v1.1 | Define in v1.0; implement after P0 (W23) | Whether any first customer requires gateway-blind payloads; tool-side adoption cost | W23 |
| UD-4 | Require `cnf.jkt` sender-constrained tokens | Optional in v1.0; required when the IdP supports it | Survey of target IdPs' DPoP / `cnf` support | W4 |
| UD-5 | Source of tenant identity | Per-issuer mapping, or a configured claim per issuer | Which IdPs and tenant claim conventions are in scope | W4, W12 |
| UD-6 | Pooled vs dedicated per tenant | Hybrid; dedicated for PHI tenants | Customer contracts, data-residency and regulatory requirements | W12, W18 |
| UD-7 | Support for MCP versions before 2026-07-28 | 2026-07-28 primary; legacy 2025-11-25 limited to request-scoped streams, no standalone GET stream | Which MCP clients and servers must work on day one | W16 |
| UD-8 | JWS payload encoding | Standard base64url in v1.0; RFC 7797 unencoded payload as a negotiated option later | Measured overhead on representative payloads; RFC 7797 support in required libraries | W2, W17 |
| UD-9 | Numeric EMCL error codes | -33000 to -33099 | Collision check with target tool ecosystems; whether to propose a block to MCP | W1, W10 |
| UD-10 | Fail-open exceptions for replay store outage | None in v1 (always fail closed) | Availability targets vs replay risk for read-only methods | W6, W18 |
| UD-11 | Governance: MCP extension vs independent spec | Independent spec with an MCP profile; consider registering an MCP extension identifier later | Maintainer decision; MCP extension process | W1, W16 |
| UD-12 | Evidence retention for non-repudiation | Retain signed headers and signatures in audit, not payloads | Legal and compliance requirements; key retention implications | W15 |
| UD-13 | Freshness window values | −120 s / +30 s, max lifetime 300 s | Measured clock skew in target environments; long-queue clients | W6 |
| UD-14 | Size limits | 4 MiB envelope default, 8 KiB decoded header | Typical MCP tool output sizes in target workloads | W10 |
| UD-15 | Tool key distribution for end-to-end mode | Tenant key authority signs tool key sets; agents verify independently of the gateway | Whether tenants can operate a key authority; PKI or transparency-log options | W23 |
| UD-16 | Post-quantum migration | Out of v1; track JOSE-HPKE hybrid KEMs | Confidentiality lifetime of protected data (PHI may need decades) | W22 |
| UD-17 | Gateway response key in end-to-end responses | Tool signs responses; gateway verifies and forwards | Whether the gateway also needs to countersign for audit | W23 |
