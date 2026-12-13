# EMCL v1.0: Envelope Specification

| | |
| --- | --- |
| Status | **Draft for freeze.** Normative text for roadmap item W2. Freezes at gate G1, together with the formal model (W24a). Not implemented. |
| Date | 2026-12-13 |
| Version defined | `emcl.v` = `"1.0"`; JWS `typ` = `emcl+jws` |
| Design basis | [`EMCL-V1-PROTOCOL-DESIGN.md`](../docs/protocol-design/EMCL-V1-PROTOCOL-DESIGN.md) §4 to §8, §12 to §14, §18; ADR-001 to ADR-015 and UD-1, UD-2, UD-8, UD-9, UD-13 as recorded in [`DECISION-LOG.md`](../docs/protocol-design/DECISION-LOG.md) |
| Test vectors | [`conformance/vectors/v1/vectors.json`](../conformance/vectors/v1/vectors.json) (141 cases) |
| Supersedes | `spec/EMCL-v0.1.md`, `rfc/emcl-001.md` (once frozen) |

## How this document relates to the design

The design document explains *why*. This document says exactly *what* goes on the wire and *what a receiver checks, in which order, with which error*. It covers the envelope, the protected header, the plaintext, request verification, response verification and the error codes. Identity provider integration, key registries, policy, transport framing and metadata stay in the design document (§9 to §11, §16, §17) and are referenced here only where the envelope depends on them.

Where this document and the design document disagree on the envelope, this document wins and the design document is to be corrected. §12 lists every point where this document makes a choice that the design left open.

---

## 1. Conventions

### 1.1 Requirements language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY** and **OPTIONAL** are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals.

Text marked *Note (non-normative)* is explanation, not requirement.

### 1.2 Roles

| Role | Meaning |
| --- | --- |
| Sender | The party that builds an envelope. |
| Agent | The sender of a request or notification. Identified by its OAuth `client_id` (design §10). |
| Receiver | The EMCL endpoint that verifies a request or notification: a gateway, a tool behind a gateway in `e2e` mode, or a tool acting as its own endpoint (for example over stdio). |
| Responder | The party that seals response-class messages: the gateway in `gateway` mode, the tool in `e2e` mode. |
| Exchange | One request and every response-class message for it. |

### 1.3 Receiver context

Verification depends on facts the receiver already holds. This document calls them the **receiver context**. They are inputs, not envelope fields:

| Item | Source |
| --- | --- |
| `now` | A synchronised clock, as an integer NumericDate. |
| Authenticated tenant | HTTP profiles: derived from the validated access token (design §10.4). stdio: local configuration. |
| Authenticated client | HTTP profiles: the token's `client_id`. stdio: the configured peer identity, if any. A tool behind a gateway has none. |
| Access token | HTTP profiles only: the exact bearer token string from the `Authorization` header. |
| Own identifier | The value a request's `aud` must equal at this receiver. |
| Allow-lists | Signature algorithms, key-agreement curves, supported major versions, understood extensions. |
| Key resolver | Looks up `(tenant, kid)` to a registered public signing key with owner, `alg`, status and validity (design §9). |
| Destination registry | The tenant's tools, each with its pinned mode and, for `e2e`, its encryption key ID. |
| Decryption keys | The receiver's own ECDH private keys, by `kid`. |
| Replay store | Records `(tnt, iss, jti)` (design §12.2). |

Every value in the receiver context MUST already be authenticated or locally configured. A receiver MUST NOT take any of them from the envelope.

---

## 2. Encoding rules

These rules apply to every JSON text and base64url value in this document.

### 2.1 Size limits

1. A receiver MUST reject an envelope longer than **4 194 304 bytes** (4 MiB) before parsing it. **[UD-14]**
2. A receiver MUST reject a JWS or JWE protected header whose decoded length exceeds **8 192 bytes** (8 KiB). It SHOULD do so from the encoded length (more than 10 923 characters) before decoding.
3. Deployments MAY configure lower limits. They MUST NOT configure higher ones in v1.0.

### 2.2 base64url

All base64url values MUST use the URL-safe alphabet of [RFC 4648 §5](https://www.rfc-editor.org/rfc/rfc4648#section-5) with no padding, as in [RFC 7515 §2](https://www.rfc-editor.org/rfc/rfc7515#section-2). A receiver MUST reject a value that:

- contains `=`, whitespace, line breaks, `+`, `/` or any other character outside `A-Z a-z 0-9 - _`;
- has a length that is 1 modulo 4;
- is not canonical, meaning that decoding and re-encoding it does not give the same string (the unused low bits of the last character are not zero).

### 2.3 JSON

Every JSON text in an envelope (the envelope itself, both protected headers and the plaintext) MUST be I-JSON ([RFC 7493](https://www.rfc-editor.org/rfc/rfc7493)). A receiver MUST reject a JSON text that:

1. is not valid UTF-8, or starts with a byte order mark;
2. contains two members with the same name in any object, compared after unescaping;
3. contains a string with an unpaired surrogate, after unescaping;
4. contains `NaN`, `Infinity` or another non-JSON literal.

A receiver MUST detect duplicate names on the decoded bytes itself. Common JSON parsers keep the last duplicate silently, and W30 found that no tested JOSE library rejects duplicate header members ([`W30-JOSE-LIBRARY-QUALIFICATION.md`](../docs/protocol-design/W30-JOSE-LIBRARY-QUALIFICATION.md) §3).

**Integers.** Where this document says *integer*, the value MUST be a JSON number whose mathematical value is a whole number in the stated range, and senders MUST write it with no fraction part and no exponent. A receiver MUST reject a value with a non-zero fraction part. A receiver MAY reject `1.0` or `1e3` forms; it is not required to, because many parsers cannot tell them from `1` and `1000`.

**Senders** SHOULD serialize JSON without insignificant whitespace. Receivers MUST NOT depend on member order or whitespace. No canonical form is used anywhere ([ADR-014](../docs/protocol-design/ARCHITECTURE-DECISIONS.md#adr-014-no-json-canonicalization-in-the-signature-path)).

### 2.4 Comparison

Every string comparison in this document is exact comparison of Unicode code points after JSON unescaping. There is no case folding, Unicode normalization, URI normalization, trimming or prefix matching. `https://gw.example.com/t/acme/mcp` and `https://gw.example.com/t/acme/mcp/` are different values.

Two JSON-RPC ids are equal only if both are strings with equal code points, or both are numbers with equal mathematical value.

### 2.5 Syntax productions

| Name | Definition |
| --- | --- |
| `b64u32` | base64url of exactly 32 bytes (43 characters) |
| `b64u16` | base64url of exactly 16 bytes (22 characters) |
| `id-token` | 1 to 128 characters from `A-Z a-z 0-9 . _ ~ -` (the URI unreserved set) |
| `kid-string` | 1 to 256 characters in the range U+0021 to U+007E |
| `ident-string` | 1 to 2048 characters, none of them U+0000 to U+001F or U+007F |
| `version` | `MAJOR "." MINOR`, each a decimal integer from 0 to 999 999 999 with no leading zero (regex `^(0\|[1-9][0-9]{0,8})\.(0\|[1-9][0-9]{0,8})$`) |
| `NumericDate` | integer from 0 to 2^53 − 1, seconds since the Unix epoch, ignoring leap seconds |
| `ext-name` | either a short name matching `^[a-z][a-z0-9_]{0,31}$`, or a reverse-DNS name of two or more lowercase labels, each matching `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`, joined by `.` |

---

## 3. Envelope

### 3.1 Envelope object

An EMCL envelope is a JWS in flattened JSON serialization ([RFC 7515 §7.2.2](https://www.rfc-editor.org/rfc/rfc7515#section-7.2.2)) whose payload is a JWE in compact serialization ([RFC 7516 §7.1](https://www.rfc-editor.org/rfc/rfc7516#section-7.1)). Its media type is `application/emcl+json`.

1. The envelope MUST be a JSON object with exactly three members, `protected`, `payload` and `signature`, each a string. No other member is allowed. In particular the unprotected `header` member MUST NOT be present.
2. `protected` is the base64url of the JWS protected header (§3.3).
3. `payload` is the base64url of the ASCII JWE compact serialization (§3.2). v1.0 always base64url-encodes the payload; the RFC 7797 unencoded option is not used. **[UD-8]**
4. `signature` is the base64url of the signature over the ASCII bytes of `protected || "." || payload`, exactly as they appear in the envelope.
5. **[UD-14]** The size limits of §2.1 apply. The envelope MUST NOT contain a line break, so one envelope fits on one stdio line or SSE `data:` field.
6. A receiver that gets a JSON object with no `protected` member and with any of the v0.1 members `params_encrypted`, `sig` or `keyId` MUST reject it with `EMCL_UNSUPPORTED_VERSION` (design §19.1). Every other wrong member set is `EMCL_MALFORMED`.

### 3.2 JWE compact serialization

The decoded `payload` MUST be ASCII and MUST consist of exactly five segments separated by `.`:

| # | Segment | Rule |
| --- | --- | --- |
| 1 | JWE protected header | base64url of the header in §3.4; non-empty |
| 2 | Encrypted key | MUST be empty (ECDH-ES direct key agreement) |
| 3 | Initialization vector | base64url of exactly 12 bytes |
| 4 | Ciphertext | base64url; non-empty |
| 5 | Authentication tag | base64url of exactly 16 bytes |

Encryption follows [RFC 7516 §5.1](https://www.rfc-editor.org/rfc/rfc7516#section-5.1) with:

- `alg` `ECDH-ES` ([RFC 7518 §4.6](https://www.rfc-editor.org/rfc/rfc7518#section-4.6)): `Z` from ECDH between the ephemeral key `epk` and the recipient key; the content key is Concat KDF over SHA-256 with `AlgorithmID` = `"A256GCM"`, `keydatalen` = 256, and `PartyUInfo` and `PartyVInfo` taken from `apu` and `apv` (empty when absent);
- `enc` `A256GCM`: AES-256-GCM with a 96-bit IV and a 128-bit tag;
- Additional authenticated data: the ASCII bytes of segment 1 exactly as transmitted.

Because segment 1 is both the GCM AAD and part of the JWS signing input, every member of the JWE protected header is integrity-protected twice: by the recipient's decryption and by the sender's signature.

### 3.3 JWS protected header

The JWS protected header MUST be a JSON object with exactly these three members, each a string:

| Member | Value |
| --- | --- |
| `alg` | `ES256` or `Ed25519` (§9.1), and on the receiver's allow-list |
| `kid` | `kid-string`: the sender's signing key ID. MUST equal `emcl.skid` (§5.3.3) |
| `typ` | exactly `emcl+jws` |

Any other member MUST cause rejection. This includes `crit`, `jku`, `jwk`, `x5u`, `x5c`, `x5t`, `cty` and `b64`: keys are never taken from the message. `typ` identifies EMCL major version 1; a future major version will use a different value (design §4.6).

### 3.4 JWE protected header

The JWE protected header MUST be a JSON object containing exactly the seven required members below, plus optionally `apu` and `apv`. Any other member MUST cause rejection. In particular `zip`, `jku`, `jwk`, `x5u`, `x5c`, `cty`, `iv`, `tag`, `p2s` and `p2c` MUST NOT appear.

| Member | Required | Value |
| --- | --- | --- |
| `alg` | Yes | exactly `ECDH-ES` |
| `enc` | Yes | exactly `A256GCM` |
| `kid` | Yes | `kid-string`. Requests: the recipient's encryption key ID from its metadata. Responses: the RFC 7638 thumbprint of the request's `rpk` (§8.1). |
| `epk` | Yes | the sender's ephemeral public key (§3.5), fresh for every message |
| `typ` | Yes | `emcl-request`, `emcl-notification` or `emcl-response` (§4.1) |
| `crit` | Yes | exactly the array `["emcl"]`: one element, no other names, not empty |
| `emcl` | Yes | the EMCL object (§5) |
| `apu`, `apv` | No | base64url; used only as Concat KDF party info; no EMCL meaning |

`crit: ["emcl"]` makes a generic JOSE processor that does not know EMCL reject the message instead of half-processing it ([RFC 7515 §4.1.11](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.11)). An EMCL receiver checks the exact value itself (§7, S2) rather than relying on its JOSE library, because W30 found libraries that accept an empty `crit` or a `crit` naming an absent or registered parameter.

### 3.5 ECDH public keys (`epk` and `rpk`)

`epk` and `rpk` MUST each be a public JWK with exactly the members below and no others. A `d` member (private key), `kid`, `alg`, `use`, `key_ops` or any other member MUST cause rejection.

| Curve | Members |
| --- | --- |
| P-256 | `kty` = `EC`, `crv` = `P-256`, `x` and `y` each `b64u32` (big-endian coordinates) |
| X25519 | `kty` = `OKP`, `crv` = `X25519`, `x` = `b64u32` ([RFC 8037](https://www.rfc-editor.org/rfc/rfc8037)) |

A `crv` value other than `P-256` or `X25519`, or one not on the receiver's curve allow-list, is `EMCL_UNSUPPORTED_ALG`. Any other defect in the JWK is `EMCL_MALFORMED`. Point validation is in §9.3.

---

## 4. Message classes and plaintext

### 4.1 Classes

The JWE `typ` names the message class. It determines which `emcl` fields are required and which plaintext is allowed:

| `typ` | Plaintext | `rpc.id` | `rpk` | Response-class fields (§5.4) | Sent by |
| --- | --- | --- | --- | --- | --- |
| `emcl-request` | JSON-RPC request object | REQUIRED | REQUIRED | MUST NOT appear | Agent |
| `emcl-notification` | JSON-RPC notification object | MUST NOT appear | MUST NOT appear | MUST NOT appear | Agent |
| `emcl-response` | JSON-RPC response object when `fin` is `true`; JSON-RPC notification object when `fin` is `false` | REQUIRED (the request's id) | MUST NOT appear | REQUIRED | Responder |

A receiver of requests MUST reject `emcl-response`. An agent verifying responses MUST reject anything but `emcl-response`.

### 4.2 Notifications from the agent

An `emcl-notification` carries no `rpk`, gets no response envelope, and gets no sealed error. In HTTP profiles an accepted notification gets HTTP 202 with no body. Errors for a notification detected after S6 are reported by HTTP status code only, with no body; over stdio nothing is written (§10.2).

### 4.3 Plaintext

1. The JWE plaintext MUST be the UTF-8 bytes of exactly one JSON-RPC 2.0 object ([JSON-RPC 2.0](https://www.jsonrpc.org/specification)) that satisfies §2.3. A JSON array (batch) MUST be rejected.
2. The object MUST have `"jsonrpc": "2.0"`. If `params` is present it MUST be an object or an array.
3. A request MUST have a string `method` and an `id` that is a string or an integer from −(2^53 − 1) to 2^53 − 1. `null` and numbers with a fraction part MUST NOT be used as an id; EMCL narrows JSON-RPC here so that ids compare reliably in every language.
4. A notification MUST have a string `method` and MUST NOT have an `id`.
5. A response MUST have an `id`, and exactly one of `result` and `error`, and no `method`.
6. A request or notification MUST NOT contain `result` or `error`.
7. A gateway in `gateway` mode MUST forward the plaintext bytes to the tool unchanged (design §15.2).

---

## 5. The `emcl` object

### 5.1 General rules

1. `emcl` MUST be a JSON object.
2. Every field in §5.3 and §5.4 has a fixed JSON type and syntax. A field that is present with the wrong type or syntax MUST cause rejection with `EMCL_MALFORMED`, even if the field is optional.
3. A field defined only for another message class (§4.1, and the "Classes" column below) MUST NOT be present. A receiver MUST reject it with `EMCL_MALFORMED`.
4. A member of `emcl` that this document does not define, and that is not named in `xcrit`, MUST be ignored (design §4.3). A future minor version can add only fields whose being ignored does not weaken any security property; any other new field must be a critical extension (§6) or a new major version.
5. Every field of `emcl` is authenticated and **none is confidential**. Senders MUST NOT put tool arguments, results or other payload data in `emcl`.

### 5.2 Field summary

"Req" is the requirement for requests (`Q`), notifications (`N`) and responses (`R`). `—` means the field MUST NOT be present.

| Field | Type | Q | N | R | Section |
| --- | --- | --- | --- | --- | --- |
| `v` | `version` string | MUST | MUST | MUST | §5.3.1 |
| `iss` | `ident-string` | MUST | MUST | MUST | §5.3.2 |
| `skid` | `kid-string` | MUST | MUST | MUST | §5.3.3 |
| `aud` | `ident-string` | MUST | MUST | MUST | §5.3.4 |
| `tnt` | `id-token` | MUST | MUST | MUST | §5.3.5 |
| `jti` | `b64u16` | MUST | MUST | MUST | §5.3.6 |
| `iat` | `NumericDate` | MUST | MUST | MUST | §5.3.7 |
| `exp` | `NumericDate` | MUST | MUST | MUST | §5.3.7 |
| `mode` | `"gateway"` or `"e2e"` | MUST | MUST | MUST | §5.3.8 |
| `dst` | `id-token` | see §5.3.9 | see §5.3.9 | — | §5.3.9 |
| `ext` | object | MAY | MAY | MAY | §5.3.10, §6 |
| `xcrit` | array of `ext-name` | MAY | MAY | MAY | §5.3.10, §6 |
| `rpc` | object | MUST | MUST | MUST | §5.3.11, §5.4.5 |
| `rpk` | ECDH public JWK | MUST | — | — | §5.3.12 |
| `ath` | `b64u32` | see §5.3.13 | see §5.3.13 | — | §5.3.13 |
| `prof` | object | see §5.3.14 | see §5.3.14 | — | §5.3.14 |
| `rjti` | `b64u16` | — | — | MUST | §5.4.1 |
| `rqh` | `b64u32` | — | — | MUST | §5.4.2 |
| `seq` | integer 0 to 2^31 − 1 | — | — | MUST | §5.4.3 |
| `fin` | boolean | — | — | MUST | §5.4.4 |

### 5.3 Fields of requests and notifications

#### 5.3.1 `v`: protocol version

- **Syntax:** `version` string, for example `"1.0"`.
- **Sender:** MUST set `"1.0"` when following this document.
- **Receiver:** MUST reject a value that does not match `version` with `EMCL_MALFORMED`. MUST reject a major version it does not support with `EMCL_UNSUPPORTED_VERSION`, listing its supported versions in `error.data.emcl.supported` (§10.3). A receiver that supports major version 1 MUST accept any `1.x`, subject to §6 for critical extensions.
- There is no in-band negotiation. Senders choose a version from recipient metadata (design §16.1), so an attacker cannot cause a downgrade.

#### 5.3.2 `iss`: sender identity

- **Syntax:** `ident-string`.
- **Requests and notifications:** the agent's OAuth `client_id` (design §10.1). The receiver checks it against the authenticated client (S4) and against the owner of the signing key (S5).
- **Responses:** the responder's identity (§5.4.6).

#### 5.3.3 `skid`: signing key ID

- **Syntax:** `kid-string`.
- MUST equal the JWS `kid` (S4). Because `skid` sits in the JWE header, which is the GCM AAD, a signature cannot be stripped and replaced with another key's signature: the AAD would still name the original key.

#### 5.3.4 `aud`: audience

- **Syntax:** `ident-string`.
- **Requests and notifications:** the identifier of the EMCL endpoint that must accept the envelope: the gateway's tenant-specific resource URI, or, when there is no gateway, the tool's configured identifier. In `e2e` mode through a gateway, `aud` is the gateway's identifier; the tool checks `dst` instead (§7.3).
- **Receiver:** a gateway, or a tool that is its own endpoint, MUST reject a value that differs from its own identifier with `EMCL_WRONG_AUDIENCE` (S4).

#### 5.3.5 `tnt`: tenant

- **Syntax:** `id-token`.
- **Receiver:** MUST equal the authenticated tenant from the receiver context (S4), or `EMCL_UNAUTHENTICATED`. A receiver MUST NOT derive the tenant from `tnt`; `tnt` only has to agree with it. Key lookup (S5), replay (S8) and routing (S9) are all scoped by this tenant (design §17).

#### 5.3.6 `jti`: message ID

- **Syntax:** `b64u16`: base64url of 16 bytes from a CSPRNG.
- A sender MUST generate a new `jti` for every envelope, including retries (design §12.2.6).
- **Receiver:** the replay key is `(tnt, iss, jti)` (S8).

#### 5.3.7 `iat` and `exp`: validity

- **Syntax:** each a `NumericDate`. `exp` MUST be greater than `iat`, or `EMCL_MALFORMED`.
- **Receiver (S7) [UD-13]:** with `now` from the receiver context, the envelope is accepted only if all of the following hold, otherwise `EMCL_EXPIRED`:
  - `iat <= now + 30`
  - `now - iat <= 120`
  - `exp > now`
  - `exp - iat <= 300`
- A tenant MAY configure smaller values. No configuration may raise the 300-second maximum lifetime.
- Senders SHOULD set `exp - iat` to 120 seconds or less for requests.

#### 5.3.8 `mode`: trust boundary

- **Syntax:** exactly `"gateway"` or `"e2e"` ([ADR-007](../docs/protocol-design/ARCHITECTURE-DECISIONS.md#adr-007-encryption-trust-boundaries-gateway-terminated-and-end-to-end)).
- **Sender:** takes the value from the recipient's metadata for the destination.
- **Receiver:** a gateway MUST reject a value that differs from the mode pinned for `(tnt, dst)` with `EMCL_MODE_MISMATCH` (S9). A tool behind a gateway accepts only `"e2e"`.
- `mode` being signed is what stops a gateway-terminated message being re-routed to a tool as if it were end-to-end, and the reverse.

#### 5.3.9 `dst`: destination

- **Syntax:** `id-token`: a tool ID in the tenant's destination registry.
- **Presence:** REQUIRED when `mode` is `"e2e"` (else `EMCL_MALFORMED` at S2). In `gateway` mode, REQUIRED when the receiver fronts more than one tool (else `EMCL_UNKNOWN_DESTINATION` at S9), and OPTIONAL when it fronts exactly one. MUST NOT appear in responses.
- **Receiver:** a gateway MUST reject a `dst` that is not in the tenant's destination registry with `EMCL_UNKNOWN_DESTINATION` (S9). A tool in `e2e` mode MUST reject a `dst` that is not its own tool ID with `EMCL_UNKNOWN_DESTINATION`.

#### 5.3.10 `ext` and `xcrit`: extensions

Defined in §6.

#### 5.3.11 `rpc`: JSON-RPC mirror (requests and notifications)

`rpc` MUST be an object with only the members below. Any other member MUST cause rejection (`EMCL_MALFORMED`); the mirror is closed because authorization depends on it.

| Member | Type | Requests | Notifications | Rule (checked at S12) |
| --- | --- | --- | --- | --- |
| `m` | non-empty string | MUST | MUST | equals plaintext `method` |
| `id` | string, or integer in ±(2^53 − 1) | MUST | MUST NOT | equals plaintext `id` under §2.4: same JSON type, same value. `null` is not allowed. |
| `n` | non-empty string | see below | see below | equals the plaintext target name |

`n` carries the target name when the active profile defines one for the method. For the MCP profile:

| Method | `n` equals |
| --- | --- |
| `tools/call` | `params.name` |
| `prompts/get` | `params.name` |
| `resources/read` | `params.uri` |

For those methods `n` MUST be present and equal the plaintext value, which MUST be a string. For any other method `n` MUST be absent. A violation is `EMCL_HEADER_MISMATCH` (S12). Without a profile, `n` has no defined meaning and receivers MUST ignore it.

The mirror is authenticated but not confidential. It lets a gateway authorize and route without decrypting (`e2e` mode), and it guarantees that the authorization decision applies to the method and target actually executed. Tool arguments are never mirrored.

#### 5.3.12 `rpk`: response public key

- **Syntax:** an ECDH public JWK as in §3.5, on a curve the responder supports (from its metadata). A P-256 `rpk` MUST be a valid point on the curve; the receiver checks this at S2 (`EMCL_MALFORMED`).
- **Presence:** REQUIRED in `emcl-request`; MUST NOT appear in `emcl-notification` or `emcl-response`.
- **Sender:** MUST generate a fresh key pair for every request, keep the private key only for the life of the exchange, and erase it when the exchange closes or times out (design §9.1).
- **Responder:** encrypts every response-class message of the exchange to `rpk` (§8). If ECDH with an X25519 `rpk` yields an all-zero shared secret, the responder MUST NOT send a response envelope; it returns an unsealed `EMCL_MALFORMED` with `id: null`. Only the agent that signed the `rpk` is affected.

#### 5.3.13 `ath`: access token hash

- **Syntax:** `b64u32`: `BASE64URL(SHA-256(ASCII(access token)))`, the construction of [RFC 9449 §4.2](https://www.rfc-editor.org/rfc/rfc9449#section-4.2).
- **Presence:** REQUIRED when the message travels with a bearer token (HTTP profiles). MUST be absent when there is none (stdio).
- **Receiver (S4):** a receiver that saw the token MUST reject the envelope with `EMCL_UNAUTHENTICATED` if `ath` is absent or differs from the hash of that exact token string. A receiver in a profile without tokens MUST reject an envelope that carries `ath`. A tool behind a gateway does not see the token and does not check `ath`; the gateway did.
- `ath` binds the signed envelope to the token it was sent with, so a stolen envelope cannot be replayed under another token and a stolen token cannot be paired with another agent's envelope.

#### 5.3.14 `prof`: profile parameters

- **Syntax:** an object whose member names are profile identifiers. This document defines one:

  | Member | Value |
  | --- | --- |
  | `mcp` | an object with exactly one member, `pv`: the MCP protocol version string, for example `"2026-07-28"` |

- **Presence:** `prof.mcp` is REQUIRED for every request and notification under the MCP profile. Members for profiles the receiver does not implement MUST be ignored.
- **Receiver (S12):** under the MCP profile, `prof.mcp.pv` MUST be present and MUST equal the plaintext's `params._meta["io.modelcontextprotocol/protocolVersion"]`, or `EMCL_HEADER_MISMATCH`. If the sender also sent `MCP-Protocol-Version`, `Mcp-Method` or `Mcp-Name` HTTP headers, each MUST equal `prof.mcp.pv`, `rpc.m` and `rpc.n` respectively, or `EMCL_HEADER_MISMATCH` (design §16.3.2).

### 5.4 Fields of responses

Responses carry `v`, `iss`, `skid`, `aud`, `tnt`, `jti`, `iat`, `exp`, `mode` and optionally `ext` and `xcrit` with the syntax of §5.3, plus the fields below. `dst`, `rpk`, `ath` and `prof` MUST NOT appear.

#### 5.4.1 `rjti`

The request's `jti`. Syntax `b64u16`.

#### 5.4.2 `rqh`

`BASE64URL(SHA-256(ASCII(protected || "." || payload)))` of the request envelope, using `protected` and `payload` exactly as the responder received them. Syntax `b64u32`. It hashes the JWS signing input rather than the signature because ECDSA signatures are malleable ([ADR-005](../docs/protocol-design/ARCHITECTURE-DECISIONS.md#adr-005-response-protection-and-request-response-binding)).

*Note (non-normative).* While the agent's signing key is secret, the per-request `rpk` alone already binds a response to its request. `rqh` adds that binding after the agent's signing key has leaked, when an attacker could sign a different request that reuses a captured `rpk`. The formal model (W24a) proves both cases.

#### 5.4.3 `seq`

Integer from 0 to 2^31 − 1: the 0-based position of this message in the exchange. The first response-class message has `seq` 0 and each later one adds 1.

#### 5.4.4 `fin`

Boolean. `true` only on the final JSON-RPC response of the exchange; `false` on every request-scoped notification before it.

#### 5.4.5 `rpc` (responses)

An object with exactly these members:

| Member | Rule |
| --- | --- |
| `k` | `"result"` or `"error"` when `fin` is `true`; `"notification"` when `fin` is `false`. Any other combination is `EMCL_MALFORMED`. |
| `id` | the request's JSON-RPC id, with the same type and value |
| `m` | present only when `k` is `"notification"`: the notification's `method`, a non-empty string |

#### 5.4.6 Values of the common fields in responses

| Field | Value |
| --- | --- |
| `iss` | gateway mode: the gateway's tenant resource URI (the request's `aud`); `e2e` mode: the tool's ID (the request's `dst`) |
| `skid` | the responder's signing key ID; equals the JWS `kid` |
| `aud` | the request's `iss` |
| `tnt` | the request's `tnt` |
| `jti` | fresh for this message |
| `mode` | the request's `mode` |
| `iat`, `exp` | set per message; `exp - iat` MUST NOT exceed 300 |

---

## 6. Extensions

1. Extensions are carried in `emcl.ext`, an object whose member names are `ext-name`s (§2.5) and whose values are any JSON. A name that is not an `ext-name` is `EMCL_MALFORMED`.
2. Short names are reserved for extensions registered by a future EMCL document. Anyone MAY define a reverse-DNS name under a domain they control.
3. `emcl.xcrit`, when present, MUST be a non-empty array of distinct strings, each of which MUST be a member name of `ext`. Otherwise `EMCL_MALFORMED`.
4. A receiver MUST reject an envelope that names in `xcrit` an extension it does not understand, with `EMCL_UNSUPPORTED_EXTENSION`.
5. A receiver MUST ignore an extension it does not understand that is not named in `xcrit`.
6. An extension MUST NOT change the meaning of a core field or relax a core check. An extension that adds a security check MUST be listed in `xcrit` by every sender that relies on it.
7. Extensions are authenticated (signed and in the AAD) but not encrypted. Confidential extension data belongs in the payload.
8. *Note (non-normative).* Candidate extensions, none part of v1.0: delegation chain (W25), trace context (W19, never containing payload data), audit hash-chain anchors (W26).

---

## 7. Request and notification verification

### 7.1 Order

A receiver MUST perform the steps below in this order and stop at the first failure. Within a step it MUST perform the checks in the listed order. When an envelope has several defects, the first failing check decides the error code, so independent implementations return the same code for the same envelope and the shared vectors can test it.

Step numbers match the lifecycle in design §13.3. S0 (admission), S3 (token validation), S13 (authorization) and S14 (forwarding) belong to the gateway and are specified there. S0 rejects oversized bodies before S1.

| Step | Checks, in order | Error |
| --- | --- | --- |
| **S1** Envelope | (a) size ≤ 4 MiB; (b) JSON per §2.3; (c) object with exactly `protected`, `payload`, `signature`, all strings, with the v0.1 rule of §3.1.6; (d) each of the three is strict base64url (§2.2); (e) JWS header ≤ 8 KiB and JSON per §2.3; (f) members exactly `alg`, `kid`, `typ`, all strings; (g) `typ` = `emcl+jws`; (h) `kid` is a `kid-string`; (i) `alg` on the allow-list | (a)–(h) `EMCL_MALFORMED`, except (c) v0.1 → `EMCL_UNSUPPORTED_VERSION`; (i) `EMCL_UNSUPPORTED_ALG` |
| **S2** Protected header | (a) payload is ASCII with five segments per §3.2, IV 12 bytes, tag 16 bytes; (b) JWE header ≤ 8 KiB and JSON per §2.3; (c) member set per §3.4; `crit` exactly `["emcl"]`; `alg`, `enc`, `kid`, `typ` strings; `apu`, `apv` base64url; (d) `alg` = `ECDH-ES` and `enc` = `A256GCM`; (e) `epk` per §3.5, curve on the allow-list; (f) JWE `kid` is a `kid-string`; (g) `typ` is a class this receiver accepts (§4.1); (h) `emcl` is an object; `v` matches `version`; (i) major version supported; (j) every field per §5.1 to §5.3, including class consistency, `exp > iat`, `dst` present when `mode` is `e2e`, and `rpk` on the curve; (k) every `xcrit` name understood | (d), (e) curve → `EMCL_UNSUPPORTED_ALG`; (i) `EMCL_UNSUPPORTED_VERSION`; (k) `EMCL_UNSUPPORTED_EXTENSION`; all others `EMCL_MALFORMED` |
| **S4** Context binding | (a) `tnt` = authenticated tenant; (b) `iss` = authenticated client, if the context has one; (c) `aud` = own identifier, unless the receiver is a tool behind a gateway; (d) JWS `kid` = `emcl.skid`; (e) `ath` per §5.3.13 | (c) `EMCL_WRONG_AUDIENCE`; all others `EMCL_UNAUTHENTICATED` |
| **S5** Key resolution | Key resolver returns a key for `(tnt, kid)` that: (a) exists in this tenant; (b) is owned by `iss`; (c) has status `active` or `retiring`; (d) is within its validity period at `now`; (e) is registered for exactly the JWS `alg`; (f) is a signing key. Also `cnf.jkt` if the token has one (design §10.3). | `EMCL_KEY_INVALID` |
| **S6** Signature | Verify `signature` over `ASCII(protected "." payload)` with that key and `alg` (§9.2) | `EMCL_UNAUTHENTICATED` |
| **S7** Freshness | §5.3.7 | `EMCL_EXPIRED` |
| **S8** Replay | Atomic insert-if-absent of `(tnt, iss, jti)` with TTL ≥ `exp - now + 30` s succeeds (design §12.2) | duplicate → `EMCL_REPLAY`; store cannot confirm → `EMCL_UNAVAILABLE` |
| **S9** Mode and routing | Gateway: (a) `dst` present and in the destination registry, or absent and the receiver fronts exactly one tool; (b) `mode` = pinned mode of that destination; (c) JWE `kid` is, in `gateway` mode, one of this tenant's `active` or `retiring` gateway encryption keys, and in `e2e` mode the destination's registered encryption key. Tool in `e2e`: (a) `mode` = `"e2e"`; (b) `dst` = own tool ID; (c) JWE `kid` is one of its own encryption keys. | gateway (a), tool (b) → `EMCL_UNKNOWN_DESTINATION`; gateway (b), tool (a) → `EMCL_MODE_MISMATCH`; (c) → `EMCL_DECRYPT_FAILED` |
| **S10** Decryption | `epk` validation (§9.3), `epk` on the same curve as the decryption key, ECDH, Concat KDF, AES-256-GCM decryption with the AAD of §3.2 | `EMCL_DECRYPT_FAILED` |
| **S11** Payload | §4.3: size, JSON per §2.3, single object, `jsonrpc`, request or notification matching `typ` | `EMCL_MALFORMED` |
| **S12** Mirror | (a) `method` = `rpc.m`; (b) requests: `id` = `rpc.id` (§2.4); (c) profile target name = `rpc.n` (§5.3.11); (d) profile parameters (§5.3.14), including optional HTTP mirror headers | `EMCL_HEADER_MISMATCH` |

After S12 the gateway authorizes (S13) using only authenticated inputs (design §11).

*Note (non-normative).* S4 compares values that are not yet authenticated. It rejects mismatches cheaply, before a registry lookup, but never accepts anything by itself: S5 and S6 authenticate the same header. S8 runs after S6 so unauthenticated traffic cannot fill the replay store or burn another agent's `jti`, and before S10 so replays cause no decryption.

### 7.2 Header strictness is the core's job

An implementation MUST perform the checks of S1 and S2 on the decoded bytes itself, before passing any part of the envelope to a JOSE library. At minimum this covers duplicate member names, the closed member sets, the exact `crit` value, the absence of `zip`, and the `alg` and `enc` allow-lists. W30 found that no tested library enforces all of them ([`DECISION-LOG.md`](../docs/protocol-design/DECISION-LOG.md) §3).

### 7.3 End-to-end mode

In `e2e` mode two parties verify the same envelope:

1. The **gateway** runs S1, S2, S4 to S9, then authorizes on the verified header (`iss`, `tnt`, `dst`, `rpc.m`, `rpc.n`), then forwards the envelope bytes unchanged. It does not decrypt and does not run S10 to S12.
2. The **tool** runs S1, S2, S4 (without the `aud` and `ath` checks and without a client check unless it has an authenticated client), S5 to S8 with its own key resolver and its own replay store, S9 as a tool, then S10 to S12, then its own policy.
3. The tool MUST NOT skip the S5 owner check (the key is owned by `iss`) or its own S8 replay check. Without `aud` and `ath`, those two checks are what give the tool agreement on the request; the formal model (W24a) finds an attack if either is removed.
4. Nothing in the envelope proves that a gateway authorized it. A tool in `e2e` mode MUST therefore either accept envelopes only over its authenticated channel from the gateway (design §10.6), or apply its own authorization before executing the request.

### 7.4 What the receiver delivers

On success the receiver hands on the verified plaintext bytes and the verified header. Every authorization input MUST come from those, from the receiver context, or from the validated token. Nothing outside the protected header and plaintext (for example HTTP headers or SSE event IDs) carries security meaning.

---

## 8. Responses

### 8.1 Sealing (responder)

For each response-class message of an exchange, the responder MUST:

1. Build the JWS header with its own signing key (§3.3).
2. Build the JWE header with `typ` `emcl-response`, a fresh `epk` on the curve of the request's `rpk`, and `kid` set to the RFC 7638 JWK thumbprint ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)) of `rpk`, base64url-encoded. The thumbprint covers only the required members (`crv`, `kty`, `x`, `y` for P-256; `crv`, `kty`, `x` for X25519), in lexicographic order, with no whitespace.
3. Set the `emcl` fields of §5.4. `seq` starts at 0 and adds 1 per message; exactly one message, the last, has `fin: true`.
4. Encrypt the plaintext to `rpk` (§3.2) and sign (§3.1).

The plaintext MUST be a JSON-RPC response with the request's `id` when `fin` is `true`, and a JSON-RPC notification when `fin` is `false`. If the tool's reply is neither, the responder MUST seal an `EMCL_UPSTREAM_ERROR` instead (design §13.3 S16).

### 8.2 Verification (agent)

For each response-class envelope, the agent MUST perform these steps in order and stop at the first failure. A failure discards the envelope; nothing is sent back. Agent-side failures have no wire error code.

| Step | Checks |
| --- | --- |
| **A1** | S1 (envelope and JWS header) |
| **A2** | JWS `kid` is one of the expected responder's published signing keys for this tenant and mode, and is registered for the JWS `alg`. In `e2e` mode these are the tool's keys, obtained independently of the gateway **[UD-15]**. |
| **A3** | Signature valid (§9.2) |
| **A4** | S2 with only `emcl-response` accepted; then `skid` = JWS `kid`, `iss` = the expected responder, `aud` = the agent's own identity (the request's `iss`), `tnt` and `mode` = the request's |
| **A5** | `rjti` names an exchange that is outstanding and not closed; `rqh` = the hash stored when the request was sent |
| **A6** | `seq` = the next expected value; `exp > now` |
| **A7** | JWE `kid` = thumbprint of the stored `rpk`; decrypt with the `rpk` private key (S10 rules) |
| **A8** | Plaintext per §4.3: a response when `fin` is `true`, a notification when `false`; `rpc.id` = the request id; final: plaintext `id` = request id and `rpc.k` = `"result"` or `"error"` as the plaintext has; notification: plaintext `method` = `rpc.m` |
| **A9** | Deliver. Add 1 to the expected `seq`. If `fin` is `true`, close the exchange and erase the `rpk` private key. |

### 8.3 Exchange state

1. When it sends a request, the agent MUST store `jti`, `rqh` (over the bytes it sent), the JSON-RPC `id`, the `rpk` private key, the expected responder identity and signing keys, `tnt`, `mode`, the next expected `seq` (0), and a deadline.
2. A response for a closed or unknown exchange MUST be rejected (A5). This, not a replay store, is what blocks response replay.
3. A gap, duplicate or reordering of `seq` MUST be rejected (A6).
4. If the stream or connection ends before `fin`, or the deadline passes, the agent MUST treat the request as failed and erase the exchange state.

---

## 9. Cryptography

### 9.1 Algorithms **[UD-1] [UD-2]**

| Purpose | Identifier | Requirement |
| --- | --- | --- |
| Signature | `ES256` (ECDSA P-256, SHA-256) | Verifiers MUST implement |
| Signature | `Ed25519` ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)) | Verifiers SHOULD implement |
| Key agreement | `ECDH-ES` on P-256 | MUST implement |
| Key agreement | `ECDH-ES` on X25519 ([RFC 8037](https://www.rfc-editor.org/rfc/rfc8037)) | SHOULD implement |
| Content encryption | `A256GCM` | MUST implement; the only value |
| Hash (`ath`, `rqh`, thumbprints) | SHA-256 | MUST |

Every other value MUST be rejected, including `none`, `HS*`, `RS*`, `PS*`, `ES384`, `ES512`, the legacy `EdDSA` identifier, `RSA1_5`, `RSA-OAEP*`, `dir`, `ECDH-ES+A*KW`, `A128*` and `A192*`. A key MUST be used only with the one `alg` it is registered for, and signing and encryption keys MUST be different keys.

### 9.2 Signatures

- `ES256` signatures MUST be the 64-byte concatenation `R || S`, each a 32-byte big-endian integer ([RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)). A DER-encoded signature, or any other length, MUST fail verification. Verifiers are not required to reject high-S signatures; `rqh` does not depend on the signature value.
- `Ed25519` signatures are 64 bytes and verified per [RFC 8032 §5.1.7](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.7).
- Signers MUST use a CSPRNG or [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979) deterministic nonces for ECDSA.

### 9.3 Key agreement and `epk` validation

A party that decrypts (S10, A7) MUST:

1. require `epk` to be on the same curve as its decryption key;
2. for P-256, verify that `epk` is a point on the curve and not the point at infinity, before ECDH ([RFC 8725 §3.4](https://www.rfc-editor.org/rfc/rfc8725#section-3.4));
3. for X25519, reject an all-zero shared secret ([RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1)).

Every failure in S10, whatever its cause, MUST produce the same error, `EMCL_DECRYPT_FAILED`, and SHOULD take the same time class as other post-authentication errors (design §14.2.5).

Senders MUST generate every `epk`, `rpk`, IV and `jti` with a CSPRNG and MUST NOT reuse an ephemeral private key. Because each message has a fresh `epk`, each content key encrypts exactly one plaintext.

---

## 10. Errors

### 10.1 Format

EMCL errors are JSON-RPC 2.0 error responses. The stable identifier is `error.data.emcl.code`; the number is fixed per code **[UD-9]**.

```json
{"jsonrpc":"2.0","id":null,"error":{"code":-33010,"message":"Authentication failed","data":{"emcl":{"code":"EMCL_UNAUTHENTICATED","v":"1.0"}}}}
```

`error.data.emcl` MUST contain `code` and `v` (the highest version the receiver supports). It MAY contain only these additional members:

| Member | When |
| --- | --- |
| `supported` | `EMCL_UNSUPPORTED_VERSION`: array of supported `version` strings |
| `metadata` | Plain JSON-RPC sent to an endpoint that requires EMCL (design §16.2.6): the metadata URL |

`error.message` SHOULD be the text in §10.3. Errors MUST NOT include exception text, stack traces, hostnames, key material, plaintext, token contents or the detailed reason; detailed reasons go only to the audit log (design §14.2).

### 10.2 Sealed or plain

1. **Before authentication (S0 to S6):** the error MUST be plain JSON-RPC, not sealed, with `id: null`, because nothing in the envelope is authenticated yet. HTTP profiles send it with `Content-Type: application/json`.
2. **After S6, for an `emcl-request`:** the error MUST be sealed to the request's `rpk` and signed by the responder, as a response envelope with `rpc.k` `"error"`, `fin: true`, the request's JSON-RPC `id` in both `rpc.id` and the plaintext, and `seq` equal to the next value in the exchange.
3. **After S6, for an `emcl-notification`:** no body is returned. HTTP profiles return only the status code; stdio writes nothing.
4. Errors that the tool returns as ordinary JSON-RPC errors are not EMCL errors. They are sealed and returned like any result.

### 10.3 Codes

| Code | Number | HTTP | Message | Raised at |
| --- | --- | --- | --- | --- |
| `EMCL_MALFORMED` | -33000 | 400 | Malformed message | S0, S1, S2, S11 |
| `EMCL_UNSUPPORTED_VERSION` | -33001 | 400 | Unsupported version | S1 (v0.1), S2 |
| `EMCL_UNSUPPORTED_ALG` | -33002 | 400 | Unsupported algorithm | S1, S2 |
| `EMCL_UNSUPPORTED_EXTENSION` | -33003 | 400 | Unsupported critical extension | S2 |
| `EMCL_UNAUTHENTICATED` | -33010 | 401 | Authentication failed | S3, S4, S6 |
| `EMCL_KEY_INVALID` | -33011 | 401 | Signing key not accepted | S5 |
| `EMCL_WRONG_AUDIENCE` | -33012 | 400 | Wrong audience | S4 |
| `EMCL_EXPIRED` | -33020 | 400 | Message outside validity window | S7 |
| `EMCL_REPLAY` | -33021 | 409 | Duplicate message | S8 |
| `EMCL_MODE_MISMATCH` | -33030 | 400 | Mode not permitted | S9 |
| `EMCL_UNKNOWN_DESTINATION` | -33031 | 400 | Unknown destination | S9 |
| `EMCL_DECRYPT_FAILED` | -33040 | 400 | Decryption failed | S9, S10 |
| `EMCL_HEADER_MISMATCH` | -33041 | 400 | Message does not match header | S12 |
| `EMCL_FORBIDDEN` | -33050 | 403 | Forbidden | S13 |
| `EMCL_UNAVAILABLE` | -33060 | 503 | Service unavailable | S8, and any fail-closed dependency |
| `EMCL_UPSTREAM_ERROR` | -33061 | 502 | Upstream error | S14, S16 |
| `EMCL_UPSTREAM_TIMEOUT` | -33062 | 504 | Upstream timeout | S14 |

Numbers -33004 to -33009, -33013 to -33019, -33022 to -33029, -33032 to -33039, -33042 to -33049, -33051 to -33059 and -33063 to -33099 are reserved for future EMCL codes. A receiver that gets an unknown code in this block MUST treat it as a non-retryable failure. Retry behaviour per code is in design §14.3.

---

## 11. Conformance and test vectors

1. An implementation conforms to this document as a **receiver** if it gives, for every request and notification case in [`conformance/vectors/v1/vectors.json`](../conformance/vectors/v1/vectors.json), the expected result and, for rejections, the expected error code. It conforms as an **agent** if it gives the expected result for every response case. Matching the expected step is RECOMMENDED; it is how the vectors check the order in §7.1.
2. The vectors are deterministic and generated by [`gen.py`](../conformance/vectors/v1/gen.py). [`check.py`](../conformance/vectors/v1/check.py) runs them through a non-normative Python reference checker ([`emcl_ref.py`](../conformance/vectors/v1/emcl_ref.py)); all 141 cases pass. The format is described in the [vectors README](../conformance/vectors/v1/README.md).
3. Every private key in the vectors is public. Implementations MUST NOT accept these keys outside testing, just as they MUST reject the v0.1 keys in `keys.py` (design §9.2.6).
4. Gate G2 requires two independent implementations to pass the same vectors (`IMPLEMENTATION-DEPENDENCIES.md`, W17). Until then the vectors have been checked by one implementation only.

---

## 12. Choices this document makes that the design left open

Reviewers and the formal model (W24a) should check these. Each tightens or clarifies the design; none changes an approved ADR or decided UD.

| # | Choice | Design text it refines |
| --- | --- | --- |
| C1 | Within-step check order is normative, so one envelope always yields one error code. | §13.3 orders steps, not checks within a step |
| C2 | The JWE protected header member set is closed (seven members plus `apu`, `apv`). | §6.2 forbids `zip` and lists members but does not say "no others" |
| C3 | `rpc` (requests and responses), `prof.mcp`, `epk` and `rpk` are closed objects; unknown `emcl` members are still ignored. | §6.3, §6.4 |
| C4 | A field of another message class (for example `rqh` in a request, `rpk` in a response) is `EMCL_MALFORMED`, not ignored. | §4.3 "ignore unknown members" did not cover known fields in the wrong class |
| C5 | Syntax for `tnt` and `dst` (`id-token`), `iss` and `aud` (`ident-string`), `kid`/`skid` (`kid-string`), `jti` (exactly 16 bytes), `v` (no leading zeros). | §6.3 says only "string" |
| C6 | `exp > iat` is required at S2. | §12.1 did not exclude `exp < iat` |
| C7 | JSON-RPC ids are strings or integers within ±(2^53 − 1); fractional and `null` ids are rejected. | §6.4 forbids `null` only |
| C8 | `rpc.n` MUST be absent for methods with no target name in the profile. | §6.4 |
| C9 | A JWE `kid` that is not a valid recipient key at S9 is `EMCL_DECRYPT_FAILED`. | §13.3 S9 listed only `EMCL_MODE_MISMATCH` and `EMCL_UNKNOWN_DESTINATION` |
| C10 | `ath` MUST be absent when there is no token, and a tool behind a gateway skips the `ath` and `aud` checks (the gateway did them; the tool checks `dst`). | §10.3, §13.3 S15 |
| C11 | Post-S6 errors for notifications have no body (no `rpk` to seal to). | §14.2 did not cover notifications |
| C12 | Agents MUST reject responses with `exp <= now` (A6). | §12.4 said SHOULD, §13.2 step 6 said "check `exp`" |
| C13 | An X25519 `rpk` giving an all-zero shared secret aborts the exchange with an unsealed `EMCL_MALFORMED`. | not covered |
| C14 | Responses: `rpc.k` must agree with `fin`; response `exp - iat` ≤ 300. | §7.2 |
| C15 | Codes -33004 to -33099 not listed are reserved; an unknown code is non-retryable. | §14.3 |
| C16 | v0.1 envelopes are detected by `params_encrypted`, `sig` or `keyId` with no `protected` member. | §19.1 named the members but not the test |
| C17 | A tool in `e2e` mode MUST keep the S5 owner check and its own S8 replay store, and MUST accept envelopes only over its authenticated gateway channel or else authorize requests itself (§7.3). Added after the W24a formal model. | §13.3 S15 |

---

## Appendix A. Worked example

The canonical vector `req-valid-es256-p256` is a complete, verifiable request. Its decoded JWE protected header is:

```json
{
  "alg": "ECDH-ES",
  "enc": "A256GCM",
  "kid": "gw-acme-health-enc-p256-2026-12",
  "epk": {"kty": "EC", "crv": "P-256", "x": "…", "y": "…"},
  "typ": "emcl-request",
  "crit": ["emcl"],
  "emcl": {
    "v": "1.0",
    "iss": "https://agents.acme.example/triage-agent",
    "skid": "<RFC 7638 thumbprint of the agent's ES256 key>",
    "aud": "https://gw.example.com/t/acme-health/mcp",
    "tnt": "acme-health",
    "jti": "<22 characters>",
    "iat": 1796899200,
    "exp": 1796899320,
    "mode": "gateway",
    "dst": "ehr-vitals",
    "rpc": {"m": "tools/call", "id": 42, "n": "ehr.read_vitals"},
    "rpk": {"kty": "EC", "crv": "P-256", "x": "…", "y": "…"},
    "ath": "<SHA-256 of the access token>",
    "prof": {"mcp": {"pv": "2026-07-28"}}
  }
}
```

and its plaintext is:

```json
{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"ehr.read_vitals","arguments":{"patientRef":"pt-8812"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}
```

The exact envelope bytes, keys and receiver context are in `vectors.json`; the response `resp-valid-single` answers it.

## Appendix B. References

Normative: JSON-RPC 2.0; RFC 2119, RFC 8174; RFC 4648; RFC 6979; RFC 7493; RFC 7515, RFC 7516, RFC 7517, RFC 7518, RFC 7638; RFC 7748; RFC 8032; RFC 8037; RFC 8725; RFC 9449 §4.2 (`ath` construction only); RFC 9864; MCP specification 2026-07-28 (for the MCP profile fields).

Informative: [`EMCL-V1-PROTOCOL-DESIGN.md`](../docs/protocol-design/EMCL-V1-PROTOCOL-DESIGN.md), [`ARCHITECTURE-DECISIONS.md`](../docs/protocol-design/ARCHITECTURE-DECISIONS.md), [`DECISION-LOG.md`](../docs/protocol-design/DECISION-LOG.md), [`W30-JOSE-LIBRARY-QUALIFICATION.md`](../docs/protocol-design/W30-JOSE-LIBRARY-QUALIFICATION.md), [`THREAT-MODEL.md`](../docs/protocol-design/THREAT-MODEL.md).
