# EMCL v1 formal model (W24a)

This folder holds a symbolic model of the EMCL v1 design, written for the [Tamarin prover](https://tamarin-prover.com/). It is roadmap item W24a and the evidence for gate G1 ("formal model of the envelope, binding and replay properties completed without open counterexamples", [`SECURITY-VALIDATION-PLAN.md`](../docs/protocol-design/SECURITY-VALIDATION-PLAN.md)).

**Result: every security lemma is verified. There are no open counterexamples.** Each mutation that removes one required check produces the attack it should, which shows the lemmas are not vacuous.

| File | What it models |
| --- | --- |
| [`emcl_gateway.spthy`](emcl_gateway.spthy) | Gateway mode: agent, IdP, key registry and gateway; the envelope, the OAuth `client_id` = `emcl.iss` binding, the replay rule, the mirror check, and request-response binding with a streamed response. |
| [`emcl_e2e.spthy`](emcl_e2e.spthy) | End-to-end mode with a **malicious gateway**: agent and tool only, the gateway is the attacker. Uses the tool-side checks of the W2 spec (choice C10). |
| [`run.sh`](run.sh) | Proves each lemma in its own prover run and prints one line per lemma. |
| [`RESULTS.md`](RESULTS.md) | Output of the last full run, with timings. |

## How to run

You need Tamarin 1.10.0 and Maude 3.5 (any version Tamarin 1.10 lists as supported: 2.7.1, 3.0 to 3.5).

```sh
# Linux x86-64 binaries
curl -LO https://github.com/tamarin-prover/tamarin-prover/releases/download/1.10.0/tamarin-prover-1.10.0-linux64-ubuntu.tar.gz
tar xzf tamarin-prover-1.10.0-linux64-ubuntu.tar.gz        # gives ./tamarin-prover
curl -LO https://github.com/maude-lang/Maude/releases/download/Maude3.5/Maude-3.5-linux-x86_64.zip
unzip Maude-3.5-linux-x86_64.zip                            # gives ./maude and the prelude
export PATH="$PWD:$PATH"
tamarin-prover test                                         # 55/55 unification tests should pass
```

On macOS, `brew install tamarin-prover/tap/tamarin-prover` installs both.

Then, from the repository root:

```sh
formal/run.sh formal/emcl_gateway.spthy      # about 6 minutes with JOBS=3
formal/run.sh formal/emcl_e2e.spthy          # about 1 minute
formal/mutations.sh                          # about 3 minutes
```

`run.sh` and `mutations.sh` exit non-zero if any lemma or mutation does not give its expected result. `run.sh` takes `TIMEOUT` (seconds per lemma, default 600) and `JOBS` (parallel prover runs, default 2). Each prover run uses up to about 3 GB of memory. Logs go to `formal/out/`.

To prove one lemma or to explore a proof interactively:

```sh
tamarin-prover --prove=request_agreement --prove=gateway_inputs_known formal/emcl_gateway.spthy
tamarin-prover interactive formal/            # then open http://127.0.0.1:3001
```

Always prove the `[sources]` lemma (`gateway_inputs_known` or `tool_inputs_known`) alongside: every other proof relies on it. Lemmas marked `[reuse]` (`rpk_private`, `e2e_rpk_private`) are proved on their own line of the results and then used by the secrecy proofs.

### Mutation checks

Each theory has `#ifdef` flags that remove one check. Every flag must produce an attack on the lemma named below. `formal/mutations.sh` runs them all.

```sh
tamarin-prover -DNO_OWNER_CHECK --prove=request_agreement --prove=gateway_inputs_known formal/emcl_gateway.spthy
```

| Flag | Check removed | Lemma | Expected | Result |
| --- | --- | --- | --- | --- |
| `NO_OWNER_CHECK` | S5: registry owner of `(tnt, kid)` = `emcl.iss` | `request_agreement` | attack | falsified (14 steps) |
| `NO_CLIENTID` | S4(b): token `client_id` = `emcl.iss` | `token_issued_for_iss` | attack | falsified (14 steps) |
| `NO_MIRROR` | S12: plaintext matches the `rpc` mirror | `authorized_equals_forwarded` | attack | falsified (15 steps) |
| `NO_RQH` | A5: response `rqh` = stored request hash | `rqh_mutation_witness` (exists-trace) | attack trace found | verified (32 steps) |
| `NO_RQH` | same | `response_bound_unless_agent_compromised` | still holds | verified (34 steps) |
| `NO_TOOL_OWNER` (e2e) | Tool S5: owner = `iss` | `e2e_request_agreement` | attack | falsified (10 steps) |
| `NO_TOOL_REPLAY` (e2e) | Tool S8: the tool's own replay store | `e2e_request_injective` | attack | falsified (12 steps) |

Under `NO_RQH` the prover did not finish the all-traces search on `response_bound_to_exact_request` within 25 minutes, so that attack is shown with an explicit witness: an attacker holding A's signing key re-signs a modified request with A's `jti` and `rpk`, the gateway accepts it, and A accepts the answer to a request it never sent.

## What is proved

Attacker: full control of the agent-gateway network with **no TLS**, so every bearer token is public (AT-1 and AT-4 at once). The attacker can also, at any time, learn any agent's signing key (AT-2, AT-5), any gateway encryption or signing key (AT-7), or take over the IdP and mint any token. A malicious agent or tenant (AT-2, AT-3) is an ordinary registration whose key has leaked. In `emcl_e2e.spthy` the gateway is the attacker (AT-8).

### Gateway mode (`emcl_gateway.spthy`)

| Lemma | Property | Design objective, threats |
| --- | --- | --- |
| `executable_request_stream_response` | Sanity: an agent can send a request and accept a notification (seq 0) and a final response (seq 1) with no compromise. | |
| `request_agreement` | If the gateway accepts a request as client A in tenant T, then A sent exactly that request to that gateway: same tenant, `aud`, `jti`, method, JSON-RPC id, target, arguments and `rpk`. The only exception is compromise of A's own signing key. A public token, a compromised IdP, and other agents' or tenants' keys are not enough. | SO-2, SO-3, SO-4, SO-7; TH-01 to TH-05, TH-10, TH-14, TH-23, TH-60 to TH-63 |
| `request_injective` | Each request is accepted at most once by a gateway. | SO-5; TH-20, TH-21 |
| `replay_slot_owned` | Nobody but A can occupy a replay-store entry under A's identity, so a malicious agent cannot burn A's `jti`. | TH-27 |
| `clientid_equals_iss` | The accepted `emcl.iss` equals the token's `client_id`. | Design §10.3 |
| `token_issued_for_iss` | The accepted `iss` holds a token the IdP issued to that client, for that tenant and gateway, unless the IdP is compromised. | TH-02, TH-60 |
| `authorized_equals_forwarded` | The method, target and destination authorized (S13) are the ones forwarded (S14), even for a malicious agent. | TH-12 |
| `forward_to_registered_destination` | The gateway forwards only to a destination registered in the request's tenant (S9). | TH-62 |
| `destination_agreement` | The destination routed to is the `dst` the agent signed, unless the agent's key leaked. | TH-10, TH-62 |
| `request_secrecy` | Request arguments stay secret unless that tenant's gateway encryption key leaks. Agent or IdP compromise does not matter. | SO-1; TH-40, TH-41 |
| `rpk_private` | Helper: an honest agent's `rpk` private key is never learned. | |
| `response_secrecy` | A response to an honest agent stays secret unless that agent's signing key leaks (the attacker could then substitute `rpk`). Gateway key compromise does not matter. | TH-32, TH-34 |
| `response_agreement` | An accepted response message was sent by the expected gateway for this exchange, with this `seq` and `fin`, unless the gateway's signing key leaks. | SO-6; TH-06, TH-24, TH-30, TH-31 |
| `response_bound_to_exact_request` | The response answers exactly the request the agent sent: the gateway accepted it unchanged. This holds **even if the agent's signing key leaks**, because `rqh` covers the request bytes. | SO-6 |
| `response_bound_unless_agent_compromised` | The same binding, allowing agent key compromise as an exception. Proved with and without the `rqh` check (`-DNO_RQH`), which shows `rqh` matters exactly when the agent key leaks. | SO-6 |
| `response_seq_unique` | Each stream position is accepted at most once. | TH-33 |
| `nothing_after_fin` | Nothing is accepted after the final message. | TH-33 |
| `response_in_order` | Position 1 is accepted only after position 0. | TH-33 |

### End-to-end mode with a malicious gateway (`emcl_e2e.spthy`)

| Lemma | Property | Threats |
| --- | --- | --- |
| `e2e_executable` | Sanity: a full exchange completes. | |
| `e2e_request_agreement` | The tool accepts a request as A only if A sent exactly that request to this tool in this tenant, including the `aud` A named, which the tool does not check. | TH-07, TH-51, TB-6 |
| `e2e_request_injective` | A malicious gateway cannot make the tool execute a request twice. | TH-25 |
| `e2e_request_secrecy` | Arguments stay secret from the gateway unless the tool's encryption key leaks. | SO-1 vs. TB-6 |
| `e2e_rpk_private` | Helper, as above. | |
| `e2e_response_secrecy` | Responses stay secret from the gateway. | TB-6 |
| `e2e_response_agreement` | The gateway cannot forge or substitute a tool response. | TH-06 in e2e |

## What the results mean for the spec

No counterexample needs a design change. The W2 spec ([PR 4](https://github.com/Balchandar/emcl-protocol/pull/4), `spec/EMCL-v1.0.md`) has taken up the findings below.

1. **Load-bearing checks.** The mutations show which checks carry the proofs: the S5 owner check, the S4 `client_id` = `iss` check, the S12 mirror check, the agent's `rqh` check, and, in e2e mode, the tool's own owner check and replay store. Conformance vectors (W17) should test each one.
2. **C10 is sound, given two other checks.** A tool behind a gateway that skips `aud` and `ath` (W2 choice C10) still gets full request agreement. That is because `aud` is signed, and the tool checks `tnt`, `dst`, its own JWE `kid`, the owner of `skid`, and its own replay store. Two of those checks carry the result: tool S5(b) (owner = `iss`) and tool S8. Remove either and the model finds an attack. The spec now makes both MUST (§7.3 items 3 and 4).
3. **`rqh` matters only once an agent key leaks.** Without agent key compromise, the per-request `rpk` already binds a response to its request (`response_bound_unless_agent_compromised` holds under `-DNO_RQH`). Once the attacker has the agent's key, it can re-sign a modified request with the same `jti` and `rpk`, and `rqh` is what keeps the response bound to the exact request bytes. The spec carries this as a note in §5.4.2.
4. **e2e authorization rests on the gateway hop.** The envelope carries no evidence that a gateway authorized it. A tool that accepts envelopes from anyone other than its authenticated gateway therefore gets no S13 decision. The spec now requires an e2e tool to accept envelopes only over its authenticated gateway channel, or to authorize requests itself (choice C17).

## Modelling choices and limits

Symbolic models prove properties under idealized cryptography and within the modelled scope. They do not replace W24b (external review), the conformance vectors (W17) or library qualification (W30).

**Cryptography.**
- Perfect cryptography. Signatures are unforgeable without the private key. Tamarin's signature theory does not model ECDSA malleability; this is harmless for EMCL because the replay key is `jti`, not the signature bytes.
- ECDH-ES plus A256GCM with a fresh `epk` per message is modelled as one public-key encryption with associated data: only the recipient's private key and the exact JWE protected header open it. `epk` validation (§8.4) and the Concat KDF are assumed correct. Invalid-curve attacks (TH-48) are out of scope and are covered by W30 and the ST-CT tests.
- Signature verification is written as pattern matching on `sign(msg, sk)` with the registered key's private part, which is equivalent to `verify(sig, msg, pk(sk)) = true` in this theory.

**Message format.**
- JSON is a free tuple. Parser differentials, duplicate keys and number precision (TH-13) are not modelled; S1 and S2 strictness is assumed.
- JWS `kid` and `emcl.skid` are the same variable, so the S4(d) equality is built in rather than tested.
- `jti` is a fresh value, JSON-RPC ids and identifiers are public names, and `rpk` is a public key. This matches the W2 syntax rules (C5, C7, §3.5) and keeps the proofs terminating.
- One algorithm and one version. Downgrade (SO-8, TH-54) and extensions are not modelled.

**Protocol scope.**
- Time is not modelled: no freshness window (§12.1), no replay-store TTL, no response `exp` (C12), no key validity or revocation. The replay store keeps entries forever, which is the strongest version of the rule. TH-22 (replay after TTL expiry) therefore needs the timing tests in the validation plan.
- Streams carry at most two response-class messages (seq 0 and 1). The ordering, uniqueness and closing lemmas are stated for that bound.
- Notifications from the agent, sealed errors, the token's `ath` value beyond its presence, `cnf.jkt`, the gateway-to-tool hop in gateway mode (TB-2 is trusted), and gateway and e2e modes in one run are not modelled. `mode` is signed in both theories, so a cross-mode run would need only the existing checks.
- Key registration is authenticated (threat model assumption 3) and each `(tenant, kid)` names one key and one owner.

**Proof engineering.** Both theories use a `[sources]` lemma (values the responder copies from the request were already known to the attacker) and a search tactic (`emcl`, `emcl_secrecy`) that orders goals. Tactics change the search order only; they cannot make a false lemma true.
