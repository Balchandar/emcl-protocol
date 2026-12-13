# EMCL v1 formal model: results

Last full run: 2026-12-13, Tamarin 1.10.0 with Maude 3.5, Linux x86-64, 4 cores, `JOBS=3`. Each lemma ran in its own prover process together with the theory's `[sources]` lemma, which verified in every run. Times include theory loading (about 25 seconds per run).

Commands: `formal/run.sh formal/emcl_gateway.spthy`, `formal/run.sh formal/emcl_e2e.spthy`, `formal/mutations.sh`.

## Gateway mode (`emcl_gateway.spthy`)

| Lemma | Kind | Result | Time (s) |
| --- | --- | --- | --- |
| `gateway_inputs_known` | all-traces | verified (49 steps) | 29 |
| `request_agreement` | all-traces | verified (6 steps) | 31 |
| `request_injective` | all-traces | verified (2 steps) | 30 |
| `replay_slot_owned` | all-traces | verified (7 steps) | 30 |
| `clientid_equals_iss` | all-traces | verified (2 steps) | 29 |
| `token_issued_for_iss` | all-traces | verified (8 steps) | 30 |
| `executable_request_stream_response` | exists-trace | verified (23 steps) | 105 |
| `authorized_equals_forwarded` | all-traces | verified (2 steps) | 28 |
| `forward_to_registered_destination` | all-traces | verified (18 steps) | 29 |
| `destination_agreement` | all-traces | verified (6 steps) | 30 |
| `request_secrecy` | all-traces | verified (7 steps) | 30 |
| `rpk_private` | all-traces | verified (5 steps) | 28 |
| `response_agreement` | all-traces | verified (16 steps) | 31 |
| `response_secrecy` | all-traces | verified (41 steps) | 51 |
| `response_bound_to_exact_request` | all-traces | verified (40 steps) | 42 |
| `response_bound_unless_agent_compromised` | all-traces | verified (34 steps) | 40 |
| `response_in_order` | all-traces | verified (19 steps) | 31 |
| `nothing_after_fin` | all-traces | verified (284 steps) | 140 |
| `response_seq_unique` | all-traces | verified (544 steps) | 234 |

## End-to-end mode, malicious gateway (`emcl_e2e.spthy`)

| Lemma | Kind | Result | Time (s) |
| --- | --- | --- | --- |
| `tool_inputs_known` | all-traces | verified (102 steps) | 12 |
| `e2e_request_agreement` | all-traces | verified (6 steps) | 12 |
| `e2e_executable` | exists-trace | verified (14 steps) | 18 |
| `e2e_request_injective` | all-traces | verified (2 steps) | 11 |
| `e2e_request_secrecy` | all-traces | verified (6 steps) | 11 |
| `e2e_rpk_private` | all-traces | verified (4 steps) | 10 |
| `e2e_response_agreement` | all-traces | verified (6 steps) | 10 |
| `e2e_response_secrecy` | all-traces | verified (8 steps) | 10 |

Wall time for both theories: about 7 minutes. Both `run.sh` runs and `mutations.sh` exited 0.468s.

## Mutation checks (`mutations.sh`)

Each row removes one check. "falsified" on an all-traces lemma, or "verified" on the exists-trace witness, means the prover found the attack. The `response_bound_unless_agent_compromised` row is expected to stay verified: it shows the binding survives without `rqh` while the agent key is safe.

| Flag | Lemma | Result | As expected |
| --- | --- | --- | --- |
| `NO_CLIENTID` | `token_issued_for_iss` | falsified - found trace (14 steps) | yes |
| `NO_OWNER_CHECK` | `request_agreement` | falsified - found trace (14 steps) | yes |
| `NO_MIRROR` | `authorized_equals_forwarded` | falsified - found trace (15 steps) | yes |
| `NO_TOOL_OWNER` | `e2e_request_agreement` | falsified - found trace (10 steps) | yes |
| `NO_TOOL_REPLAY` | `e2e_request_injective` | falsified - found trace (12 steps) | yes |
| `NO_RQH` | `response_bound_unless_agent_compromised` | verified (34 steps) | yes |
| `NO_RQH` | `rqh_mutation_witness` | verified (32 steps) | yes |

## Prover binaries used

| File | SHA-256 |
| --- | --- |
| `tamarin-prover-1.10.0-linux64-ubuntu.tar.gz` | `538fe055b65f419aac4710015948f0e6a2253d2f61958c136e2d2bd67981028c` |
| `Maude-3.5-linux-x86_64.zip` | `e74cb8cf91b2d8b45440b54ef037180b581279358facf49f656e5b126eb7d1d3` |
