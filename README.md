# tee-transparency-log

A TEE can show that one evaluation run is genuine. It says nothing about the runs you were not shown.

This is a research prototype of a small protocol for that gap: **every run of a declared evaluation leaves a record in a public log before its result is released.** Anyone can then count the runs and check whether a published result is one of them, without seeing the model, the benchmark or the unpublished scores.

> **What is real and what is not.** The log entries are real, on [Sigstore's Rekor](https://docs.sigstore.dev/logging/overview/) *staging* server. The TEE, the chip maker's attestation and the evaluation are simulated. Do not use this in production.

## How it works

1. **Declare.** The lab and the evaluator sign a declaration (code, model and benchmark hashes, number of runs, reporting rule, log key, enclave measurement), and each logs it.
2. **Boot.** The enclave checks the declaration is in the log, then logs its attestation.
3. **Run.** When a run finishes, the enclave logs `C = H(result, salt)` and keeps the result.
4. **Release.** The enclave checks the log's proof (signature and Merkle inclusion), and only then releases the result with its salt.
5. **Check.** An outsider starts from the declaration hash and reads everything else from the log.

## Architecture

Component view:

```mermaid
flowchart LR
    parties((Lab and evaluator))
    outsider((Outsider))

    subgraph host["Host (untrusted)"]
        client["Log client (rekor.py)"]
        subgraph tee["Simulated TEE"]
            enclave["Enclave (enclave.py)"]
        end
    end

    vendor["Simulated chip maker (enclave.py)"]
    rekor[("Rekor staging (rekor.sigstage.dev)")]
    receipts[("Published receipts (receipts/*.json)")]

    subgraph checker["Outsider's machine"]
        cli["Outsider CLI (outsider.py)"]
        reader["Log reader (rekor.py)"]
        verifier["Verifier (verifier.py)"]
    end

    parties -->|signed declaration| client
    vendor -->|attestation of code and key| enclave
    enclave -->|signed BOOT and RUN records| client
    client -->|DSSE entries, record in certificate| rekor
    rekor -->|timestamp and inclusion proof| client
    client -->|proof, checked before release| enclave
    enclave -->|result, salt, record| receipts
    outsider -->|declaration hash| cli
    receipts -->|published results| cli
    cli -->|declaration hash| reader
    reader -->|search, fetch, check proofs| rekor
    reader -->|declaration and records| verifier
    cli -->|receipts| verifier
```

The same protocol also runs on a local log (`log.py`), which the attack scenarios use.

## Check it yourself

Needs [uv](https://docs.astral.sh/uv/).

```bash
# what is in the log, from the declaration hash alone
uv run python -m evallog.outsider 94fbf2e30ab3a7ff16d105df9926802e2d538d387ac8bdedb08d7cf5747859cd

# and: do the published results hold?
uv run python -m evallog.outsider receipts/honest.json
uv run python -m evallog.outsider receipts/best_of_n.json
```

| Receipts | What was published | Verdict |
|---|---|---|
| `honest.json` | all 5 runs | this is what the declared evaluation found |
| `best_of_n.json` | only the best run | 4 unpublished runs |
| `worst_left_out.json` | all but the worst | 1 unpublished run |
| `score_edited.json` | one score changed | does not match its commitment |
| `second_enclave.json` | the better of two full sets | 4 runs logged, 2 declared |

The log also holds a fake "RUN 6" filed by a stranger under the same declaration. It has no attestation, so it is noted and not counted.

```bash
uv run pytest -q              # offline tests
uv run python demo_rekor.py   # logs a new evaluation on Rekor staging and rewrites receipts/
```

## Attacks

Ten scenarios in `evallog/scenarios.py`; the tests check each outcome.

| Attack | Outcome |
|---|---|
| Best of N, only the best published | detected |
| More runs than declared | prevented |
| Undeclared task | prevented |
| Result that was never computed | detected |
| Task aborts itself after a bad score | detected |
| Modified enclave code | detected |
| Result from another declaration | detected |
| Host drops BOOT to run off the record | prevented |
| Second genuine enclave, earlier runs hidden from it | detected |
| Host kills a run before it is logged | **not covered** |

## Limits

- **Tests outside the system** are invisible. So is a run killed before it is logged.
- **Many declarations:** records are filed only under their declaration's hash, so nothing yet links several declarations by the same parties or on the same model.
- **Identity:** keys are not tied to real organisations. The chip maker's key comes from the receipts file here; a real version would use the maker's public root.
- **A broken TEE** can forge records in an open evaluation.
- **Rekor:** staging entries may not last, and its search may miss entries. A missing middle record breaks the chain; a missing last record does not.
- **Records in certificates:** Rekor's `dsse` type keeps only hashes plus the signer's certificate, so each record travels inside that certificate. It is a workaround.
- **Witnesses** (independent co-signing of the log) are part of the design, not of this code.

## Related work

- Certificate Transparency: [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962), [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162)
- Witness cosigning: [Syta et al., IEEE S&P 2016](https://arxiv.org/abs/1503.08768)
- Code transparency for confidential computing: [Delignat-Lavaud et al., CACM 2024](https://doi.org/10.1145/3624578)
- Double-blind evaluations: [Trask et al., 2026](https://arxiv.org/abs/2611.12604)
