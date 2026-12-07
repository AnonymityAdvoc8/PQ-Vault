# Changelog

## Unreleased: security fixes (December 2026)

From an external review of the artifact. The paper is unchanged; where a fix changes a measured number, both values are listed here.

### Certificates (`pqcert`, `net/pycert.py`)

- **Exact reveal count.** The rule is `k_rev = ceil(260 / log2(Ws/Wp))`, but both verifiers evaluated it in floating point. For some weight pairs the rounded value of `log2(Ws/Wp)` is slightly too large and the verifier asked for one reveal fewer than the rule requires: `Ws = 2^61 - 1`, `Wp = 2^60` (260 instead of 261) and the convergent `21140172809 / 10598195075` of `2^(260/261)` (261 instead of 262) are examples. The security loss is negligible (about `1e-13` bits), but the code did not implement the stated rule.
  - `pqcert` computes `k_rev` with a 63-bit fixed-point logarithm and an exact big-integer check next to the threshold (`reveals_exact`).
  - `pycert.num_reveals` keeps the float estimate and corrects it with integers.
  - New tests: `reveal_rule_is_exact` (the cases above, the neighbouring convergent `20047864220 / 10050588411`, and more) and `reveal_rule_matches_integer_powers` (against a `u128` reference).
  - No stored result changes: old and new counts agree on all 36,004 weight pairs of the committed runs.
- `pqcert/Cargo.lock`: `ctutils` 0.4.3 -> 0.4.4 and `serde_json` 1.0.152 -> 1.0.157 (RustSec advisories). `cargo audit` now reports one vulnerability instead of four. The remaining one, RUSTSEC-2026-0651 (out-of-bounds read when a Falcon `DetachedSignature` is deserialised with serde), has no fixed release. `pqcert` does not enable the crate's `serialization` feature and builds signatures with `from_bytes`, which the advisory says is not affected; the code now notes this. Four warnings remain (three unmaintained `pqcrypto` crates, `rand` 0.7.3).

### Vault (`vault/PQVault.sol`)

- **Events for every state change.** Added `Challenged`, `Answered`, `OpenAllRequested`, `RecordsPosted`, `Finalized`, `Stale`, `ChallengeRefunded`, `Withdrawn` and `Claimed`; `Deposit`, `Proposed` and `Rejected` are unchanged. Relayers and challengers can now follow their proposals, challenges and payments off chain instead of polling the contract. No state or check changed.
- **Five more tests per verifier** (22 instead of 17), in the same two test files:
  - `testRefundChallenge`: a challenge still open when the proposal is rejected on another index gets its bond back, once; all bonds are accounted for.
  - `testCommittedBadSignatureRejects`: a record committed in `C_cert` that passes every other check but whose ML-DSA signature does not verify (shown by first answering it with a verifier that accepts anything). Only the signature check rejects it.
  - `testMalformedKeyContractFailsClosed` (new test contract `PQVaultBadKeyTest`): an attestor leaf that names a contract which is not an expanded key. `respond` reverts for the NIST verifier, and the deadline then rejects the checkpoint; a verifier that returns `false` rejects it at once. Either way the checkpoint cannot finalize.
  - `testEvents`: checks every event at the call that emits it.
  - `testLog2NeverUnderCountsFuzz`: `log2fp` rounds down only, so the `k` accepted by `propose` is never below the exact value (and at most one above); checked against a 127-bit fixed-point reference.
- `gen_vectors.py` builds the two negative records above. They change no existing vector: `vectors_meta.json` gains only `bad_pos`.
- **New results: `results/vault_nist_v4.txt` and `results/vault_packed_v4.txt`** (forge 1.5.1, as before). The v3 files moved to `results/previous/`. Execution gas, NIST / packed verifier:

  | Operation | v3 | v4 |
  |---|---|---|
  | `challenge` | 31,927 / 32,590 | 34,044 / 34,670 |
  | `respond` | 8,124,131 / 1,250,352 | 8,126,117 / 1,252,191 |
  | `challengeAll` | 2,630 / 3,061 | 4,356 / 4,897 |
  | `postRecords`, 31 records | 260,908 / 317,318 | 262,749 / 318,850 |
  | `finalize` | 68,477 / 67,320 | 71,977 / 70,763 |
  | `claim` | 8,225 / 8,343 | 9,679 / 9,756 |
  | `withdraw` | 68,233 / 70,175 | 70,346 / 72,263 |

  `deposit`, `verifyDirect` and the transaction total of posting all records are unchanged; `propose` is unchanged for the packed verifier and 97 gas lower for the NIST verifier (bytecode layout). At the two significant digits of Table 8 this changes "finalize checkpoint" (NIST `9.0` -> `9.3 x 10^4`, packed `8.9` -> `9.2 x 10^4`), "coin challenge" (`5.3` -> `5.5`, `5.4` -> `5.6 x 10^4`), "open-all request" (`2.4` -> `2.6 x 10^4`) and the happy-path figure of the optimistic path (`4.1` -> `4.2 x 10^5`).
- **Key registration is cheaper than measured.** `testKeyRegistrationCost` measures `SSTORE2.write` after decoding the whole 3.7 MB vector file into memory, so its figure grows with the file and includes about 1.9M gas of the test's own memory expansion. A second line, `fresh call frame`, measures the same call in a new call frame: 4,535,498 instead of 6,452,338 (NIST verifier). With calldata, a registration costs about `4.9 x 10^6` gas, not the `6.8 x 10^6` of Table 8.
- `log2fp` property documented in `vault/README.md`: the on-chain `k` never falls below the exact value and is one above it for rare weight pairs.

### Reproduction scripts

- No script overwrites a committed result any more. They write `*_local.jsonl` or `*_local.txt` files, which `.gitignore` excludes.
- All six scripts have a shebang, the executable bit and `set -euo pipefail`, and build with `cargo build --release --locked`.
- `vault/setup_and_test.sh` runs on macOS (BSD `sed`, bash 3.2) and installs the Python packages of the reference signer from the new `vault/requirements-signer.txt`: the packages of ZKNOX's `requirements.txt` with exact versions and a commit instead of the `main` branch of `polyntt` (ZKNOX's own file pins only `pycryptodome`). It needs Python 3.11 or newer. The script now compares the test names and the gas lines; the gas of a fuzz test is not compared.
- The committed gas numbers require forge 1.5.1. A newer forge runs the same tests but reports higher gas (1.10.1: about 25k more for `propose`).
- `hsbench/Cargo.lock` added (79 packages; `hash-sig` pulls Plonky3 from git, so the build was not reproducible without it). A stray `done` line was removed from `hsbench/results_hs.jsonl`.

### Documentation

- `README.md`: Python 3.11 for the vault step, the forge version, GNU `timeout` for `net/run_net.sh`, the new output file names, and the status of the third-party code (the ZKNOX verifiers are experimental and unaudited; the `pqcrypto` crates are not formally audited).
- `vault/README.md`: manual steps with `requirements-signer.txt`, the events, the two test contracts and the gas changes.

## 1.0.0 (October 2026): artifact of the TDSC submission

### Certificates (`pqcert`, `net/pycert.py`)

- The verifier follows Alg. 1 of the paper exactly:
  - QROM reveal rule `k_rev = ceil((lambda + 2 log2 q + 4) / log2(Ws/Wp))`;
  - `(1+delta) Wp <= Ws <= W`, with `W` and `N` taken from the verifier's state;
  - `1 <= |P| <= k_rev` and positions in `[N]`;
  - every coin is covered and every reveal covers a coin;
  - positive weights, intervals inside `[0, Ws)`;
  - ML-DSA checks and both multiproofs.
- Three omissions of the earlier prototype (our 2025 post-quantum sidechain prototype) are fixed. Each one alone made certificates forgeable:
  - coin coverage was not checked;
  - intervals were accumulated over all attestors and not checked;
  - a heuristic `k_rev` was used.
- New backend: FIPS 204 ML-DSA-44 (`ml-dsa` =0.1.1), next to the round-3 Dilithium backend of the prototype. Round-3 schemes are now labelled `Dilithium{2,3,5}-r3`.
- `bench` accepts the proven fraction `1/3` (integer `floor(W/3)`) and adds the negative test `neg_extra_unused_reveal`.
- `run_h384.sh` reproduces the Keccak-384 comparison.
- `net/`: the light clients pass the verifier state (`W`, `N`) to `pycert.verify`.

### Vault (`vault/PQVault.sol`)

- Dispute state machine:
  - strict challenge deadline, inclusive response and posting deadlines;
  - finalization waits for every open dispute;
  - bond-free open-all, once per proposal;
  - stale proposals;
  - re-proposal after a rejection.
- The vault recomputes the signed checkpoint message `M_e` from the header. This binds the chain id, the vault address, the epoch, the parent, `omega_e`, the next attestor root, `W` and `N`.
- Withdrawals are leaves of `omega_e` with a global nullifier. Bonds and rewards are pull payments.
- 17 Foundry tests per verifier. `setup_and_test.sh` reproduces all gas numbers exactly (forge 1.5.1, solc 0.8.30, ZKNOX `f9f4fe1` and `f85ca80`).

### Leader election (`sim/`)

- `reveal_order_sim.py` (new) checks, at model level:
  - the random reveal order (`P[c >= x] <= alpha^x` under Sybil splitting);
  - consecutive steered epochs (`E[2^c] <= mu`) and target-slot capture;
  - the probability that a slot is not guaranteed under denial of service.

### Reproducibility

- All scripts use paths relative to the repository; the absolute paths of the development machine are gone.
- `analysis/figs.py` regenerates the figures from the stored results.
