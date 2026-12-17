# PQVault Solidity prototype (gas measurements, Table 8 of the paper)

Research prototype, not audited. Built on top of ZKNOX ETHDILITHIUM (https://github.com/ZKNoxHQ/ETHDILITHIUM), which describes itself as experimental and unaudited.

## Reproducing the measurements

Automated: `./setup_and_test.sh` performs the steps below at the measured ZKNOX commits with Foundry 1.5.1 and checks the test names and gas lines against `results/vault_*_v5.txt`.

Manual steps:

1. Clone ETHDILITHIUM (main branch for the NIST verifier; branch `exp/packed-verifier` for the packed verifier), then `git submodule update --init`.
2. Copy `src/PQVault.sol` into its `src/`, and `test/PQVault_nist.t.sol` (main) or `test/PQVault_packed.t.sol` (packed) into its `test/`. Copy `gen_vectors.py` into a new `vault/` folder.
3. Add `fs_permissions = [{ access = "read", path = "./vault" }]` to `foundry.toml`. The packed branch also needs read access to `./test`.
4. Set up the reference signer (Python 3.11 or newer): `python3 -m venv pythonref/myenv && pythonref/myenv/bin/pip install -r requirements-signer.txt`. That file lists the packages of ZKNOX's `requirements.txt` with exact versions, together with their dependencies (ZKNOX's own file pins only `pycryptodome` and follows the `main` branch of `polyntt`).
5. Generate a real certificate: `pythonref/myenv/bin/python vault/gen_vectors.py 1024` (1024 attestors, 2^16-leaf tree, about 20 s). It also commits two negative records for the tests: one whose signature does not verify, and one whose attestor leaf names a contract that is not an expanded key.
   The withdrawal leaves bind the vault address and chain id; the tests deploy PQVault at the fixed address
   `0x00000000000000000000000000000000000Fa017` (`deployCodeTo`) on chain id 31337, matching `gen_vectors.py`.
6. Run `forge test --match-path test/PQVault*.t.sol -vv --gas-limit 300000000000` (solc 0.8.30). The lines starting with `GAS` give exec gas, calldata bytes, and the transaction total under EIP-7623; the `OPENALL` lines give the totals for posting all k records under a 128 KB per-transaction calldata limit.

Each test file holds two test contracts. `PQVaultTest` deploys the vault on the attestor tree of the vector. `PQVaultBadKeyTest` deploys it on a tree in which one attestor leaf names a contract that is not an expanded key: the verifier reverts or returns `false` for that key, so answering the committed record either rejects the checkpoint or leaves the challenge open until its deadline rejects it.

In `testKeyRegistrationCost`, the first `GAS` line is measured after decoding the whole vector file into memory and therefore includes the memory expansion of the test itself. The line marked `fresh call frame` measures the same call in a new call frame, which does not.

The `results/` folder contains the raw outputs used in the paper: `vault_*_v5.txt` for the current contract, and `previous/` for earlier versions (`v4` = with events and a `log2fp` of 32 fractional bits; `v3` = the same contract without events, the version measured in the paper; `v2` = dispute state machine without header binding; unversioned = first prototype). The events change the execution gas as follows (`propose` moves only because the bytecode layout changed):

| Operation | v3 | v4 |
|---|---|---|
| `challenge` | 31,927 / 32,590 | 34,044 / 34,670 |
| `respond` | 8,124,131 / 1,250,352 | 8,126,117 / 1,252,191 |
| `challengeAll` | 2,630 / 3,061 | 4,356 / 4,897 |
| `postRecords`, 31 records | 260,908 / 317,318 | 262,749 / 318,850 |
| `finalize` | 68,477 / 67,320 | 71,977 / 70,763 |
| `claim` | 8,225 / 8,343 | 9,679 / 9,756 |
| `withdraw` | 68,233 / 70,175 | 70,346 / 72,263 |
| `propose` | 303,912 / 300,737 | 303,815 / 300,737 |
| `verifyDirect` | 1,065,556,644 / 166,624,289 | unchanged |

(NIST verifier / packed verifier.) `deposit` is unchanged as well.

From v4 to v5 only `propose` changes: `log2fp` computes 64 fractional bits instead of 32 (see "Reveal count" below), which costs 7,732 / 7,276 more execution gas (`propose` 303,815 / 300,737 -> 311,547 / 308,013; `log2fp` alone 12,518 / 12,770 -> 20,476 / 20,211). Every other gas line is identical.

## Contract API

Constructor: `PQVault(mldsa, rAtt, W, N)`; `Wp = W/3` (floor) and `depth = ceil(log2 N)` are derived. `W, Wp, N, depth, rAtt` are storage and are replaced at every finalization by the header's `Wnext, Nnext, rAttNext`; each proposal snapshots them at propose time and uses the snapshot throughout.

The signed message is recomputed on chain (`checkpointMsg`):
`M = keccak256(abi.encode("PQV-CP", chainid, vault, e, lastM, hBlock, stateRoot, omega, rAttNext, bindRoot, Wnext, Nnext))`,
where `lastM` is the M of the latest finalized checkpoint (0 at deployment). Coins and ML-DSA checks use this M.

Bonds and rewards are pull payments: they are credited to `owed[addr]` and withdrawn with `claim()`.

Proposals carry ids; several proposals for the same epoch may be pending, and a rejected epoch can be re-proposed.

| function | who | effect |
|---|---|---|
| `propose(Header h, rSig, Ws, k, cCert)` + `BOND_R`, `Header = (e, hBlock, stateRoot, omega, rAttNext, bindRoot, Wnext, Nnext)` | relayer | requires `e == lastFinal + 1`, `Wp*1.1 <= Ws <= W`, `k == ceil(260 / log2fp(Ws/Wp))` exactly, `k <= KMAX`, `Wnext >= 3`, `1 <= Nnext <= 2^32`; computes M; snapshots `rAtt, W, Wp, N, depth`; returns `id` |
| `challenge(id, j)` + `BOND_C` | anyone | `j < k`, once per index, before `challengeDeadline(id)`; response deadline `now + D_RESP` |
| `respond(id, record, pkAddr)` | anyone | (1) record not in `cCert` (leaf binds all fields incl. both paths; cert path length `ceil(log2 k)`) → revert; (2) committed record fails Local (interval, coin, `pos < N`, sig length, path lengths, `R_sig`/`R_att` paths) → reject; (3) `pkAddr.codehash != pkHash` → revert; (4) ML-DSA fails → reject, else the challenge is closed and `BOND_C` is credited to the relayer |
| `timeout(id, j)` | anyone | challenge open past its deadline → reject, `BOND_R + BOND_C` credited to the challenger |
| `challengeAll(id)` | anyone, no bond, once | all k records must be posted within `D_OPEN = 1 day` |
| `postRecords(id, records[])` | anyone | posts committed records as calldata (membership in `cCert` only); when all k are posted the challenge window becomes `max(proposedAt + T_CH, postedAt + D_POST)`, `D_POST = 2 days` |
| `timeoutAll(id)` | anyone | records not all posted by the open-all deadline → reject, `BOND_R` to the `challengeAll` caller |
| `finalize(id)` | anyone | after `challengeDeadline(id)`, no open challenge, no pending open-all: status 2, `lastFinal = e`, `lastM = M`, `rAtt = rAttNext`, `W = Wnext`, `Wp = Wnext/3`, `N = Nnext`, `depth = ceil(log2 Nnext)` (or status 4, stale, if another proposal for `e` was finalized first); `BOND_R` credited to the relayer |
| `claim()` | anyone | pays `owed[msg.sender]` (zeroed before the call) |
| `withdraw(id, recipient, amount, nonce, index, path)` | anyone | leaf `keccak256(0x00 ‖ vault ‖ chainid ‖ recipient ‖ amount ‖ nonce)`, index-aware path of depth `WDEPTH = 20` to `omega` of a finalized proposal; each leaf pays once |
| `refundChallenge(id, j)` | anyone | returns `BOND_C` of a challenge still open when the proposal was rejected by another path |
| `verifyDirect(id, records[], pkAddrs[])` | view | non-optimistic check of all k records (ordered by j), for comparison |

`status(id)`: 1 pending, 2 finalized, 3 rejected, 4 stale (bond refunded).

### Reveal count

**Relation to the paper.** Alg. 1 states `k_rev = ceil(260 / log2(Ws/Wp))` over the reals. No verifier can evaluate that exactly at a reasonable cost, so every implementation in this repository (`PQVault.propose`, `pqcert`, `net/pycert.py`, `gen_vectors.py`) uses one integer rule instead: `l = log2fp(floor(Ws * 2^64 / Wp))`, a 64.64 fixed-point logarithm with 64 fractional bits that is truncated at every step, and `k` = the smallest integer with `k * l >= 260 * 2^64`. Because `l` is never above the true logarithm, `k` is never below the paper's value, so the security bound of the paper holds unchanged. `k` is one above the paper's value only when `260 / log2(Ws/Wp)` lies within about `2^-57` (relative) of an integer; `Ws = 20047864220`, `Wp = 10050588411` is such a pair (262 instead of 261), and that certificate carries one reveal more than Alg. 1 asks for. The paper's text does not mention this implementation rule.

The ports are bit for bit: `testLog2` (both test files), `reveal_rule_never_under_counts` (`pqcert`) and an assertion at import in `pycert.py` check the same constant `log2fp(3 * 2^64) = 0x195c01a39fbd6879f` and the pair above, so a certificate accepted by one verifier has the `k` every other verifier expects. `testLog2NeverUnderCountsFuzz` checks the never-below property against a 127-bit reference. Non-integer `lambda` or `log2 q` (only reachable through the `pqcert` and `pycert` parameters, never on chain) fall back to floating point.

Events cover every state change: `Deposit`, `Proposed(id, e, M)`, `Challenged(id, j, challenger, deadline)`, `Answered(id, j, valid)` (the committed record passed `Local` and ML-DSA, or did not), `OpenAllRequested(id, requester, deadline)`, `RecordsPosted(id, nPosted, complete)`, `Rejected(id, to)`, `ChallengeRefunded(id, j, challenger)`, `Finalized(id, e, M, omega, rAttNext, W, N)`, `Stale(id)`, `Claimed(to, amount)` and `Withdrawn(leaf, id, to, amount)`. A rejection by `respond` emits `Answered(..., false)` before `Rejected`; `timeout` and `timeoutAll` emit only `Rejected`.
