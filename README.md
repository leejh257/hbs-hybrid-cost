# hbs-hybrid-cost

On-chain cost of classical, post-quantum and hybrid (ECDSA + SLH-DSA) transaction signatures
under the fee rules that blockchains enforce, for each way of combining the two signatures.

The model answers one question per row: what does one transaction cost on chain X, under fee
regime R, with parameter set P, when authorization uses composition mode M?

## Composition modes

| Mode | Rule | Notes |
|---|---|---|
| `classical` | today's spend (Bitcoin P2TR key path, EVM native EOA) | baseline |
| `wrapped` | classical signature inside the quantum-aware wrapper (P2MR leaf, smart account) | cost of the wrapper alone |
| `pq` | SLH-DSA only | no fallback |
| `and` | both signatures over the same message, both verified | strict hybrid |
| `or` | either signature accepted | downgrade risk until a sunset |
| `policy` | AND for a fraction rho of transactions, wrapped classical otherwise | linear in rho |
| `dormant` | classical until an activation event; PQ key committed in advance | Bitcoin: two-leaf P2MR tree; EVM: commitment plus migration transaction |
| `staged` | classical, then AND, then PQ | each phase costs as the matching mode |

`results/security.csv` lists the security properties of each mode.

## Parameter sets

Main comparison (published sets): SLH-DSA-SHA2-128s and -128f (FIPS 205) and
SLH-DSA-SHA2-128-24 (NIST SP 800-230). Extension: two workload-aware sets for the EVM chains
from [hbs-workload](https://github.com/leejh257/hbs-workload) release v1.5 (`WA-ordinary`,
`WA-high`); the manuscript that describes them is under review.

## Chains and fee rules

| Chain | Unit | Rules modelled |
|---|---|---|
| Bitcoin | vB of a 1-input, 1-output transaction | BIP 141 weight; BIP-360 v0.12.0 P2MR outputs (control block 1 + 32m bytes, m ≥ 1: depth-zero trees are anyone-can-spend) |
| Ethereum | transaction gas | EIP-7623 floor (Pectra, 40 gas per byte), EIP-7976 (Glamsterdam, 64), draft EIP-8311 (96) |
| Polygon PoS | gas | EIP-7623 floor (PIP-61) |
| OP Mainnet, Arbitrum One | L2 gas plus L1 data fee of the authorization bytes | Fjord/Jovian formula; Arbitrum data units |

Verification gas uses the fit measured in hbs-workload `main/gasbench`
(`exec = 37,906 + 363.2 * sv + 70.1 * chains`, SHA-256 precompile, max error 1.2%).

## Assumptions

* Bitcoin: a future soft fork adds a 1-byte tapscript opcode that verifies SLH-DSA and lifts the
  520-byte stack-element limit for its argument. Classical leaves use BIP-340 Schnorr (64-byte
  signature, 32-byte key). The P2WPKH row is a reference only.
* EVM: the account is a smart account (ERC-4337, or an EOA delegated with EIP-7702) that keeps
  the PQ key in one storage slot and calls a shared verifier. Its own overhead is measured
  (`gasbench/`): 7,182 gas for nonce, message hash and decoding, plus 2,760 gas and 0.233 gas
  per signature byte for the verifier call. ERC-4337 EntryPoint and bundler overhead and the call
  payload are excluded because they are the same for every smart-account mode; add them to
  `cost` if needed. Calldata counts signature bytes only (treated as nonzero); ABI framing adds
  about 1k gas to every smart-account mode (about 13.6k and 20.4k gas where the EIP-7976 and EIP-8311 floors bind).
* Dormant mode on the EVM: a one-time 32-byte commitment (new storage slot) and, at activation,
  one migration transaction that opens the commitment and verifies one PQ signature.
* Prices: p10, p50 and p90 of the observation window in hbs-workload v1.5 (`data/`).

## Usage

```sh
pip install -r requirements.txt
python run.py            # writes results/*.csv
python run_transition.py # migration-period economics
python run_sensitivity.py # sensitivity analyses (needs results/transition_fees.csv)
python figures/make_figures.py   # figures of the manuscript
python -m pytest -q      # consistency checks
```

## Outputs

| File | Content |
|---|---|
| `results/units.csv` | cost in vB or gas, baseline, premium, authorization bytes, whether the calldata floor binds |
| `results/fees.csv` | fees at p10, p50 and p90 prices (sat, gwei ETH, gwei POL) and fee premium |
| `results/policy.csv` | expected cost of the policy-gated mode for rho = 0.01, 0.05, 0.2, 0.5 |
| `results/security.csv` | security properties of each mode |

## Transition strategies (`run_transition.py`)

Two strategies for one account until an activation event at T_a years (a BIP-361-style sunset
or an EIP-8425-style freeze):

* **AND-now**: every transaction uses the AND composition from today.
* **dormant**: transactions stay classical; at activation a consensus rule disables the classical
  path, which protects the account at once, and its first later transaction carries a PQ
  signature.

| Quantity | Definition |
|---|---|
| Fee difference | dF = n T_a (C_and - C_dormant) - C_first, n transactions per year |
| Break-even value | V* = dF / (p_q pi): p_q is the probability of a CRQC before activation, pi the probability that an attack precedes activation |
| Backlog | D = N u / (s K): N accounts, u block-space units of one PQ-signed first transaction, share s of capacity K |
| Classical move | the same D with u = one P2WPKH input (68 vB) or one Ethereum transfer (21,000 gas): moving legacy funds before an attack |

The classical-move figure for Bitcoin (77 days for 164.0 million outputs) agrees with the 76-day
lower bound of Pont et al. (arXiv:2410.16965) for 186.7 million outputs at about 59 vB each.

Inputs: transaction rates are the median, p90 and p99 annual signature counts of active keys
(hbs-workload v1.5). Populations: Bitcoin 163,986,105 UTXOs (txoutset.info, 4 Nov 2026) and
58.51 million addresses with a balance (Santiment, Mar 2026); Ethereum more than 200 million
addresses with a balance (Santiment, Jul 2026). Capacity: 1,000,000 vB per Bitcoin block,
60,000,000 gas per Ethereum block. Fees are at normal price levels and undiscounted.

| File | Content |
|---|---|
| `results/backlog.csv` | years to process one transaction per account (classical moves and PQ first transactions), per set, population and share |
| `results/transition_fees.csv` | per-account fee difference in units and native currency (p50, p90) |
| `results/breakeven.csv` | break-even account value over the scenario grid (pi, p_q, rate, T_a) |

## Measured gas (`gasbench/`)

`gasbench/src/HybridAccount.sol` is a minimal smart account with ECDSA, PQ, AND and OR
authorization; `gasbench/src/SlhDsaVerifierSha.sol` is the optimized SHA-256 verifier of
hbs-workload. `gasbench/tools/measure.py` generates a fresh SLH-DSA key per set (slhdsa reference
package), signs the message the account computes (chain id, account, nonce, call), and sends real
`execute` transactions on a local Prague chain (anvil). Five transactions per account; the first
also creates the nonce slot and is excluded from the steady-state means.

SLH-DSA-SHA2-128-24 (h = 22, d = 1) has one XMSS tree of height 22, which the reference package
rebuilds for every signature. `gasbench/tools/sign_single_tree.py` computes the subtree roots at
height 10 once (about 12 minutes on two cores), keeps the upper levels in `cache/`, and signs with
the package's own FORS, WOTS and XMSS routines (about 5 minutes per signature). Its self-test
checks that root and signature are bit-identical to the reference implementation on a reduced
set, and every signature is checked with the reference verifier.
`gasbench/tools/measure_single_tree.py` then measures the 128-24 accounts (three transactions per
account). Without that step, `measure.py` writes composed 128-24 rows (verifier path measured with
a random signature plus the account overhead of the other sets, `source = composed`); the valid
measurement differs from the composed value by 0.4%.

Larger-sample run (`gasbench/tools/measure_many.py`, summary in `gasbench/results/many_summary.csv`):
30 steady-state transactions per post-quantum path and set (128-24: 10 PQ, 5 AND, 5 OR-pq), every
one signing a different message. Mean receipt gas, standard deviation and model error with its 95%
confidence interval:

| Set | n | PQ (sd) | AND (sd) | Model error PQ | Model error AND |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 30 | 1,010,409 (3.3%) | 1,015,250 (3.1%) | +0.2% [-1.0, 1.5] | +0.2% [-1.0, 1.4] |
| SLH-DSA-SHA2-128f | 30 | 2,739,969 (1.6%) | 2,726,809 (1.9%) | -0.4% [-1.0, 0.2] | +0.3% [-0.4, 1.0] |
| SLH-DSA-SHA2-128-24 | 10, 5 | 238,544 (1.4%) | 244,541 (0.8%) | +3.7% [2.7, 4.7] | +2.9% [1.9, 4.0] |
| WA-ordinary | 30 | 399,629 (1.5%) | 406,369 (1.4%) | -0.7% [-1.3, -0.1] | -1.3% [-1.8, -0.8] |
| WA-high | 30 | 331,350 (1.4%) | 336,951 (1.5%) | +0.5% [0.0, 1.0] | +0.1% [-0.4, 0.7] |

Classical paths: wrapped ECDSA 33,214, OR classical path 33,598. The account overhead (account
execution minus direct verifier execution for the same signature) is identical for every
signature of a set. The 128-24 overestimate comes from the verification fit of hbs-workload,
which predicts 6.2% more than the measured verifier for this set (other sets within 1.1%).

The first, smaller run (`measure.py`, `measure_single_tree.py`, `results/summary.csv`) is kept for
reference.

```sh
cd gasbench
forge build                      # offline: forge build --offline --use $(which solc-0.8.28)
python tools/measure.py          # starts anvil; writes results/account_gas.csv, verifier_gas.csv
python tools/sign_single_tree.py keygen && python tools/measure_single_tree.py   # 128-24, ~40 min
python tools/measure_many.py     # larger sample, ~1 h (128-24 signing dominates)
cd .. && python gasbench/tools/summarize.py && python gasbench/tools/summarize_many.py
```

## Bitcoin size check (`btcbench/verify_sizes.py`)

The Bitcoin model counts bytes. `btcbench/verify_sizes.py` builds every priced transaction
explicitly and serializes it with an independent library (`embit`): the Taproot key-path
baseline with a valid BIP-341 signature, a P2WPKH spend with a real DER signature, and every P2MR
spend (wrapped, PQ only, AND, OR on both paths, the backlog input) for all parameter sets and the
lattice comparators. P2MR leaves, trees and control blocks are first checked against the official
BIP-360 construction test vectors. All 37 serialized sizes equal the model to the quarter vbyte
(`results/btc_sizes.csv`). Bitcoin Core does not implement P2MR, so this checks the byte
accounting, not consensus validity.

```sh
git clone --depth 1 https://github.com/bitcoin/bips
pip install embit
python btcbench/verify_sizes.py bips/bip-0360
```

## Lattice comparators (`run_lattice.py`)

Falcon-512 and ML-DSA-44 priced with the same model (`results/lattice.csv`): only sizes and
verification gas change. Verification gas is taken from Sie, arXiv:2611.08108, Table 4 (ZKNOX
Solidity verifiers, NIST and EVM-friendly, and the EIP-8051/8052 precompile prices). Lattice keys
are carried in the transaction and checked against a stored 32-byte hash.

## Sensitivity analyses (`run_sensitivity.py`, v1.1)

| File | Content |
|---|---|
| `results/btc_weight.csv` | Bitcoin AND cost and backlog when post-quantum signature bytes lose the witness discount (4 WU per byte) or carry a validation charge (1 WU per SHA-256 compression of verification) |
| `results/backlog_scenarios.csv` | backlog for conservative (all UTXOs), moderate (one output per address with a balance) and optimistic (half of those addresses) populations, block-space shares 1 and 1/4 |
| `results/breakeven_product.csv` | break-even value against the product p_q * pi, the only way the two probabilities enter V* |
| `results/refit.csv` | verifier fit refitted by least squares on our own direct-verifier measurements of all five sets (`gasbench/results/many_verifier_gas.csv`, steady state) and its effect on the Ethereum AND cost |
| `results/budget.csv` | keys whose annual signing rate or lifetime count exceeds 2^20 or 2^24 (input: `data/bigquery/`, copied from hbs-workload v1.5 `main/results/bigquery/`) |

## Validation (`tests/`)

* PQ-only gas equals the hbs-workload cost model (`main/analysis/cost_model.py`) to the gas.
* PQ-only gas is within 2% of the measured receipts of hbs-workload `main/gasbench` for
  SLH-DSA-128s, -128f and both workload-aware sets.
* Bitcoin reference sizes: P2WPKH 109.5 vB, P2TR key path 111 vB (1 input, 1 output).
* Smart-account modes against `gasbench/` receipts: classical paths exact, account overhead on
  paired signatures within 1%, PQ and AND within 5%.

## Versions

| Version | Changes |
|---|---|
| v1.0 | Cost model, measurements, Bitcoin size check, transition and lattice analyses |
| v1.1 | `run_sensitivity.py`: Bitcoin weight rules, backlog scenarios, break-even against p_q * pi, signature-budget counts; results of v1.0 unchanged |
| v1.2 | Refit of the verifier constants on our own measurements (`results/refit.csv`); plain tick labels in `fig_breakeven.pdf`; other results unchanged |

## License

MIT
