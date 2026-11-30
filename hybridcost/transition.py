"""Economics of the migration period: pay the post-quantum cost now (AND) or later (dormant)?

Two strategies for one account, from today (t = 0) until an activation event at t = T_a (a
BIP-361-style sunset or an EIP-8425-style freeze), after which both pay the PQ cost:

  AND-now   every transaction uses the AND composition from today.
  dormant   transactions stay classical (Bitcoin: classical leaf of a {classical, pq} P2MR tree;
            EVM: native EOA plus a one-time commitment). At activation a consensus rule disables
            the classical path, which protects the account at once; its first transaction after
            activation carries a PQ signature (Bitcoin: a spend through the PQ leaf; EVM: a
            migration transaction that opens the commitment).

Fee difference until activation (undiscounted, per account):
    dF = n * T_a * (C_and - C_dormant) - C_first
with n transactions per year and C_first the first post-activation transaction. One-time set-up
costs common to both strategies (moving funds into the new output type, registering a key or
delegating the account) cancel and are left out.

Risk. Because activation protects dormant accounts immediately, the dormant strategy loses only
if a CRQC is used against its classical path before activation. With p_q the probability that a
CRQC appears before T_a and pi the probability that, given one, the attack precedes activation
(no usable warning), the break-even account value at which AND-now pays for itself is
    V* = dF / (p_q * pi)       (native currency; infinite when the risk is zero)

Backlog. Dormant accounts do not need a transaction to be safe, but each needs one PQ-signed
transaction before it can move its funds again. If all N of them want to transact, the chain
needs D = N * u / (s * K) years (u block-space units per transaction, share s of capacity K) to
clear the backlog. For comparison, moving every legacy output to a quantum-safe output before an
attack uses classical signatures and takes a fraction of that time (cf. the 76-day lower bound
of Pont et al. for Bitcoin).

Populations (2026): Bitcoin 163,986,105 UTXOs on 4 Nov 2026 (txoutset.info, via CoinPaprika);
58.51 million addresses with a balance (Santiment, Mar 2026); Ethereum more than 200 million
addresses with a balance (Santiment, Jul 2026). Capacity: Bitcoin 1,000,000 vB per 600 s block;
Ethereum 60,000,000 gas per 12 s block (mainnet limit since Nov 2025).
"""
from dataclasses import dataclass

from . import bitcoin as btc
from . import evm
from .schemes import ECDSA_EVM, SCHNORR_BTC, Scheme

SECONDS_PER_YEAR = 365.25 * 24 * 3600

CAPACITY_PER_YEAR = {
    "bitcoin": 1_000_000 * SECONDS_PER_YEAR / 600,      # vB
    "ethereum": 60_000_000 * SECONDS_PER_YEAR / 12,     # gas
}

POPULATIONS = {
    ("bitcoin", "addresses with balance"): 58_510_000,
    ("bitcoin", "UTXOs"): 163_986_105,
    ("ethereum", "addresses with balance"): 200_000_000,
}

# Moving one legacy output or account before an attack, with a classical signature:
# Bitcoin, one P2WPKH input (41 non-witness bytes and its witness); Ethereum, one transfer.
CLASSICAL_MOVE = {
    "bitcoin": btc.INPUT + btc.witness_bytes([btc.ECDSA_DER_SIG, 33]) / btc.WU_PER_VB,
    "ethereum": evm.TX_BASE,
}


@dataclass(frozen=True)
class AccountCosts:
    and_tx: float          # per transaction, AND-now
    dormant_tx: float      # per transaction, dormant before activation
    first_pq: float        # first transaction after activation, dormant
    backlog_unit: float    # block-space units that first transaction consumes (for the backlog)


def account_costs(chain: str, q: Scheme, regime: str = "pectra") -> AccountCosts:
    if chain == "bitcoin":
        c = SCHNORR_BTC
        return AccountCosts(btc.spend_and(c, q), btc.spend_or(c, q, "classical"),
                            btc.spend_or(c, q, "pq"), btc.migration_input_vbytes(c, q))
    c = ECDSA_EVM
    b, e = evm.account_and(c, q)
    mig = evm.migrate_tx(q, regime)
    return AccountCosts(evm.tx_gas(b, e, regime), evm.native_eoa(), mig, mig)


def backlog_years(chain: str, n_accounts: float, unit: float, share: float) -> float:
    return n_accounts * unit / (share * CAPACITY_PER_YEAR[chain])


def fee_difference(ac: AccountCosts, n_per_year: float, t_activation: float) -> float:
    """Units (vB or gas) that AND-now spends beyond dormant until activation."""
    return n_per_year * t_activation * (ac.and_tx - ac.dormant_tx) - ac.first_pq


def breakeven_value(fee_diff_native: float, surprise: float, p_crqc: float = 1.0) -> float:
    """Account value at which the expected loss of dormant equals the extra fees of AND-now."""
    if fee_diff_native <= 0:
        return 0.0
    risk = p_crqc * surprise
    return float("inf") if risk == 0 else fee_diff_native / risk
