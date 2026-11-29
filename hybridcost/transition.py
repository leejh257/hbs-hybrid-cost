"""Economics of the migration period: pay the post-quantum cost now (AND) or later (dormant)?

Two strategies for one account, from today (t = 0) until an activation event at t = T_a (a
BIP-361-style sunset or an EIP-8425-style freeze), after which both pay the PQ cost:

  AND-now   every transaction uses the AND composition from today; no emergency step.
  dormant   transactions stay classical (Bitcoin: classical leaf of a {classical, pq} P2MR tree;
            EVM: native EOA plus a one-time commitment); at activation the account migrates with
            one PQ-signed transaction.

Fee difference until activation (undiscounted, per account):
    dF = n * T_a * (C_and - C_dormant) - C_migration
with n transactions per year. One-time set-up costs common to both strategies (moving funds into
the new output type, registering a key or delegating the account) cancel and are left out.

Risk of the dormant strategy. If activation is triggered by a warning that comes W years before
a cryptographically relevant quantum computer, and all exposed accounts must migrate through
block space shared at fraction s, the migration lasts D = N * u / (s * capacity) years (N
accounts, u units per migration). With a fraction pi of surprise scenarios (no usable warning),
and a random position in the migration queue, the chance that an account is still exposed when
the attack starts is
    P_fail = pi + (1 - pi) * max(0, 1 - W / D).
AND-now is not exposed (forgery needs both signatures). With p_q the probability that a CRQC
appears before activation, the break-even account value at which AND-now pays for itself is
    V* = dF / (p_q * P_fail)       (native currency; infinite when the risk is zero)
Fees are taken at normal price levels; the fee spike of a mass migration is not modelled, which
favours the dormant strategy.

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


@dataclass(frozen=True)
class AccountCosts:
    and_tx: float          # per transaction, AND-now
    dormant_tx: float      # per transaction, dormant before activation
    migration: float       # one-time, dormant at activation
    migration_unit: float  # block-space units one migration consumes (for capacity)


def account_costs(chain: str, q: Scheme, regime: str = "pectra") -> AccountCosts:
    if chain == "bitcoin":
        c = SCHNORR_BTC
        return AccountCosts(btc.spend_and(c, q), btc.spend_or(c, q, "classical"),
                            btc.spend_or(c, q, "pq"), btc.migration_input_vbytes(c, q))
    c = ECDSA_EVM
    b, e = evm.account_and(c, q)
    mig = evm.migrate_tx(q, regime)
    return AccountCosts(evm.tx_gas(b, e, regime), evm.native_eoa(), mig, mig)


def migration_years(chain: str, n_accounts: float, unit: float, share: float) -> float:
    return n_accounts * unit / (share * CAPACITY_PER_YEAR[chain])


def fee_difference(ac: AccountCosts, n_per_year: float, t_activation: float) -> float:
    """Units (vB or gas) that AND-now spends beyond dormant until activation."""
    return n_per_year * t_activation * (ac.and_tx - ac.dormant_tx) - ac.migration


def p_fail(warning: float, duration: float, surprise: float) -> float:
    exposed = max(0.0, 1.0 - warning / duration) if duration > 0 else 0.0
    return surprise + (1 - surprise) * exposed


def breakeven_value(fee_diff_native: float, pf: float, p_crqc: float = 1.0) -> float:
    """Account value at which the expected loss of dormant equals the extra fees of AND-now.
    p_crqc is the probability that a CRQC appears before the activation date; with p_crqc = 1
    the value is conditional on its arrival."""
    if fee_diff_native <= 0:
        return 0.0
    risk = p_crqc * pf
    return float("inf") if risk == 0 else fee_diff_native / risk
