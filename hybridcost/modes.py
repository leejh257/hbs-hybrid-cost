"""Hybrid composition modes and their per-transaction resource cost on each chain.

Modes (Section III of the manuscript):
  classical   today's spend: Bitcoin P2TR key path, EVM native EOA (the baseline)
  wrapped     classical signature inside the quantum-aware wrapper (P2MR single classical leaf,
              smart account validating ECDSA); the cost of the wrapper alone
  pq          post-quantum signature only
  and         both signatures over the same message, both verified (strict hybrid)
  or          either signature accepted; cost depends on the path the spender uses
  policy      AND for a fraction rho of transactions (high value, key changes), wrapped
              classical otherwise; expected cost is linear in rho
  dormant     classical in steady state, PQ key committed in advance and used only after an
              activation event (Bitcoin: two-leaf P2MR tree whose classical leaf is retired by a
              BIP-361-style sunset; EVM: on-chain commitment plus a migration transaction)
  staged      classical, then AND, then PQ (Virani); each phase costs as the matching mode

Units: Bitcoin vB, EVM gas. The rollups also report the authorization bytes posted to layer 1.
"""
from . import bitcoin as btc
from . import evm
from .schemes import ECDSA_EVM, SCHNORR_BTC, Scheme

SECURITY = {
    # mode: (secure if ECDSA alone is broken, secure if the PQ scheme alone is broken,
    #        resists stripping/downgrade, notes)
    "classical": (False, True, True, "baseline"),
    "wrapped": (False, True, True, "quantum-safe at rest only (key hidden until spend)"),
    "pq": (True, False, True, "no fallback if the PQ scheme fails"),
    "and": (True, True, True, "past ECDSA signatures stay public; forgery needs both"),
    "or": (False, False, False, "downgrade to the weaker path; needs a sunset to become safe"),
    "policy": (False, True, False, "protects only gated transactions"),
    "dormant": (False, True, True, "safe only if activation (sunset, freeze) happens in time"),
    "staged": (True, True, True, "security of the current phase"),
}


def bitcoin_rows(q: Scheme, c: Scheme = SCHNORR_BTC) -> list[dict]:
    base = btc.legacy_p2tr_keypath(c)
    rows = [
        ("classical", "key path", base),
        ("classical", "P2WPKH (reference)", btc.legacy_p2wpkh()),
        ("wrapped", "classical leaf", btc.spend_classical_only(c)),
        ("pq", "pq leaf", btc.spend_pq_only(q)),
        ("and", "and leaf", btc.spend_and(c, q)),
        ("or", "classical path", btc.spend_or(c, q, "classical")),
        ("or", "pq path", btc.spend_or(c, q, "pq")),
        ("dormant", "before sunset (classical leaf)", btc.spend_or(c, q, "classical")),
        ("dormant", "after sunset (pq leaf)", btc.spend_or(c, q, "pq")),
    ]
    return [{"chain": "bitcoin", "regime": "-", "mode": m, "path": p, "pq_set": q.name,
             "unit": "vB", "cost": v, "baseline": base, "floor_binds": False}
            for m, p, v in rows]


def evm_rows(q: Scheme, regime: str, chain: str = "ethereum", c: Scheme = ECDSA_EVM,
             pk_in_storage: bool = True) -> list[dict]:
    base = evm.native_eoa()
    acct = {
        ("wrapped", "account, ECDSA"): evm.account_classical(c),
        ("pq", "account, PQ"): evm.account_pq(q, pk_in_storage),
        ("and", "account, ECDSA and PQ"): evm.account_and(c, q, pk_in_storage),
        ("or", "classical path"): evm.account_classical(c),
        ("or", "pq path"): evm.account_pq(q, pk_in_storage),
    }
    rows = [{"mode": "classical", "path": "native EOA", "cost": base, "auth_bytes": c.sig,
             "floor_binds": False}]
    for (m, p), (b, e) in acct.items():
        rows.append({"mode": m, "path": p, "cost": evm.tx_gas(b, e, regime), "auth_bytes": b,
                     "floor_binds": evm.floor_binds(b, e, regime)})
    rows += [
        {"mode": "dormant", "path": "steady state (native EOA)", "cost": base,
         "auth_bytes": c.sig, "floor_binds": False},
        {"mode": "dormant", "path": "one-time commitment", "cost": evm.commit_tx(regime),
         "auth_bytes": 32 + c.sig, "floor_binds": evm.floor_binds(32, evm.SSTORE_NEW, regime)},
        {"mode": "dormant", "path": "one-time migration", "cost": evm.migrate_tx(q, regime),
         "auth_bytes": q.sig + q.pk + c.sig, "floor_binds": False},
    ]
    for r in rows:
        r.update({"chain": chain, "regime": regime, "pq_set": q.name, "unit": "gas",
                  "baseline": base})
    return rows


def policy_cost(wrapped: float, and_: float, rho: float) -> float:
    """Expected per-transaction cost when a fraction rho of transactions takes the AND path."""
    return (1 - rho) * wrapped + rho * and_
