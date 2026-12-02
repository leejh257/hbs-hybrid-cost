"""Sensitivity analyses added in v1.1.

Usage:  python run_sensitivity.py
Output (results/):
  btc_weight.csv          Bitcoin AND cost and backlog under alternative weight rules for the
                          post-quantum signature (witness discount, no discount, validation charge)
  backlog_scenarios.csv   post-activation backlog for conservative, moderate and optimistic
                          populations and two block-space shares
  breakeven_product.csv   break-even account value against the product p_q * pi, which is the
                          only way the two probabilities enter V*
  budget.csv              keys whose signing rate or lifetime count exceeds 2^20 or 2^24
                          (hbs-workload v1.5, results/bigquery)
  refit.csv               verifier gas fit refitted on our own direct-verifier measurements of
                          all five sets (gasbench/results/many_verifier_gas.csv) and its effect
                          on the Ethereum AND cost under the three calldata rules
"""
import pathlib

import pandas as pd

from hybridcost import bitcoin as btc
from hybridcost import transition as tr
from hybridcost.schemes import PQ_SETS, SCHNORR_BTC

OUT = pathlib.Path(__file__).resolve().parent / "results"

# (label, weight per post-quantum signature byte, extra weight per SHA-256 compression)
WEIGHT_RULES = [("witness discount (baseline)", 1.0, 0.0),
                ("validation charge 1 WU/compression", 1.0, 1.0),
                ("no discount", 4.0, 0.0),
                ("no discount + validation charge", 4.0, 1.0)]

# Populations of accounts that need a first post-quantum transaction after activation.
# conservative: every UTXO is spent through its own PQ input.
# moderate:     one PQ input per address with a balance (holders consolidate with classical
#               signatures before activation, or dust outputs are abandoned).
# optimistic:   half of those addresses transact (the rest hold lost or inactive coins).
# Ethereum accounts are addresses, so only the participation rate varies there.
SCENARIOS = {
    "bitcoin": [("conservative", 163_986_105), ("moderate", 58_510_000),
                ("optimistic", 29_255_000)],
    "ethereum": [("conservative", 200_000_000), ("optimistic", 100_000_000)],
}
SHARES = [1.0, 0.25]
PRODUCTS = [0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5]

BIGQUERY = pathlib.Path(__file__).resolve().parent / "data" / "bigquery"


def btc_weight() -> pd.DataFrame:
    base = btc.legacy_p2tr_keypath(SCHNORR_BTC)
    rows = []
    for (label, wb, wc) in WEIGHT_RULES:
        for q in PQ_SETS:
            and_vb = btc.spend_and_weighted(SCHNORR_BTC, q, wb, wc)
            unit = btc.migration_input_weighted(SCHNORR_BTC, q, wb, wc)
            rows.append({"rule": label, "pq_wu_per_byte": wb, "wu_per_compression": wc,
                         "set": q.name, "and_vbytes": and_vb, "and_multiple": and_vb / base,
                         "backlog_years_utxos": tr.backlog_years(
                             "bitcoin", tr.POPULATIONS[("bitcoin", "UTXOs")], unit, 1.0)})
    return pd.DataFrame(rows)


def backlog_scenarios() -> pd.DataFrame:
    rows = []
    for chain, scen in SCENARIOS.items():
        units = {"classical move": tr.CLASSICAL_MOVE[chain]}
        units.update({q.name: tr.account_costs(chain, q).backlog_unit for q in PQ_SETS})
        for (label, n) in scen:
            for s in SHARES:
                for name, u in units.items():
                    rows.append({"chain": chain, "scenario": label, "accounts": n, "share": s,
                                 "set": name, "years": tr.backlog_years(chain, n, u, s)})
    return pd.DataFrame(rows)


def breakeven_product() -> pd.DataFrame:
    fees = pd.read_csv(OUT / "transition_fees.csv")
    rows = []
    for _, r in fees[fees.t_activation == 5].iterrows():
        for p in PRODUCTS:
            rows.append({"chain": r.chain, "pq_set": r.pq_set, "tx_rate": r.tx_rate,
                         "t_activation": 5, "p_q_times_pi": p,
                         "breakeven_p50": tr.breakeven_value(r.native_p50, p),
                         "breakeven_p90": tr.breakeven_value(r.native_p90, p)})
    return pd.DataFrame(rows)


def budget() -> pd.DataFrame:
    rows = []
    for f, chain in (("10_eth_eoa.csv", "ethereum"), ("40_utxo.csv", "bitcoin")):
        d = pd.read_csv(BIGQUERY / f)
        active = int(d[(d.metric == "annual_rate") & (d.stat == "hist")]["keys"].sum())
        for metric in ("annual_rate", "lifetime"):
            for e in (20, 24):
                sel = d[(d.metric == metric) & (d.stat == "over") & (d.bin_lo == e)]
                if len(sel):
                    rows.append({"chain": chain, "metric": metric, "exponent": e,
                                 "keys_over": int(sel["keys"].iloc[0]), "active_keys": active})
    return pd.DataFrame(rows)


def refit() -> tuple[pd.DataFrame, tuple[float, float, float]]:
    import numpy as np
    from hybridcost import evm
    from hybridcost.schemes import ECDSA_EVM
    v = pd.read_csv(pathlib.Path(__file__).resolve().parent / "gasbench" / "results"
                    / "many_verifier_gas.csv")
    # steady state as in the account measurements: the first transaction of each run is excluded
    mean = v[(v.status == 1) & (v.nonce > 0)].groupby("set").exec_gas.mean()
    x = np.array([[1.0, q.sv, q.chains] for q in PQ_SETS])
    y = np.array([mean[q.name] for q in PQ_SETS])
    coef = tuple(float(c) for c in np.linalg.lstsq(x, y, rcond=None)[0])
    published = evm.SHA256_FIT
    rows = []
    for fit_name, fit in (("published", published), ("refit", coef)):
        evm.SHA256_FIT = fit
        for q in PQ_SETS:
            row = {"fit": fit_name, "set": q.name, "verifier_measured": mean[q.name],
                   "verifier_model": fit[0] + fit[1] * q.sv + fit[2] * q.chains}
            for reg in ("pectra", "glamsterdam", "eip8311"):
                row[f"and_{reg}"] = evm.tx_gas(*evm.account_and(ECDSA_EVM, q), reg)
            rows.append(row)
    evm.SHA256_FIT = published
    d = pd.DataFrame(rows)
    d["verifier_error_pct"] = 100 * (d.verifier_model / d.verifier_measured - 1)
    return d, coef


def main() -> None:
    w = btc_weight()
    w.to_csv(OUT / "btc_weight.csv", index=False, float_format="%.4f")
    s = backlog_scenarios()
    s.to_csv(OUT / "backlog_scenarios.csv", index=False, float_format="%.4f")
    b = breakeven_product()
    b.to_csv(OUT / "breakeven_product.csv", index=False, float_format="%.6g")
    k = budget()
    k.to_csv(OUT / "budget.csv", index=False)
    r, coef = refit()
    r.to_csv(OUT / "refit.csv", index=False, float_format="%.2f")
    print("refit G0, g, gamma:", [round(c, 1) for c in coef])
    print(r.round(2).to_string())
    pd.set_option("display.width", 220)
    print(w.pivot_table(index="rule", columns="set", values="and_multiple", sort=False).round(2))
    print(w.pivot_table(index="rule", columns="set", values="backlog_years_utxos",
                        sort=False).round(2))
    print(s.pivot_table(index=["chain", "scenario", "share"], columns="set", values="years",
                        sort=False).round(2))
    sel = b[(b.tx_rate == "median")]
    print(sel.pivot_table(index=["chain", "pq_set"], columns="p_q_times_pi",
                          values="breakeven_p90").round(4))
    print(k)


if __name__ == "__main__":
    main()
