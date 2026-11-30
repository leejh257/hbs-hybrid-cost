"""Migration-period economics: post-activation backlog and break-even account value.

Usage:  python run_transition.py
Output (results/):
  backlog.csv          years to process one transaction per account: classical moves before an
                       attack, and the first PQ-signed transaction of every dormant account
  transition_fees.csv  per-account fee difference AND-now minus dormant until activation
  breakeven.csv        account value above which AND-now is cheaper than the expected loss
"""
import itertools
import pathlib

import pandas as pd

from hybridcost import transition as tr
from hybridcost.fees import load_prices
from hybridcost.schemes import PQ_SETS

OUT = pathlib.Path(__file__).resolve().parent / "results"

# Signatures per key per year, quantiles of active keys (hbs-workload v1.5,
# results/bigquery/40_utxo.csv and 10_eth_eoa.csv, metric annual_rate)
TX_RATE = {"bitcoin": {"median": 2, "p90": 4, "p99": 52},
           "ethereum": {"median": 2, "p90": 14, "p99": 198}}
T_ACTIVATION = [3, 5, 10]          # years until sunset or freeze
SURPRISE = [0.05, 0.1, 0.2, 0.3]   # probability that an attack precedes activation
P_CRQC = [0.1, 0.5, 1.0]           # probability of a CRQC before activation
SHARE = [0.25, 0.5, 1.0]           # block-space share available to the backlog


def native_per_unit(chain: str, q: str) -> float:
    """BTC per vB or ETH per gas at a price quantile."""
    l1, _ = load_prices()
    get = lambda c, i: float(l1[(l1.chain == c) & (l1["item"] == i)][q].iloc[0])
    if chain == "bitcoin":
        return get("bitcoin", "feerate") / 1e8
    return (get("ethereum", "base_fee") + get("ethereum", "priority_fee")) / 1e18


def main() -> None:
    OUT.mkdir(exist_ok=True)
    rows, fees, be = [], [], []
    price = {(ch, q): native_per_unit(ch, q) for ch in TX_RATE for q in ("p50", "p90")}
    for chain in TX_RATE:
        pops = {k[1]: v for k, v in tr.POPULATIONS.items() if k[0] == chain}
        units = {"classical move": tr.CLASSICAL_MOVE[chain]}
        units.update({q.name: tr.account_costs(chain, q).backlog_unit for q in PQ_SETS})
        for (name, u), (label, n), s in itertools.product(units.items(), pops.items(), SHARE):
            rows.append({"chain": chain, "set": name, "population": label, "accounts": n,
                         "share": s, "unit": u, "years": tr.backlog_years(chain, n, u, s)})
    for qset in PQ_SETS:
        for chain in TX_RATE:
            ac = tr.account_costs(chain, qset)
            for (rlabel, n_tx), ta in itertools.product(TX_RATE[chain].items(), T_ACTIVATION):
                du = tr.fee_difference(ac, n_tx, ta)
                row = {"chain": chain, "pq_set": qset.name, "tx_rate": rlabel,
                       "tx_per_year": n_tx, "t_activation": ta, "units": du,
                       "and_tx": ac.and_tx, "dormant_tx": ac.dormant_tx,
                       "first_pq": ac.first_pq}
                for q in ("p50", "p90"):
                    row[f"native_{q}"] = du * price[(chain, q)]
                fees.append(row)
                for pi, pq in itertools.product(SURPRISE, P_CRQC):
                    be.append({"chain": chain, "pq_set": qset.name, "tx_rate": rlabel,
                               "t_activation": ta, "surprise": pi, "p_crqc": pq,
                               "breakeven_p50": tr.breakeven_value(row["native_p50"], pi, pq),
                               "breakeven_p90": tr.breakeven_value(row["native_p90"], pi, pq)})
    c = pd.DataFrame(rows)
    c.to_csv(OUT / "backlog.csv", index=False, float_format="%.4f")
    pd.DataFrame(fees).to_csv(OUT / "transition_fees.csv", index=False, float_format="%.6g")
    b = pd.DataFrame(be)
    b.to_csv(OUT / "breakeven.csv", index=False, float_format="%.6g")

    pd.set_option("display.width", 200)
    print(c[c.share == 1.0].pivot_table(index=["chain", "population"], columns="set",
                                        values="years").round(3).to_string())
    sel = b[(b.tx_rate == "median") & (b.t_activation == 5) & (b.surprise == 0.1)
            & (b.p_crqc == 0.5)]
    print(sel.pivot_table(index="chain", columns="pq_set", values="breakeven_p90").to_string())


if __name__ == "__main__":
    main()
