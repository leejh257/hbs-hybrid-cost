"""Compute the per-transaction cost of every composition mode, chain and parameter set.

Usage:  python run.py
Output (results/):
  units.csv     resource units (vB or gas), premium over the classical baseline, floor status
  fees.csv      fees at the p10, p50 and p90 price levels, and the fee premium
  policy.csv    expected cost of the policy-gated mode for several gating fractions
  security.csv  security properties of each mode
"""
import pathlib

import pandas as pd

from hybridcost import evm, modes
from hybridcost.fees import FEE_UNIT, fee, load_prices
from hybridcost.schemes import PQ_SETS

OUT = pathlib.Path(__file__).resolve().parent / "results"
RHOS = [0.01, 0.05, 0.2, 0.5]


def unit_rows() -> pd.DataFrame:
    rows = []
    for q in PQ_SETS:
        rows += modes.bitcoin_rows(q)
        for regime in evm.FLOOR_PER_TOKEN:
            rows += modes.evm_rows(q, regime, "ethereum")
        for chain in ("polygon", "optimism", "arbitrum"):
            rows += modes.evm_rows(q, "pectra", chain)
    df = pd.DataFrame(rows)
    df["auth_bytes"] = df["auth_bytes"].fillna(0).astype(int)
    df["extra"] = df["cost"] - df["baseline"]
    df["premium"] = df["cost"] / df["baseline"]
    cols = ["chain", "regime", "pq_set", "mode", "path", "unit", "cost", "baseline", "extra",
            "premium", "auth_bytes", "floor_binds"]
    return df[cols]


def fee_rows(u: pd.DataFrame) -> pd.DataFrame:
    l1, l2 = load_prices()
    out = []
    for q in ("p10", "p50", "p90"):
        f = u.apply(lambda r: fee(r.to_dict(), l1, l2, q), axis=1)
        b = u.apply(lambda r: fee({**r.to_dict(), "cost": r["baseline"],
                                   "auth_bytes": 65 if r["chain"] != "bitcoin" else 0},
                                  l1, l2, q), axis=1)
        d = u[["chain", "regime", "pq_set", "mode", "path"]].copy()
        d["price_quantile"], d["fee"], d["baseline_fee"] = q, f, b
        d["fee_unit"] = d["chain"].map(FEE_UNIT)
        d["fee_premium"] = f / b
        out.append(d)
    return pd.concat(out, ignore_index=True)


def policy_rows(u: pd.DataFrame) -> pd.DataFrame:
    rows = []
    key = ["chain", "regime", "pq_set"]
    for k, g in u.groupby(key):
        wrapped = g[g["mode"] == "wrapped"]["cost"].iloc[0]
        and_ = g[g["mode"] == "and"]["cost"].iloc[0]
        base = g["baseline"].iloc[0]
        for rho in RHOS:
            c = modes.policy_cost(wrapped, and_, rho)
            rows.append({**dict(zip(key, k)), "rho": rho, "cost": c, "premium": c / base})
    return pd.DataFrame(rows)


def security_rows() -> pd.DataFrame:
    return pd.DataFrame(
        [{"mode": m, "secure_if_classical_broken": a, "secure_if_pq_broken": b,
          "resists_stripping": s, "note": n} for m, (a, b, s, n) in modes.SECURITY.items()])


def main() -> None:
    OUT.mkdir(exist_ok=True)
    u = unit_rows()
    u.to_csv(OUT / "units.csv", index=False, float_format="%.4f")
    fee_rows(u).to_csv(OUT / "fees.csv", index=False, float_format="%.6g")
    policy_rows(u).to_csv(OUT / "policy.csv", index=False, float_format="%.4f")
    security_rows().to_csv(OUT / "security.csv", index=False)

    pd.set_option("display.width", 200)
    view = u[(u.regime.isin(["-", "pectra"])) & (u.chain.isin(["bitcoin", "ethereum"]))
             & (u.pq_set.isin(["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128-24"]))]
    print(view[["chain", "pq_set", "mode", "path", "cost", "premium"]].to_string(index=False))


if __name__ == "__main__":
    main()
