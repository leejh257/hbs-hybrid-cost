"""Summarize the larger-sample run (results/many_*.csv) against the model.

For every set and path: number of steady-state transactions, mean receipt gas, standard
deviation, 95% confidence interval of the mean (t distribution), range, model gas and model
error with its 95% interval. Also reports the spread of the account overhead (PQ account
execution gas minus direct verifier execution gas for the same signature).

Usage (from the repository root):  python gasbench/tools/summarize_many.py
Writes gasbench/results/many_summary.csv.
"""
import pathlib
import sys

import pandas as pd
from scipy import stats

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gasbench" / "tools"))
sys.path.insert(0, str(ROOT))
from summarize import model_exec  # noqa: E402
from hybridcost import evm  # noqa: E402

RES = ROOT / "gasbench" / "results"


def main() -> None:
    a = pd.read_csv(RES / "many_account_gas.csv")
    v = pd.read_csv(RES / "many_verifier_gas.csv")
    st = a[a.nonce >= 1]
    rows = []
    for (s, p), g in st.groupby(["set", "path"]):
        n, mean, sd = len(g), g.gas_used.mean(), g.gas_used.std(ddof=1) if len(g) > 1 else 0.0
        half = stats.t.ppf(0.975, n - 1) * sd / n ** 0.5 if n > 1 else float("nan")
        model = evm.TX_BASE + evm.STD_PER_TOKEN * g.tokens.mean() + model_exec(s, p)
        rows.append({"set": s, "path": p, "n": n, "mean": mean, "sd": sd,
                     "ci95_low": mean - half, "ci95_high": mean + half,
                     "min": g.gas_used.min(), "max": g.gas_used.max(),
                     "sd_pct": 100 * sd / mean, "model": model,
                     "error_pct": 100 * (model / mean - 1),
                     "error_ci_low": 100 * (model / (mean + half) - 1),
                     "error_ci_high": 100 * (model / (mean - half) - 1)})
    out = pd.DataFrame(rows)
    out.to_csv(RES / "many_summary.csv", index=False, float_format="%.2f")
    print(out[["set", "path", "n", "mean", "sd_pct", "model", "error_pct", "error_ci_low",
               "error_ci_high"]].round(2).to_string(index=False))
    m = a[a.path == "PQ"].merge(v, on=["set", "nonce"], suffixes=("", "_v"))
    m["overhead"] = m.exec_gas - m.exec_gas_v
    m = m[m.nonce >= 1]
    print(m.groupby("set").overhead.agg(["count", "min", "max"]).to_string())


if __name__ == "__main__":
    main()
