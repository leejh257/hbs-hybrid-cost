"""Summarize the receipts: mean steady-state gas per set and path, next to the model.

Usage (from the repository root):  python gasbench/tools/summarize.py
Writes gasbench/results/summary.csv.
"""
import pathlib
import sys

import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from hybridcost import evm  # noqa: E402
from hybridcost.schemes import ECDSA_EVM, PQ_SETS  # noqa: E402

RES = ROOT / "gasbench" / "results"
SETS = {q.name: q for q in PQ_SETS}


def model_exec(name: str, path: str) -> float:
    q = SETS[name]
    return {"ECDSA": lambda: evm.account_classical(ECDSA_EVM)[1],
            "OR-classical": lambda: evm.account_classical(ECDSA_EVM, True)[1],
            "PQ": lambda: evm.account_pq(q)[1],
            "OR-pq": lambda: evm.account_pq(q, True)[1],
            "AND": lambda: evm.account_and(ECDSA_EVM, q)[1]}[path]()


def main() -> None:
    a = pd.read_csv(RES / "account_gas.csv")
    s = (a[a.nonce >= 1].groupby(["set", "path", "source"])
         .agg(n=("gas_used", "size"), gas_used=("gas_used", "mean"),
              gas_min=("gas_used", "min"), gas_max=("gas_used", "max"),
              tokens=("tokens", "mean"), calldata_bytes=("calldata_bytes", "mean"),
              exec_gas=("exec_gas", "mean"))
         .reset_index())
    s["model_gas"] = [evm.TX_BASE + evm.STD_PER_TOKEN * t + model_exec(n, p)
                      for n, p, t in zip(s.set, s.path, s.tokens)]
    s["model_error_pct"] = 100 * (s.model_gas / s.gas_used - 1)
    s.to_csv(RES / "summary.csv", index=False, float_format="%.1f")
    print(s[["set", "path", "source", "n", "gas_used", "model_gas", "model_error_pct"]]
          .round(1).to_string(index=False))


if __name__ == "__main__":
    main()
