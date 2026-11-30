"""Price Falcon-512 and ML-DSA-44 with the same model as SLH-DSA (results/lattice.csv)."""
import csv
import pathlib

from hybridcost import bitcoin as btc, evm
from hybridcost.lattice import LATTICE, btc_and, btc_pq, evm_and, evm_pq
from hybridcost.schemes import SCHNORR_BTC

OUT = pathlib.Path(__file__).parent / "results" / "lattice.csv"

rows = []
for q in LATTICE:
    for mode, f in (("pq", btc_pq), ("and", btc_and)):
        v = f(q)
        rows.append({"scheme": q.name, "chain": "bitcoin", "impl": "-", "regime": "-",
                     "mode": mode, "cost": v, "premium": v / 111.0})
    for impl in q.verify:
        for regime in evm.FLOOR_PER_TOKEN:
            for mode, f in (("pq", evm_pq), ("and", evm_and)):
                b, e = f(q, impl)
                g = evm.tx_gas(b, e, regime)
                rows.append({"scheme": q.name, "chain": "ethereum", "impl": impl,
                             "regime": regime, "mode": mode, "cost": g,
                             "premium": g / evm.TX_BASE,
                             "floor_binds": int(evm.floor_binds(b, e, regime))})
with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["scheme", "chain", "impl", "regime", "mode", "cost",
                                      "premium", "floor_binds"])
    w.writeheader()
    w.writerows(rows)
for r in rows:
    if r["regime"] in ("-", "pectra"):
        print(r["scheme"], r["chain"], r["impl"], r["mode"], round(r["cost"], 2), round(r["premium"], 2))
