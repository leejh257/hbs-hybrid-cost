"""Figures of the manuscript, generated from results/*.csv.

Usage (from the repository root):  python figures/make_figures.py
Writes figures/fig_floor.pdf, fig_backlog.pdf and fig_breakeven.pdf.
"""
import pathlib
import sys

import matplotlib
import matplotlib.ticker
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from hybridcost import transition as tr  # noqa: E402
from hybridcost.schemes import PQ_SETS  # noqa: E402

RES, OUT = ROOT / "results", ROOT / "figures"
SHORT = {"SLH-DSA-SHA2-128s": "128s", "SLH-DSA-SHA2-128f": "128f",
         "SLH-DSA-SHA2-128-24": "128-24", "WA-ordinary": "WA-ordinary", "WA-high": "WA-high"}
ORDER = ["SLH-DSA-SHA2-128-24", "WA-high", "WA-ordinary", "SLH-DSA-SHA2-128s",
         "SLH-DSA-SHA2-128f"]
COLORS = ["#2a6fdb", "#e07b39", "#3a9d5d", "#9b59b6", "#7f7f7f"]   # fixed categorical order

plt.rcParams.update({"font.size": 8, "axes.linewidth": 0.6, "axes.spines.top": False,
                     "axes.spines.right": False, "legend.frameon": False,
                     "pdf.fonttype": 42, "lines.linewidth": 1.4})


def fig_floor() -> None:
    """Ethereum AND gas per parameter set under the three calldata floor regimes (128f, whose
    floor never binds, is left out to keep a linear axis)."""
    sets = ORDER[:-1]
    u = pd.read_csv(RES / "units.csv")
    s = u[(u.chain == "ethereum") & (u["mode"] == "and")]
    regimes = [("pectra", "EIP-7623 (40 gas/B)"), ("glamsterdam", "EIP-7976 (64 gas/B)"),
               ("eip8311", "EIP-8311 draft (96 gas/B)")]
    fig, ax = plt.subplots(figsize=(3.4, 2.2))
    width = 0.26
    for j, (rg, label) in enumerate(regimes):
        vals = [s[(s.regime == rg) & (s.pq_set == q)]["cost"].iloc[0] / 1e3 for q in sets]
        binds = [bool(s[(s.regime == rg) & (s.pq_set == q)]["floor_binds"].iloc[0])
                 for q in sets]
        xs = [i + (j - 1) * width for i in range(len(sets))]
        bars = ax.bar(xs, vals, width * 0.92, color=COLORS[j], label=label)
        for b, f in zip(bars, binds):
            if f:
                b.set_hatch("////")
                b.set_edgecolor("white")
                b.set_linewidth(0)
    ax.set_xticks(range(len(sets)), [SHORT[q] for q in sets])
    ax.set_ylabel("AND transaction gas (thousands)")
    ax.bar([0], [0], color="white", edgecolor="#555555", hatch="////", lw=0.4,
           label="calldata floor binds")
    ax.legend(loc="upper left", fontsize=6.2)
    fig.tight_layout()
    fig.savefig(OUT / "fig_floor.pdf")


def fig_backlog() -> None:
    """Years to process one transaction per account: PQ-signed first transactions of dormant
    accounts after activation (lines) against classical moves before an attack (dotted)."""
    c = pd.read_csv(RES / "backlog.csv")
    c = c[c.share == 1.0]
    series = [("bitcoin", "UTXOs", "Bitcoin, 164M UTXOs"),
              ("bitcoin", "addresses with balance", "Bitcoin, 58.5M addresses"),
              ("ethereum", "addresses with balance", "Ethereum, 200M addresses")]
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    for k, (ch, pop, label) in enumerate(series):
        s = c[(c.chain == ch) & (c.population == pop)].copy()
        cl = s[s.set == "classical move"].years.iloc[0]
        s = s[s.set != "classical move"]
        s["size"] = s.set.map({q.name: q.sig for q in PQ_SETS})
        s = s.sort_values("size")
        ax.plot(s["size"] / 1e3, s.years, marker="o", ms=3.5, color=COLORS[k], label=label)
        ax.axhline(cl, color=COLORS[k], lw=0.8, ls=":")
        if k == 0:
            for _, r in s.iterrows():
                ax.annotate(SHORT[r.set], (r["size"] / 1e3, r.years), fontsize=6,
                            xytext=(4, -9), textcoords="offset points")
    ax.text(17.3, 0.45, "dotted: classical moves before an attack", fontsize=6, ha="right",
            color="#444444")
    ax.set_xlabel("SLH-DSA signature size (kB)")
    ax.set_ylabel("Years at full block space")
    ax.legend(loc="upper left", fontsize=6.5)
    fig.tight_layout()
    fig.savefig(OUT / "fig_backlog.pdf")


def fig_breakeven() -> None:
    """Break-even account value against the probability that an attack precedes activation."""
    b = pd.read_csv(RES / "breakeven.csv")
    sel = b[(b.tx_rate == "median") & (b.t_activation == 5) & (b.p_crqc == 0.5)]
    fig, axes = plt.subplots(1, 2, figsize=(3.4, 2.0))
    for ax, (ch, unit) in zip(axes, [("bitcoin", "BTC"), ("ethereum", "ETH")]):
        for k, q in enumerate(["SLH-DSA-SHA2-128-24", "SLH-DSA-SHA2-128s"]):
            s = sel[(sel.chain == ch) & (sel.pq_set == q)].sort_values("surprise")
            ax.plot(s.surprise, s.breakeven_p90, marker="o", ms=3, color=COLORS[3 * k],
                    label=SHORT[q])
        ax.set_title("Bitcoin" if ch == "bitcoin" else "Ethereum", fontsize=8)
        ax.set_xlabel(r"$\pi$")
        ax.set_xticks([0.1, 0.2, 0.3])
        ax.set_ylabel(f"Break-even value ({unit})")
        ax.set_yscale("log")
        # plain-number ticks; minor ticks stay unlabeled
        ticks = [0.003, 0.01, 0.03] if ch == "bitcoin" else [0.03, 0.1, 0.3, 1]
        ax.yaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
        ax.set_yticks(ticks)
        ax.set_yticklabels([f"{t:g}" for t in ticks])
    axes[0].legend(fontsize=6.5, loc="upper right")
    fig.tight_layout()
    fig.savefig(OUT / "fig_breakeven.pdf")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    fig_floor()
    fig_backlog()
    fig_breakeven()
    print("figures written to", OUT)
