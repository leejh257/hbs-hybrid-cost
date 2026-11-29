"""Turn resource units into fees with the price windows of hbs-workload.

data/50_prices.csv  Bitcoin fee rate (sat/vB) and Ethereum base, priority and blob base fees
data/51_l2_prices.csv  gas prices on Optimism, Arbitrum and Polygon PoS
(quantiles p10, p50, p90 over the observation window of hbs-workload release v1.5)

Fees are in native units: sat (Bitcoin), gwei of ETH (Ethereum, OP Mainnet, Arbitrum One) and
gwei of POL (Polygon PoS). Rollup fees add the layer-1 data fee of the authorization bytes.
"""
import pathlib

import pandas as pd

DATA = pathlib.Path(__file__).resolve().parents[1] / "data"

# OP Mainnet L1 data fee (Fjord/Jovian formula), as in hbs-workload cost_model.py
OP_BASEFEE_SCALAR = 5227e-6
OP_BLOB_SCALAR = 1_014_213e-6
OP_FASTLZ_COEF = 0.8365          # estimated size per incompressible byte


def load_prices() -> tuple[pd.DataFrame, pd.DataFrame]:
    return pd.read_csv(DATA / "50_prices.csv"), pd.read_csv(DATA / "51_l2_prices.csv")


def _p(df: pd.DataFrame, chain: str, item: str, q: str) -> float:
    row = df[(df.chain == chain) & (df["item"] == item)]
    return float(row[q].iloc[0])


def fee(row: dict, l1: pd.DataFrame, l2: pd.DataFrame, q: str = "p50") -> float:
    """Fee of one transaction described by a units row (see modes.py)."""
    chain, cost = row["chain"], row["cost"]
    if chain == "bitcoin":
        return cost * _p(l1, "bitcoin", "feerate", q)
    base = _p(l1, "ethereum", "base_fee", q)
    if chain == "ethereum":
        return cost * (base + _p(l1, "ethereum", "priority_fee", q)) / 1e9
    if chain == "polygon":
        return cost * _p(l2, "polygon", "gas_price", q) / 1e9
    blob = _p(l1, "ethereum", "blob_base_fee", q)
    nbytes = row["auth_bytes"]
    if chain == "optimism":
        l1_fee = nbytes * OP_FASTLZ_COEF * (OP_BASEFEE_SCALAR * 16 * base + OP_BLOB_SCALAR * blob)
        return (cost * _p(l2, "optimism", "gas_price", q) + l1_fee) / 1e9
    if chain == "arbitrum":
        l1_fee = nbytes * 16 * (blob / 16)
        return (cost * _p(l2, "arbitrum", "gas_price", q) + l1_fee) / 1e9
    raise ValueError(chain)


FEE_UNIT = {"bitcoin": "sat", "ethereum": "gwei ETH", "optimism": "gwei ETH",
            "arbitrum": "gwei ETH", "polygon": "gwei POL"}
