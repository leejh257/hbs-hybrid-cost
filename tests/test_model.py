"""Consistency checks against hbs-workload (release v1.5) and known transaction sizes.

Run:  python -m pytest -q
"""
import pytest

from hybridcost import bitcoin as btc
from hybridcost import evm
from hybridcost.schemes import (ECDSA_EVM, SCHNORR_BTC, SLH_128F, SLH_128S, SLH_128_24,
                                WA_HIGH, WA_ORDINARY)

# hbs-workload main/analysis/cost_model.py: gas above the 21,000 base, pk in calldata, Pectra
HBS_WORKLOAD_ETH_GAS = {SLH_128S: 977_787, SLH_128F: 2_692_825}

# hbs-workload main/gasbench/results/onchain_summary.csv: mean receipt gasUsed (SHA-256 verifier)
MEASURED = {SLH_128S: 1_000_240.0, SLH_128F: 2_714_189.8,
            WA_ORDINARY: 387_461.5, WA_HIGH: 319_503.2}


@pytest.mark.parametrize("q", list(HBS_WORKLOAD_ETH_GAS))
def test_pq_gas_matches_hbs_workload(q):
    b, e = evm.verifier_direct(q)
    assert round(evm.tx_gas(b, e, "pectra") - evm.TX_BASE) == pytest.approx(
        HBS_WORKLOAD_ETH_GAS[q], abs=1)


@pytest.mark.parametrize("q", list(MEASURED))
def test_pq_gas_close_to_measured_receipts(q):
    b, e = evm.verifier_direct(q)
    assert evm.tx_gas(b, e, "pectra") == pytest.approx(MEASURED[q], rel=0.02)


def test_bitcoin_reference_sizes():
    assert btc.legacy_p2wpkh() == 109.5              # 1-in-1-out P2WPKH
    assert btc.legacy_p2tr_keypath(SCHNORR_BTC) == 111.0   # 1-in-1-out P2TR key path


def test_bitcoin_witness_encoding():
    # a 7,856-byte element needs a 3-byte CompactSize prefix
    assert btc.witness_bytes([7856]) == 1 + 3 + 7856
    # AND adds exactly the Schnorr element and its leaf share to the PQ-only spend
    extra_wu = (btc.spend_and(SCHNORR_BTC, SLH_128S) - btc.spend_pq_only(SLH_128S)) * 4
    assert extra_wu == (1 + 64) + (33 + 1)


def test_p2mr_minimum_depth():
    # BIP-360 v0.12.0: depth-zero trees are anyone-can-spend, so a lone classical leaf needs a
    # sibling and costs the same as the classical path of the {classical, pq} tree
    assert btc.spend_classical_only(SCHNORR_BTC) == btc.spend_or(SCHNORR_BTC, SLH_128S, "classical")
    assert btc.spend_classical_only(SCHNORR_BTC) == 128.25
    with pytest.raises(ValueError):
        btc.control_block(0)


def test_and_adds_ecdsa_on_evm():
    b1, e1 = evm.account_pq(SLH_128S)
    b2, e2 = evm.account_and(ECDSA_EVM, SLH_128S)
    assert (b2 - b1, e2 - e1) == (65, evm.ECRECOVER + evm.SELECTOR)


def test_floor_regimes_are_monotone():
    b, e = evm.account_and(ECDSA_EVM, SLH_128_24)
    g = [evm.tx_gas(b, e, r) for r in ("pectra", "glamsterdam", "eip8311")]
    assert g[0] <= g[1] <= g[2]


def test_weight_sensitivity_baseline_and_no_discount():
    from hybridcost import bitcoin as btc
    from hybridcost.schemes import SCHNORR_BTC, SLH_128S
    base = btc.spend_and(SCHNORR_BTC, SLH_128S)
    assert btc.spend_and_weighted(SCHNORR_BTC, SLH_128S) == base
    # removing the witness discount adds 3 WU per signature byte
    assert abs(btc.spend_and_weighted(SCHNORR_BTC, SLH_128S, 4.0) - base - 3 * 7856 / 4) < 1e-9
    # validation charge: 1 WU per SHA-256 compression
    assert abs(btc.spend_and_weighted(SCHNORR_BTC, SLH_128S, 1.0, 1.0) - base - 2193 / 4) < 1e-9
