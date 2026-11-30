"""Checks for the migration-period model."""
import math

import pytest

from hybridcost import bitcoin as btc
from hybridcost import transition as tr
from hybridcost.schemes import SCHNORR_BTC, SLH_128S, SLH_128_24


def test_backlog_years_by_hand():
    blocks_per_year = 365.25 * 24 * 6
    assert tr.backlog_years("bitcoin", blocks_per_year, 1_000_000, 1.0) == pytest.approx(1.0)
    assert tr.backlog_years("ethereum", 1_000_000, 60_000_000, 1.0) == pytest.approx(
        12e6 / tr.SECONDS_PER_YEAR)


def test_classical_move_matches_published_lower_bound():
    """Pont et al. (arXiv:2410.16965): 186,676,874 UTXOs need at least 76.16 days of full blocks
    with about 58.75 vB per UTXO. Our per-input size (68 vB, one P2WPKH input) gives the same
    order: about 88 days for that population."""
    assert tr.CLASSICAL_MOVE["bitcoin"] == 68.0
    days = tr.backlog_years("bitcoin", 186_676_874, 58.75, 1.0) * 365.25
    assert days == pytest.approx(76.16, rel=0.01)


def test_backlog_input_is_marginal():
    w = btc.witness_bytes([SLH_128S.sig, btc.leaf_pq(SLH_128S), btc.control_block(1)])
    assert btc.migration_input_vbytes(SCHNORR_BTC, SLH_128S) == 41 + w / 4


def test_smaller_signatures_shorten_the_backlog():
    n = tr.POPULATIONS[("bitcoin", "UTXOs")]
    d = [tr.backlog_years("bitcoin", n, tr.account_costs("bitcoin", q).backlog_unit, 1.0)
         for q in (SLH_128_24, SLH_128S)]
    assert tr.backlog_years("bitcoin", n, tr.CLASSICAL_MOVE["bitcoin"], 1.0) < d[0] < d[1]


def test_breakeven_edge_cases():
    assert tr.breakeven_value(-1.0, 0.5) == 0.0
    assert math.isinf(tr.breakeven_value(1.0, 0.0))
    assert tr.breakeven_value(1.0, 0.5, p_crqc=0.5) == pytest.approx(4.0)


def test_fee_difference_formula():
    ac = tr.AccountCosts(and_tx=10, dormant_tx=2, first_pq=5, backlog_unit=5)
    assert tr.fee_difference(ac, n_per_year=3, t_activation=4) == 3 * 4 * 8 - 5
