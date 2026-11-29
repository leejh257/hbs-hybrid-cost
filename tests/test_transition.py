"""Checks for the migration-period model."""
import math

import pytest

from hybridcost import bitcoin as btc
from hybridcost import transition as tr
from hybridcost.schemes import SCHNORR_BTC, SLH_128S, SLH_128_24


def test_migration_years_by_hand():
    # 1,000,000 vB per block, 52,596 blocks per year
    blocks_per_year = 365.25 * 24 * 6
    assert tr.migration_years("bitcoin", blocks_per_year, 1_000_000, 1.0) == pytest.approx(1.0)
    # 60M gas per 12 s block: 1M accounts at 60M gas each fill 1M blocks = 12M s
    assert tr.migration_years("ethereum", 1_000_000, 60_000_000, 1.0) == pytest.approx(
        12e6 / tr.SECONDS_PER_YEAR)


def test_migration_input_is_marginal():
    # one input = 41 non-witness bytes plus its witness at a quarter weight
    w = btc.witness_bytes([SLH_128S.sig, btc.leaf_pq(SLH_128S), btc.control_block(1)])
    assert btc.migration_input_vbytes(SCHNORR_BTC, SLH_128S) == 41 + w / 4


def test_smaller_signatures_migrate_faster():
    n = tr.POPULATIONS[("bitcoin", "UTXOs")]
    d = [tr.migration_years("bitcoin", n, tr.account_costs("bitcoin", q).migration_unit, 1.0)
         for q in (SLH_128_24, SLH_128S)]
    assert d[0] < d[1]


def test_p_fail_limits():
    assert tr.p_fail(warning=2, duration=1, surprise=0) == 0
    assert tr.p_fail(warning=1, duration=4, surprise=0) == pytest.approx(0.75)
    assert tr.p_fail(warning=0, duration=4, surprise=0.3) == pytest.approx(1.0)


def test_breakeven_edge_cases():
    assert tr.breakeven_value(-1.0, 0.5) == 0.0
    assert math.isinf(tr.breakeven_value(1.0, 0.0))
    assert tr.breakeven_value(1.0, 0.5, p_crqc=0.5) == pytest.approx(4.0)


def test_fee_difference_formula():
    ac = tr.AccountCosts(and_tx=10, dormant_tx=2, migration=5, migration_unit=5)
    assert tr.fee_difference(ac, n_per_year=3, t_activation=4) == 3 * 4 * 8 - 5
