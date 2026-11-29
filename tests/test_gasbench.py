"""The EVM model against the receipts of gasbench/tools/measure.py (HybridAccount on Prague)."""
import pathlib

import pandas as pd
import pytest

from hybridcost import evm
from hybridcost.schemes import ECDSA_EVM, PQ_SETS

RES = pathlib.Path(__file__).resolve().parents[1] / "gasbench" / "results"
acct = pd.read_csv(RES / "account_gas.csv")
ver = pd.read_csv(RES / "verifier_gas.csv")
steady = acct[(acct.nonce >= 1) & (acct.source == "measured")]
SETS = {q.name: q for q in PQ_SETS}
MEASURED_SETS = sorted(steady.set.unique())


def test_all_measured_transactions_succeeded():
    assert (acct.status == 1).all()


@pytest.mark.parametrize("path,or_path", [("ECDSA", False), ("OR-classical", True)])
def test_classical_account_exec_exact(path, or_path):
    _, e = evm.account_classical(ECDSA_EVM, or_path)
    assert steady[steady.path == path].exec_gas.mean() == pytest.approx(e, abs=15)


@pytest.mark.parametrize("name", MEASURED_SETS)
def test_account_overhead_on_paired_signatures(name):
    """Account PQ exec minus the direct verifier exec of the same signature."""
    pq = acct[(acct.set == name) & (acct.path == "PQ")].sort_values("nonce")
    v = ver[(ver.set == name) & (ver.valid == 1)]
    over = (pq.exec_gas.values - v.exec_gas.values)[1:]          # steady state
    q = SETS[name]
    # exec_gas already excludes calldata, so the key passed to the direct call cancels out
    model = evm.ACCOUNT_BASE + evm.SLOAD_COLD + evm.PQ_CALL + evm.PQ_COPY_PER_BYTE * q.sig
    assert over.mean() == pytest.approx(model, rel=0.01)


@pytest.mark.parametrize("name", MEASURED_SETS)
@pytest.mark.parametrize("path", ["PQ", "AND"])
def test_pq_account_gas_within_five_percent(name, path):
    q = SETS[name]
    b, e = evm.account_pq(q) if path == "PQ" else evm.account_and(ECDSA_EVM, q)
    rows = steady[(steady.set == name) & (steady.path == path)]
    model = evm.TX_BASE + evm.STD_PER_TOKEN * rows.tokens.mean() + e
    assert rows.gas_used.mean() == pytest.approx(model, rel=0.05)
