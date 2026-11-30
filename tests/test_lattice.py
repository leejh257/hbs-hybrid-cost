from hybridcost import evm
from hybridcost.lattice import FALCON_512, ML_DSA_44, btc_and, btc_pq, evm_and, evm_pq


def test_and_minus_pq_bitcoin_is_one_schnorr_signature_and_key():
    # 64-byte signature with its length byte plus <pk_c> OP_CHECKSIGVERIFY (34 bytes) -> 99 wu
    assert btc_and(FALCON_512) - btc_pq(FALCON_512) == 99 / 4


def test_precompile_falcon_is_floor_bound_under_pectra():
    b, e = evm_pq(FALCON_512, "precompile (EIP-8052)")
    assert evm.floor_binds(b, e, "pectra")


def test_solidity_lattice_verifiers_cost_more_than_slh_dsa_128s():
    for q in (FALCON_512, ML_DSA_44):
        b, e = evm_and(q, "Solidity (NIST)")
        assert evm.tx_gas(b, e) > 1_016_000
