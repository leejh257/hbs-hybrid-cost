"""Lattice-based comparators (Falcon-512, ML-DSA-44) priced with the same model.

Only the sizes and the verification gas change. Lattice public keys do not fit one storage slot,
so the account stores a 32-byte hash of the key and the transaction carries the key next to the
signature (Ethereum); on Bitcoin the leaf commits to the key hash and the witness carries the key
(a tapscript push is limited to 520 bytes, below both key sizes).

Verification gas (execution of the verify call) is taken from Sie, arXiv:2611.08108, Table 4,
which reproduces the ZKNOX Solidity verifiers and lists the proposed precompile prices:
    Falcon-512: NIST Solidity 4,818,843; EVM-friendly Solidity 1,547,336; EIP-8052 3,000
    ML-DSA-44:  NIST Solidity 1,192,929; EVM-friendly Solidity 845,438;  EIP-8051 4,500
"""
from dataclasses import dataclass

from . import bitcoin as btc
from . import evm
from .schemes import ECDSA_EVM, SCHNORR_BTC


@dataclass(frozen=True)
class Lattice:
    name: str
    sig: int
    pk: int
    verify: dict          # implementation -> execution gas of one verification


FALCON_512 = Lattice("Falcon-512", sig=666, pk=897,
                     verify={"Solidity (NIST)": 4_818_843, "Solidity (EVM-friendly)": 1_547_336,
                             "precompile (EIP-8052)": 3_000})
ML_DSA_44 = Lattice("ML-DSA-44", sig=2420, pk=1312,
                    verify={"Solidity (NIST)": 1_192_929, "Solidity (EVM-friendly)": 845_438,
                            "precompile (EIP-8051)": 4_500})
LATTICE = [FALCON_512, ML_DSA_44]


def keccak_gas(n: int) -> int:
    return 30 + 6 * ((n + 31) // 32)


# ---------------------------------------------------------------- Bitcoin
def leaf_lattice() -> int:
    return btc.PUSH32 + btc.OP                      # <H(pk_q)> OP_CHECKSIGPQ


def btc_pq(q: Lattice) -> float:
    return btc.p2mr_spend([q.sig, q.pk], leaf_lattice(), btc.MIN_DEPTH)


def btc_and(q: Lattice) -> float:
    leaf = btc.PUSH32 + btc.OP + btc.PUSH32 + btc.OP
    return btc.p2mr_spend([q.sig, q.pk, SCHNORR_BTC.sig], leaf, btc.MIN_DEPTH)


# ---------------------------------------------------------------- EVM
def evm_pq(q: Lattice, impl: str) -> tuple[int, float]:
    """Calldata bytes and execution gas of a PQ-only account transaction."""
    nbytes = q.sig + q.pk
    e = (evm.ACCOUNT_BASE + evm.SLOAD_COLD + keccak_gas(q.pk) + evm.PQ_CALL
         + evm.PQ_COPY_PER_BYTE * nbytes + q.verify[impl])
    return nbytes, e


def evm_and(q: Lattice, impl: str) -> tuple[int, float]:
    b, e = evm_pq(q, impl)
    return b + ECDSA_EVM.sig, e + evm.ECRECOVER + evm.SELECTOR
