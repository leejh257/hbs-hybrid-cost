"""Signature schemes that enter the cost model.

Each scheme is described by the numbers the chains charge for:
    sig     signature bytes
    pk      public-key bytes
    sv      SHA-256 compressions to verify (average case)
    chains  WOTS chains walked during verification (d * len)
    sg      SHA-256 compressions to sign (reported, not charged on chain)

SLH-DSA figures come from the Blockstream SPHINCS-Parameters model, as in hbs-workload
(main/explore/engine.py, spx_metrics(h, d, k, a, w)). The classical component is ECDSA over
secp256k1 on the EVM chains (65-byte r||s||v) and BIP-340 Schnorr in Bitcoin tapscript
(64-byte signature, 32-byte x-only key).
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Scheme:
    name: str
    sig: int
    pk: int
    sv: int = 0
    chains: int = 0
    sg: int = 0
    params: str = ""
    group: str = ""          # "classical", "standard", "sp800-230", "workload-aware"


ECDSA_EVM = Scheme("ECDSA-secp256k1", sig=65, pk=33, group="classical")
SCHNORR_BTC = Scheme("Schnorr-BIP340", sig=64, pk=32, group="classical")

# Primary comparison: published parameter sets (FIPS 205 and NIST SP 800-230).
SLH_128S = Scheme("SLH-DSA-SHA2-128s", sig=7856, pk=32, sv=2193, chains=7 * 35,
                  sg=2_218_486, params="h=63,d=7,a=12,k=14,w=16", group="standard")
SLH_128F = Scheme("SLH-DSA-SHA2-128f", sig=17088, pk=32, sv=6407, chains=22 * 35,
                  sg=106_793, params="h=66,d=22,a=6,k=33,w=16", group="standard")
SLH_128_24 = Scheme("SLH-DSA-SHA2-128-24", sig=3856, pk=32, sv=298, chains=1 * 68,
                    sg=1_522_532_354, params="h=22,d=1,a=24,k=6,w=4", group="sp800-230")

# Extension: workload-aware sets for the ordinary and high-volume classes on the EVM chains
# (hbs-workload release v1.5, results/explore/recommended.csv; the manuscript describing them is
# under review). They are reported as an additional column, not as the main comparison.
WA_ORDINARY = Scheme("WA-ordinary", sig=6448, pk=32, sv=568, chains=3 * 68, sg=83_511,
                     params="h=18,d=3,a=9,k=18,w=4", group="workload-aware")
WA_HIGH = Scheme("WA-high", sig=5424, pk=32, sv=451, chains=2 * 68, sg=767_995,
                 params="h=20,d=2,a=12,k=14,w=4", group="workload-aware")

PQ_SETS = [SLH_128S, SLH_128F, SLH_128_24, WA_ORDINARY, WA_HIGH]
