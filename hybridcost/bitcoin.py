"""Bitcoin transaction weight for classical, post-quantum and hybrid spends.

Unit of account: virtual bytes (vB) of a 1-input, 1-output transaction (BIP 141 weight / 4).
Fees are vB times the fee rate (sat/vB).

Output type for every quantum-aware mode: BIP-360 Pay-to-Merkle-Root (P2MR, witness v2),
a script-path-only Taproot. A spend reveals the leaf script and a control block of
1 + 32*m bytes (leaf version byte, no internal key, m = Merkle depth). Since BIP-360 v0.12.0
(June 2026) a tree of depth zero (a single leaf, m = 0) is anyone-can-spend, so every P2MR
output has at least two leaves and every script-path spend carries m >= 1. A mode with one
useful leaf therefore pays for one sibling hash (+32 witness bytes, +8 vB).

Assumptions (stated in the README):
  * A future soft fork adds a tapscript opcode OP_CHECKSIGPQ (1 byte) that verifies an
    SLH-DSA signature and lifts the 520-byte stack-element limit for its argument.
  * Leaf scripts push 32-byte keys with a 1-byte push opcode.
  * Fee-relevant witness bytes count 1 WU each; non-witness bytes count 4 WU.
"""
from .schemes import Scheme

WU_PER_VB = 4

# Non-witness bytes
TX_OVERHEAD = 4 + 1 + 1 + 4          # version, input count, output count, locktime
SEGWIT_MARKER_FLAG_WU = 2            # marker and flag, witness-discounted
INPUT = 32 + 4 + 1 + 4               # outpoint, empty scriptSig length, sequence
OUTPUT_P2TR = 8 + 1 + 34             # value, script length, OP_n <32-byte program> (P2TR, P2MR)
OUTPUT_P2WPKH = 8 + 1 + 22

ECDSA_DER_SIG = 72                   # DER signature with sighash byte (typical upper value)
PUSH32 = 1 + 32                      # push opcode and a 32-byte key
OP = 1                               # one opcode byte


def varint(n: int) -> int:
    """Size of a CompactSize integer."""
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def witness_bytes(items: list[int]) -> int:
    """Serialized size of a witness stack whose elements have the given lengths."""
    return varint(len(items)) + sum(varint(x) + x for x in items)


def tx_vbytes(witness: int, output: int = OUTPUT_P2TR) -> float:
    non_witness = TX_OVERHEAD + INPUT + output
    weight = WU_PER_VB * non_witness + SEGWIT_MARKER_FLAG_WU + witness
    return weight / WU_PER_VB


MIN_DEPTH = 1                        # BIP-360 v0.12.0: depth-zero trees are anyone-can-spend


def control_block(depth: int) -> int:
    if depth < MIN_DEPTH:
        raise ValueError("P2MR trees of depth zero are anyone-can-spend (BIP-360 v0.12.0)")
    return 1 + 32 * depth


# ---------------------------------------------------------------- leaf scripts
def leaf_classical(c: Scheme) -> int:
    return PUSH32 + OP                                  # <pk_c> OP_CHECKSIG


def leaf_pq(q: Scheme) -> int:
    return (1 + q.pk) + OP                              # <pk_q> OP_CHECKSIGPQ


def leaf_and(c: Scheme, q: Scheme) -> int:
    return PUSH32 + OP + (1 + q.pk) + OP                # <pk_c> CHECKSIGVERIFY <pk_q> CHECKSIGPQ


# ---------------------------------------------------------------- spends
def legacy_p2wpkh() -> float:
    return tx_vbytes(witness_bytes([ECDSA_DER_SIG, 33]), OUTPUT_P2WPKH)


def legacy_p2tr_keypath(c: Scheme) -> float:
    return tx_vbytes(witness_bytes([c.sig]))


def p2mr_spend(stack: list[int], leaf: int, depth: int) -> float:
    return tx_vbytes(witness_bytes(stack + [leaf, control_block(depth)]))


def spend_classical_only(c: Scheme) -> float:
    """P2MR whose only useful leaf is classical (plus the sibling BIP-360 requires)."""
    return p2mr_spend([c.sig], leaf_classical(c), MIN_DEPTH)


def spend_pq_only(q: Scheme) -> float:
    return p2mr_spend([q.sig], leaf_pq(q), MIN_DEPTH)


def spend_and(c: Scheme, q: Scheme) -> float:
    """Leaf that requires both signatures (stack: sig_q, sig_c), plus the required sibling."""
    return p2mr_spend([q.sig, c.sig], leaf_and(c, q), MIN_DEPTH)


def input_vbytes(stack: list[int], leaf: int, depth: int) -> float:
    """Marginal vB of one more P2MR script-path input in a transaction with many inputs."""
    return INPUT + witness_bytes(stack + [leaf, control_block(depth)]) / WU_PER_VB


def migration_input_vbytes(c: Scheme, q: Scheme) -> float:
    """One input spent through the PQ leaf of a two-leaf {classical, pq} tree."""
    return input_vbytes([q.sig], leaf_pq(q), 1)


def spend_or(c: Scheme, q: Scheme, path: str) -> float:
    """Two-leaf tree {classical, pq}; the spender reveals one leaf and a 1-step proof."""
    if path == "classical":
        return p2mr_spend([c.sig], leaf_classical(c), 1)
    return p2mr_spend([q.sig], leaf_pq(q), 1)


# ---------------------------------------------------------------- weight sensitivity
# No post-quantum opcode is specified yet, so its weight accounting is an assumption. Two
# alternatives scale the post-quantum terms:
#   pq_wu_per_byte   weight of each post-quantum signature byte (1 = ordinary witness discount,
#                    4 = no discount, as for non-witness data)
#   wu_per_compression  extra weight per SHA-256 compression of verification, a validation
#                    charge in the spirit of the BIP-342 signature-operation budget
def pq_extra_vbytes(q: Scheme, pq_wu_per_byte: float = 1.0,
                    wu_per_compression: float = 0.0) -> float:
    """vB added to any spend that carries one post-quantum signature of q."""
    return ((pq_wu_per_byte - 1.0) * q.sig + wu_per_compression * q.sv) / WU_PER_VB


def spend_and_weighted(c: Scheme, q: Scheme, pq_wu_per_byte: float = 1.0,
                       wu_per_compression: float = 0.0) -> float:
    return spend_and(c, q) + pq_extra_vbytes(q, pq_wu_per_byte, wu_per_compression)


def migration_input_weighted(c: Scheme, q: Scheme, pq_wu_per_byte: float = 1.0,
                             wu_per_compression: float = 0.0) -> float:
    return migration_input_vbytes(c, q) + pq_extra_vbytes(q, pq_wu_per_byte, wu_per_compression)
