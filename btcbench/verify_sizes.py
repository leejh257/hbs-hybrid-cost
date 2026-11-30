"""Check the Bitcoin size model against fully serialized transactions.

The model in hybridcost/bitcoin.py counts bytes. This script builds the same transactions
explicitly and serializes them with an independent library (embit), with real signatures:

* Taproot key-path baseline: a P2TR spend with a valid BIP-341 key-path signature, checked with
  embit's Schnorr verification.
* P2WPKH input (the classical-move unit of Section VII): real DER ECDSA signatures.
* P2MR spends (BIP-360): leaves, tree and control blocks built as in the BIP-360 reference
  implementation, checked first against the official construction test vectors
  (bips/bip-0360/ref-impl/common/tests/data/p2mr_construction.json); witness stacks carry a real
  Schnorr signature and, for the post-quantum signature, a byte string of the exact size of a
  signature of each parameter set (consensus cannot check it, since OP_CHECKSIGPQ does not
  exist; only its length matters for the weight). OP_CHECKSIGPQ does not
  exist; it is represented by the one-byte OP_SUCCESS code 0xbb, which matches the model's
  assumption of a one-byte opcode.

Weight = 3 * size without witness + total size (BIP-141); vsize = weight / 4.

Usage:  python btcbench/verify_sizes.py /path/to/bips/bip-0360
Writes results/btc_sizes.csv and exits non-zero if any transaction differs from the model.
"""
import csv
import hashlib
import json
import os
import pathlib
import sys

from embit import ec
from embit.script import Script, Witness
from embit.transaction import SIGHASH, Transaction, TransactionInput, TransactionOutput

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "gasbench" / "tools"))
from hybridcost import bitcoin as btc  # noqa: E402
from hybridcost.schemes import PQ_SETS, SCHNORR_BTC  # noqa: E402
from hybridcost.lattice import LATTICE, btc_and as lat_and, btc_pq as lat_pq  # noqa: E402

OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGPQ = 0xAC, 0xAD, 0xBB
LEAF_VERSION = 0xC0


# ------------------------------------------------------------ BIP-360 construction
def tagged(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def compact(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def leaf_hash(script: bytes, ver: int = LEAF_VERSION) -> bytes:
    return tagged("TapLeaf", bytes([ver & 0xFE]) + compact(len(script)) + script)


def node(tree) -> bytes:
    if isinstance(tree, dict):
        return leaf_hash(bytes.fromhex(tree["script"]), tree["leafVersion"])
    a, b = node(tree[0]), node(tree[1])
    return tagged("TapBranch", min(a, b) + max(a, b))


def control_block(path: int, tree) -> bytes:
    if isinstance(tree, dict):
        return bytes([tree["leafVersion"] | 1])
    cb = b""
    while isinstance(tree, list):
        sibling, tree = tree[(path & 1) ^ 1], tree[path & 1]
        cb = node(sibling) + cb
        path >>= 1
    return bytes([tree["leafVersion"] | 1]) + cb


def check_vectors(bip_dir: pathlib.Path) -> int:
    data = json.load(open(bip_dir / "ref-impl/common/tests/data/p2mr_construction.json"))
    n = 0
    for v in data["test_vectors"]:
        tree = v["given"].get("scriptTree")
        exp = v.get("expected", {})
        if not tree or "scriptPubKey" not in exp:
            continue
        root = node(tree)
        assert "5220" + root.hex() == exp["scriptPubKey"], v["id"]
        for i, cb in enumerate(exp.get("scriptPathControlBlocks", [])):
            # leaves are numbered depth-first; find the path bits of leaf i
            assert control_block(leaf_path(tree, i), tree).hex() == cb, (v["id"], i)
        n += 1
    return n


def leaf_path(tree, target: int):
    def walk(t, depth, path):
        if isinstance(t, dict):
            return path if t.get("id") == target else None
        for bit in (0, 1):
            r = walk(t[bit], depth + 1, path | (bit << depth))
            if r is not None:
                return r
        return None
    return walk(tree, 0, 0)


# ------------------------------------------------------------ transactions
def push(b: bytes) -> bytes:
    if len(b) <= 75:
        return bytes([len(b)]) + b
    if len(b) <= 255:
        return b"\x4c" + bytes([len(b)]) + b
    return b"\x4d" + len(b).to_bytes(2, "little") + b


def tx_with(witness_items: list[bytes], spk_out: bytes, n_in: int = 1) -> Transaction:
    vin = [TransactionInput(os.urandom(32), 0, sequence=0xFFFFFFFD,
                            witness=Witness(list(witness_items))) for _ in range(n_in)]
    return Transaction(version=2, vin=vin, vout=[TransactionOutput(50_000, Script(spk_out))],
                       locktime=0)


def marginal_input(witness_items: list[bytes], spk_out: bytes) -> float:
    return vsize(tx_with(witness_items, spk_out, 2)) - vsize(tx_with(witness_items, spk_out, 1))


def vsize(tx: Transaction) -> float:
    total = len(tx.serialize())
    stripped = Transaction(version=tx.version, vin=[TransactionInput(i.txid, i.vout,
                           sequence=i.sequence) for i in tx.vin], vout=tx.vout,
                           locktime=tx.locktime)
    base = len(stripped.serialize())
    return (3 * base + total) / 4


def p2mr_spk(root: bytes) -> bytes:
    return b"\x52\x20" + root


def main() -> None:
    bip_dir = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "bips/bip-0360")
    print("BIP-360 construction vectors passed:", check_vectors(bip_dir))
    rows = []

    # Taproot key path with a valid BIP-341 signature
    sk = ec.PrivateKey(os.urandom(32))
    xonly = sk.get_public_key().xonly()
    spk_tr = b"\x51\x20" + xonly            # untweaked key, sufficient for sizes and sighash
    tx = tx_with([b"\x00" * 64], spk_tr)
    msg = tx.sighash_taproot(0, [Script(spk_tr)], [100_000], sighash=SIGHASH.DEFAULT)
    sig = sk.schnorr_sign(msg)
    assert sk.get_public_key().schnorr_verify(sig, msg)
    tx.vin[0].witness = Witness([sig.serialize()])
    rows.append(("baseline", "P2TR key path", "-", vsize(tx), btc.legacy_p2tr_keypath(SCHNORR_BTC)))

    # P2WPKH spend with a real DER signature. embit, like Bitcoin Core, grinds for low R, so its
    # signatures are 71 bytes with the sighash byte; the model uses 72 bytes (typical upper size),
    # so the model is evaluated here at the actual length.
    pk33 = sk.get_public_key().sec()
    der = ec.PrivateKey(os.urandom(32)).sign(os.urandom(32)).serialize() + b"\x01"
    spk_wpkh = b"\x00\x14" + hashlib.new("ripemd160", hashlib.sha256(pk33).digest()).digest()
    rows.append(("baseline", "P2WPKH spend (%d-byte DER)" % len(der), "-",
                 vsize(tx_with([der, pk33], spk_wpkh)),
                 btc.tx_vbytes(btc.witness_bytes([len(der), 33]), btc.OUTPUT_P2WPKH)))
    rows.append(("baseline", "P2WPKH input, marginal (%d-byte DER)" % len(der), "-",
                 marginal_input([der, pk33], spk_wpkh),
                 btc.INPUT + btc.witness_bytes([len(der), 33]) / btc.WU_PER_VB))

    schnorr = sk.schnorr_sign(hashlib.sha256(b"m").digest()).serialize()
    leaf_c = push(xonly) + bytes([OP_CHECKSIG])
    for q in PQ_SETS:
        pk_q = os.urandom(32)                 # SLH-DSA public key: PK.seed || PK.root, n = 16
        sig_q = os.urandom(q.sig)             # size of a real signature of this set
        leaf_q = push(pk_q) + bytes([OP_CHECKSIGPQ])
        leaf_and = push(xonly) + bytes([OP_CHECKSIGVERIFY]) + push(pk_q) + bytes([OP_CHECKSIGPQ])
        L = lambda s: {"script": s.hex(), "leafVersion": LEAF_VERSION}  # noqa: E731
        dummy = L(push(os.urandom(32)) + bytes([OP_CHECKSIG]))
        cases = {
            "wrapped (classical leaf + sibling)": ([L(leaf_c), dummy], 0, [schnorr], leaf_c,
                                                   btc.spend_classical_only(SCHNORR_BTC)),
            "PQ only (pq leaf + sibling)": ([L(leaf_q), dummy], 0, [sig_q], leaf_q,
                                            btc.spend_pq_only(q)),
            "AND (and leaf + sibling)": ([L(leaf_and), dummy], 0, [sig_q, schnorr], leaf_and,
                                         btc.spend_and(SCHNORR_BTC, q)),
            "OR, classical path": ([L(leaf_c), L(leaf_q)], 0, [schnorr], leaf_c,
                                   btc.spend_or(SCHNORR_BTC, q, "classical")),
            "OR, pq path": ([L(leaf_c), L(leaf_q)], 1, [sig_q], leaf_q,
                            btc.spend_or(SCHNORR_BTC, q, "pq")),
        }
        tree = [L(leaf_c), L(leaf_q)]
        rows.append((q.name, "migration input, marginal (backlog unit)", len(sig_q),
                     marginal_input([sig_q, leaf_q, control_block(1, tree)], p2mr_spk(node(tree))),
                     btc.migration_input_vbytes(SCHNORR_BTC, q)))
        for name, (tree, path, stack, leaf, model) in cases.items():
            root = node(tree)
            cb = control_block(path, tree)
            assert len(cb) == 33
            tx = tx_with(stack + [leaf, cb], p2mr_spk(root))
            rows.append((q.name, name, len(sig_q), vsize(tx), model))

    # lattice comparators: the leaf commits to H(pk_q); the witness carries the key
    for q in LATTICE:
        sig_q, pk_q = os.urandom(q.sig), os.urandom(q.pk)
        h = hashlib.sha256(pk_q).digest()
        leaf_q = push(h) + bytes([OP_CHECKSIGPQ])
        leaf_and = push(xonly) + bytes([OP_CHECKSIGVERIFY]) + push(h) + bytes([OP_CHECKSIGPQ])
        L = lambda s: {"script": s.hex(), "leafVersion": LEAF_VERSION}  # noqa: E731
        dummy = L(push(os.urandom(32)) + bytes([OP_CHECKSIG]))
        for name, leaf, stack, model in (("PQ only", leaf_q, [sig_q, pk_q], lat_pq(q)),
                                         ("AND", leaf_and, [sig_q, pk_q, schnorr], lat_and(q))):
            tree = [L(leaf), dummy]
            tx = tx_with(stack + [leaf, control_block(0, tree)], p2mr_spk(node(tree)))
            rows.append((q.name, name, q.sig, vsize(tx), model))

    bad = 0
    out = ROOT / "results" / "btc_sizes.csv"
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["set", "case", "pq_sig_bytes", "serialized_vbytes", "model_vbytes", "diff"])
        for s, c, b, v, m in rows:
            d = v - m
            bad += abs(d) > 1e-9
            w.writerow([s, c, b, v, m, d])
            print(f"{s:22s} {c:36s} serialized {v:9.2f}  model {m:9.2f}  diff {d:+.2f}")
    print("mismatches:", bad)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
