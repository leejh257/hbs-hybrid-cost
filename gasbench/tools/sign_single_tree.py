"""Fast keygen and signing for single-tree SLH-DSA sets (d = 1), e.g. SLH-DSA-SHA2-128-24.

With d = 1 every signature uses the same XMSS tree. The reference signer recomputes that tree
(2^22 leaves for 128-24) for every signature. This tool computes the subtree roots at height
SPLIT once, in parallel and with checkpoints, keeps the upper levels in a cache file, and then
signs with the compiled building blocks of the slhdsa package (FORS, WOTS, XMSS.node). Signing
then costs one FORS signature plus subtrees below SPLIT. Every signature is checked with
slhdsa's own verifier.

Usage:
    python tools/sign_single_tree.py keygen  [--workers 2]
    python tools/sign_single_tree.py sign MSG_HEX [MSG_HEX ...] [--workers 2]
    python tools/sign_single_tree.py selftest
Files: cache/<name>/ (subtree chunks, key.json, sigs.json)
"""
import argparse
import hashlib
import json
import multiprocessing as mp
import pathlib

import slhdsa.lowlevel.slhdsa as low
from slhdsa.lowlevel._utils import ceil_div
from slhdsa.lowlevel.addresses import Address, FORSTreeAddress, TreeAddress, WOTSHashAddress
from slhdsa.lowlevel.fors import FORS
from slhdsa.lowlevel.parameters import Sha2_1Parameter
from slhdsa.lowlevel.wots import WOTSParameter
from slhdsa.lowlevel.xmss import XMSS

ROOT = pathlib.Path(__file__).resolve().parents[1]


def param(h, d, a, k, lgw):
    m = (k * a + 7) // 8 + (h - h // d + 7) // 8 + (h // d + 7) // 8
    return Sha2_1Parameter(0, 16, h, d, h // d, a, k, lgw, m)


SETS = {"SLH-DSA-SHA2-128-24": ((22, 1, 24, 6, 2), 10),
        "selftest": ((14, 1, 8, 6, 2), 6)}


def secret(name):
    """Deterministic test key (not for any real use)."""
    s = lambda t: hashlib.sha256(f"{name}/{t}".encode()).digest()[:16]
    return s("sk_seed"), s("sk_prf"), s("pk_seed")


def _chunk(args):
    name, lo, hi = args
    (prm, split) = SETS[name]
    par = param(*prm)
    sk_seed, _, pk_seed = secret(name)
    x = XMSS(par)
    return lo, [x.node(sk_seed, i, split, pk_seed, Address(0, 0)) for i in range(lo, hi)]


def keygen(name, workers=2):
    prm, split = SETS[name]
    par = param(*prm)
    d = ROOT / "cache" / name
    d.mkdir(parents=True, exist_ok=True)
    n_sub = 1 << (par.h_m - split)
    step = max(1, n_sub // 64)
    todo = [(name, lo, min(lo + step, n_sub)) for lo in range(0, n_sub, step)
            if not (d / f"sub_{lo}.bin").exists()]
    with mp.Pool(workers) as pool:
        for lo, nodes in pool.imap_unordered(_chunk, todo):
            (d / f"sub_{lo}.bin").write_bytes(b"".join(nodes))
            print("chunk", lo, flush=True)
    level = b"".join((d / f"sub_{lo}.bin").read_bytes() for lo in range(0, n_sub, step))
    levels = {split: [level[i * 16:(i + 1) * 16] for i in range(n_sub)]}
    _, _, pk_seed = secret(name)
    for dep in range(split + 1, par.h_m + 1):
        prev = levels[dep - 1]
        cur = []
        for i in range(len(prev) // 2):
            a = Address(0, 0).with_type(TreeAddress)
            a.height, a.index = dep, i
            cur.append(par.H(pk_seed, a, prev[2 * i] + prev[2 * i + 1]))
        levels[dep] = cur
    root = levels[par.h_m][0]
    json.dump({"split": split, "pk_seed": pk_seed.hex(), "pk_root": root.hex(),
               "levels": {str(k): b"".join(v).hex() for k, v in levels.items()}},
              open(d / "key.json", "w"))
    print(name, "pk_root", root.hex(), flush=True)
    return root


def _sign(args):
    name, msg = args
    prm, split = SETS[name]
    par = param(*prm)
    key = json.load(open(ROOT / "cache" / name / "key.json"))
    levels = {int(k): bytes.fromhex(v) for k, v in key["levels"].items()}
    sk_seed, sk_prf, pk_seed = secret(name)
    pk_root = bytes.fromhex(key["pk_root"])
    wlen = WOTSParameter(par).len
    sig = bytearray((1 + par.k * (par.a + 1) + par.h + wlen) * par.n)
    view = memoryview(sig)
    r = par.PRFmsg(sk_prf, pk_seed, msg)                 # deterministic variant
    view[:par.n] = r
    dg = par.Hmsg(r, pk_seed, pk_root, msg)
    mdb = ceil_div(par.k * par.a, 8)
    tb = ceil_div(par.h - par.h_m, 8)
    md = dg[:mdb]
    tree = int.from_bytes(dg[mdb:mdb + tb], "big") % (1 << (par.h - par.h_m)) if tb else 0
    leaf = int.from_bytes(dg[mdb + tb:mdb + tb + ceil_div(par.h_m, 8)], "big") % (1 << par.h_m)
    fa = FORSTreeAddress(0, 0)
    fa.tree, fa.keypair = tree, leaf
    fors = FORS(par)
    off, flen = par.n, par.k * (par.a + 1) * par.n
    fors.sign(md, sk_seed, pk_seed, fa, view[off:off + flen])
    fors_pk = fors.publickey_from_sign(view[off:off + flen], md, pk_seed, fa)
    off += flen
    x = XMSS(par)
    wa = Address(0, tree).with_type(WOTSHashAddress)
    wa.keypair = leaf
    x.wots.sign(fors_pk, sk_seed, pk_seed, wa, view[off:off + wlen * par.n])
    off += wlen * par.n
    for j in range(par.h_m):
        sib = (leaf >> j) ^ 1
        node = (x.node(sk_seed, sib, j, pk_seed, Address(0, tree)) if j < split
                else levels[j][sib * 16:(sib + 1) * 16])
        view[off:off + par.n] = node
        off += par.n
    sig = bytes(sig)
    assert low.verify(msg, sig, (pk_seed, pk_root), par), "signature does not verify"
    return msg.hex(), sig.hex()


def sign(name, msgs, workers=2):
    d = ROOT / "cache" / name
    out = d / "sigs.json"
    done = json.load(open(out)) if out.exists() else {}
    todo = [(name, bytes.fromhex(m)) for m in msgs if m not in done]
    with mp.Pool(workers) as pool:
        for m, s in pool.imap_unordered(_sign, todo):
            done[m] = s
            json.dump(done, open(out, "w"))
            print("signed", m[:16], flush=True)
    return done


def selftest():
    name = "selftest"
    prm, _ = SETS[name]
    par = param(*prm)
    root = keygen(name, 2)
    sk_seed, sk_prf, pk_seed = secret(name)
    ref_root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, Address(0, 0))
    assert root == ref_root, "cached root differs from reference keygen"
    msg = hashlib.sha256(b"selftest").digest()
    sigs = sign(name, [msg.hex()], 1)
    ref = low.sign(msg, (sk_seed, sk_prf, pk_seed, root), par, randomize=False)
    assert bytes.fromhex(sigs[msg.hex()]) == ref, "signature differs from reference signer"
    print("selftest ok: root and signature match the reference implementation")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["keygen", "sign", "selftest"])
    ap.add_argument("msgs", nargs="*")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--name", default="SLH-DSA-SHA2-128-24")
    a = ap.parse_args()
    if a.cmd == "selftest":
        selftest()
    elif a.cmd == "keygen":
        keygen(a.name, a.workers)
    else:
        sign(a.name, a.msgs, a.workers)
