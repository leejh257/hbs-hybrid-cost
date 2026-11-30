"""Measure the hybrid account with many signatures per parameter set (larger-sample run).

For every set a fresh anvil (Prague) is started, the verifier and one account per rule (ECDSA, PQ,
AND, OR) are deployed in a fixed order, and each account receives n + 1 transactions (nonce 0
also creates the nonce slot and is excluded from steady-state statistics). The OR account
alternates its classical (even nonces) and post-quantum (odd nonces) paths. Every post-quantum
signature of the PQ account is also sent directly to the verifier.

Single-tree sets (SLH-DSA-SHA2-128-24) are signed with tools/sign_single_tree.py, whose cache is
keyed by message, so signatures from earlier runs are reused.

Usage (from gasbench/):
    python tools/measure_many.py [--n 30] [--n-single 10] [--sets NAME ...]
Writes results/many_account_gas.csv and results/many_verifier_gas.csv (rows of a set are
replaced when that set is measured again).
"""
import argparse
import csv
import json
import pathlib
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import measure as M                      # noqa: E402
import sign_single_tree as S             # noqa: E402
import slhdsa.lowlevel.slhdsa as low     # noqa: E402

SINGLE = "SLH-DSA-SHA2-128-24"
ALL = {**M.SETS, SINGLE: S.SETS[SINGLE][0]}
ORDER = [SINGLE, "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "WA-ordinary", "WA-high"]


def plan_for(n_pq: int, n_and: int, n_or_pq: int, n_ecdsa: int):
    plan = [("PQ", "PQ", i) for i in range(n_pq + 1)]
    plan += [("AND", "AND", i) for i in range(n_and + 1)]
    plan += [("OR", "OR-classical" if i % 2 == 0 else "OR-pq", i) for i in range(2 * n_or_pq + 1)]
    plan += [("ECDSA", "ECDSA", i) for i in range(n_ecdsa + 1)]
    return plan


def run_set(name: str, n: int, n_single: int):
    prm = ALL[name]
    anvil = subprocess.Popen(["anvil", "--hardfork", "prague", "--silent", "--gas-limit",
                              "60000000"], env=M.ENV)
    time.sleep(2)
    rows, direct = [], []
    try:
        verifier = M.deploy("SlhDsaVerifierSha",
                            "constructor(uint256,uint256,uint256,uint256,uint256)", *map(str, prm))
        if name == SINGLE:
            key = json.load(open(M.ROOT / "cache" / SINGLE / "key.json"))
            seed, root = bytes.fromhex(key["pk_seed"]), bytes.fromhex(key["pk_root"])
            sk = None
        else:
            par = M.param(*prm)
            sk, (seed, root) = low.keygen(par)
        pq = "0x" + seed.hex() + root.hex()
        # same deployment order as measure_single_tree.py (PQ, AND, OR), then ECDSA
        accts = {m: M.deploy("HybridAccount", "constructor(address,address,uint8,bytes32)",
                             M.OWNER, verifier, str(M.MODES[m]), pq)
                 for m in ("PQ", "AND", "OR", "ECDSA")}
        if name == SINGLE:
            plan = plan_for(n_single, max(2, n_single // 2), max(1, n_single // 2), 5)
        else:
            plan = plan_for(n, n, n, 10)
        hashes = []
        for mode, path, i in plan:
            h = M.sh("cast", "call", "--rpc-url", M.RPC, accts[mode],
                     "messageHash(uint256,address,uint256,bytes)(bytes32)", str(i),
                     "0x" + "00" * 20, "0", "0x")
            hashes.append(h)
        need = [h[2:] for (m, p, i), h in zip(plan, hashes) if p in ("PQ", "AND", "OR-pq")]
        t0 = time.time()
        if name == SINGLE:
            sigs = S.sign(SINGLE, need, workers=2)
        else:
            sigs = {m: low.sign(bytes.fromhex(m), sk, par, randomize=False).hex() for m in need}
        print(name, "signed %d in %.0fs" % (len(need), time.time() - t0), flush=True)
        for (mode, path, i), h in zip(plan, hashes):
            s_pq = bytes.fromhex(sigs[h[2:]]) if path in ("PQ", "AND", "OR-pq") else b""
            sig = {"ECDSA": lambda: M.ecdsa(h), "PQ": lambda: s_pq,
                   "AND": lambda: M.ecdsa(h) + s_pq,
                   "OR-classical": lambda: b"\x00" + M.ecdsa(h),
                   "OR-pq": lambda: b"\x01" + s_pq}[path]()
            data = M.sh("cast", "calldata", "execute(address,uint256,bytes,bytes)",
                        "0x" + "00" * 20, "0", "0x", "0x" + sig.hex())
            r = M.send(accts[mode], data)
            assert r["status"] == 1, (name, path, i)
            rows.append({"set": name, "mode": mode, "path": path, "nonce": i, **r})
            if path == "PQ":
                vd = M.sh("cast", "calldata", "verify(bytes,bytes,bytes32,bytes32)", h,
                          "0x" + s_pq.hex(), "0x" + seed.hex() + "00" * 16,
                          "0x" + root.hex() + "00" * 16)
                direct.append({"set": name, "nonce": i, **M.send(verifier, vd)})
    finally:
        anvil.terminate()
        anvil.wait()
    return rows, direct


def save(fname: str, name: str, new: list[dict]):
    path = M.ROOT / "results" / fname
    old = list(csv.DictReader(open(path))) if path.exists() else []
    out = [r for r in old if r["set"] != name] + new
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(new[0].keys()))
        w.writeheader()
        w.writerows(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--n-single", type=int, default=10)
    ap.add_argument("--sets", nargs="*", default=ORDER)
    a = ap.parse_args()
    M.OWNER = M.sh("cast", "wallet", "address", "--private-key", M.OWNER_KEY)
    for name in a.sets:
        rows, direct = run_set(name, a.n, a.n_single)
        save("many_account_gas.csv", name, rows)
        save("many_verifier_gas.csv", name, direct)
        print(name, "measured", len(rows), "transactions", flush=True)


if __name__ == "__main__":
    sys.exit(main())
