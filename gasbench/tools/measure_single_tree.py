"""Measure SLH-DSA-SHA2-128-24 accounts with valid signatures (after sign_single_tree.py keygen).

Deploys the verifier and PQ, AND and OR accounts on a fresh anvil, signs the account messages
with the cached single-tree signer, sends the transactions and replaces the composed 128-24 rows
of results/account_gas.csv with measured ones (and adds the direct verifier calls of the same
signatures to results/verifier_gas.csv).

Usage (from gasbench/, after `python tools/sign_single_tree.py keygen`):
    python tools/measure_single_tree.py
"""
import csv
import json
import pathlib
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import measure as M                      # noqa: E402
import sign_single_tree as S             # noqa: E402

NAME = "SLH-DSA-SHA2-128-24"
N_TX = 3                                 # nonce 0 creates the slot; nonces 1 and 2 are steady state


def main() -> None:
    M.OWNER = M.sh("cast", "wallet", "address", "--private-key", M.OWNER_KEY)
    key = json.load(open(M.ROOT / "cache" / NAME / "key.json"))
    seed, root = key["pk_seed"], key["pk_root"]
    pq = "0x" + seed + root
    prm = S.SETS[NAME][0]
    anvil = subprocess.Popen(["anvil", "--hardfork", "prague", "--silent", "--gas-limit",
                              "60000000"], env=M.ENV)
    time.sleep(2)
    rows, direct = [], []
    try:
        verifier = M.deploy("SlhDsaVerifierSha",
                            "constructor(uint256,uint256,uint256,uint256,uint256)", *map(str, prm))
        accts = {m: M.deploy("HybridAccount", "constructor(address,address,uint8,bytes32)",
                             M.OWNER, verifier, str(M.MODES[m]), pq) for m in ("PQ", "AND", "OR")}
        plan = []                         # (mode, path, nonce, message hash)
        for mode, acct in accts.items():
            for i in range(N_TX):
                path = mode if mode != "OR" else ("OR-classical" if i % 2 == 0 else "OR-pq")
                h = M.sh("cast", "call", "--rpc-url", M.RPC, acct,
                         "messageHash(uint256,address,uint256,bytes)(bytes32)", str(i),
                         "0x" + "00" * 20, "0", "0x")
                plan.append((mode, path, i, h))
        need = [h[2:] for _, p, _, h in plan if p in ("PQ", "AND", "OR-pq")]
        sigs = S.sign(NAME, need, workers=2)
        for mode, path, i, h in plan:
            s_pq = bytes.fromhex(sigs[h[2:]]) if path in ("PQ", "AND", "OR-pq") else b""
            sig = {"PQ": lambda: s_pq, "AND": lambda: M.ecdsa(h) + s_pq,
                   "OR-classical": lambda: b"\x00" + M.ecdsa(h),
                   "OR-pq": lambda: b"\x01" + s_pq}[path]()
            data = M.sh("cast", "calldata", "execute(address,uint256,bytes,bytes)",
                        "0x" + "00" * 20, "0", "0x", "0x" + sig.hex())
            r = M.send(accts[mode], data)
            assert r["status"] == 1, (path, i)
            rows.append({"set": NAME, "mode": mode, "path": path, "nonce": i,
                         "source": "measured", **r})
            if path == "PQ":
                vd = M.sh("cast", "calldata", "verify(bytes,bytes,bytes32,bytes32)", h,
                          "0x" + s_pq.hex(), "0x" + seed + "00" * 16, "0x" + root + "00" * 16)
                direct.append({"set": NAME, "valid": 1, **M.send(verifier, vd)})
    finally:
        anvil.terminate()
    res = M.ROOT / "results"
    for fname, new, keep in (("account_gas.csv", rows, lambda r: r["set"] != NAME),
                             ("verifier_gas.csv", direct,
                              lambda r: not (r["set"] == NAME and r["valid"] == "1"))):
        old = list(csv.DictReader(open(res / fname)))
        out = [r for r in old if keep(r)] + new
        with open(res / fname, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(old[0].keys()))
            w.writeheader()
            w.writerows(out)
    print(NAME, "measured", len(rows), "transactions", flush=True)


if __name__ == "__main__":
    main()
