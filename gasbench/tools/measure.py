"""Measure receipt gas of classical, post-quantum and hybrid authorization on a local Prague chain.

For every parameter set the script generates a fresh SLH-DSA key (slhdsa reference package,
FIPS 205 internal functions, SHA2, n = 16), deploys the shared verifier and one HybridAccount per
mode, and sends real `execute` transactions whose signatures cover the message the account
computes (chain id, account, nonce, call). ECDSA signatures come from `cast wallet sign`.

SLH-DSA-SHA2-128-24 (h = 22, d = 1) needs a 2^22-leaf tree per key and is too slow to sign with
the pure-Python reference package. Its verifier is measured with a random signature of the right
length: the verifier runs the full verification path and only the final root comparison fails, so
its gas equals that of a valid signature. The account rows for this set are composed from that
verifier measurement and the account overhead measured on the other sets (column `source`).

Usage (from gasbench/):
    forge build --offline --use $(which solc-0.8.28)   # or plain `forge build` with network
    python tools/measure.py                            # starts anvil, writes results/*.csv
"""
import csv
import hashlib
import json
import os
import pathlib
import statistics
import subprocess
import sys
import time

import slhdsa.lowlevel.slhdsa as low
from slhdsa.lowlevel.parameters import Sha2_1Parameter

ROOT = pathlib.Path(__file__).resolve().parents[1]
RPC = "http://127.0.0.1:8545"
RELAYER = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"   # anvil key 0
OWNER_KEY = "0x59c6995e998f97a71a0063f4ef2f0ba5e9ae1e01d7cc0b5c84b3b30d8d6c1f1b"  # any test key
ENV = dict(os.environ, PATH=os.path.expanduser("~/.foundry/bin") + ":" + os.environ["PATH"])
N_TX = 5                 # transactions per account; the first one also creates the nonce slot

SETS = {   # name: (h, d, a, k, lg w)
    "SLH-DSA-SHA2-128s": (63, 7, 12, 14, 4),
    "SLH-DSA-SHA2-128f": (66, 22, 6, 33, 4),
    "WA-ordinary": (18, 3, 9, 18, 2),
    "WA-high": (20, 2, 12, 14, 2),
}
COMPOSED = {"SLH-DSA-SHA2-128-24": (22, 1, 24, 6, 2)}
MODES = {"ECDSA": 0, "PQ": 1, "AND": 2, "OR": 3}


def sh(*args: str) -> str:
    return subprocess.run(args, capture_output=True, text=True, check=True, env=ENV,
                          cwd=ROOT).stdout.strip()


def param(h, d, a, k, lgw):
    m = (k * a + 7) // 8 + (h - h // d + 7) // 8 + (h // d + 7) // 8
    return Sha2_1Parameter(0, 16, h, d, h // d, a, k, lgw, m)


def siglen(h, d, a, k, lgw):
    len1 = (128 + lgw - 1) // lgw
    x, lg = len1 * ((1 << lgw) - 1), 0
    while x > 1:
        x >>= 1
        lg += 1
    return (1 + k * (a + 1) + h + d * (len1 + lg // lgw + 1)) * 16


def tokens(data: str) -> tuple[int, int]:
    b = bytes.fromhex(data[2:])
    z = b.count(0)
    return z + 4 * (len(b) - z), len(b)


def deploy(contract: str, sig: str, *args: str) -> str:
    art = json.load(open(ROOT / f"out/{contract}.sol/{contract}.json"))
    enc = sh("cast", "abi-encode", sig, *args)
    out = sh("cast", "send", "--rpc-url", RPC, "--private-key", RELAYER, "--json", "--create",
             art["bytecode"]["object"] + enc[2:])
    return json.loads(out)["contractAddress"]


def send(to: str, data: str) -> dict:
    rc = json.loads(sh("cast", "send", "--rpc-url", RPC, "--private-key", RELAYER, "--json",
                       to, data))
    tok, nbytes = tokens(data)
    gas = int(rc["gasUsed"], 16)
    return {"status": int(rc["status"], 16), "gas_used": gas, "calldata_bytes": nbytes,
            "tokens": tok, "floor_binds": int(gas == 21000 + 10 * tok),
            "exec_gas": gas - 21000 - 4 * tok}


def ecdsa(h: str) -> bytes:
    return bytes.fromhex(sh("cast", "wallet", "sign", "--no-hash", "--private-key", OWNER_KEY,
                            h)[2:])


def main() -> None:
    global OWNER
    OWNER = sh("cast", "wallet", "address", "--private-key", OWNER_KEY)
    anvil = subprocess.Popen(["anvil", "--hardfork", "prague", "--silent", "--gas-limit",
                              "60000000"], env=ENV)
    time.sleep(2)
    rows, direct = [], []
    try:
        dummy_verifier = None
        for name, prm in {**SETS, **COMPOSED}.items():
            t0 = time.time()
            verifier = deploy("SlhDsaVerifierSha",
                              "constructor(uint256,uint256,uint256,uint256,uint256)",
                              *map(str, prm))
            dummy_verifier = dummy_verifier or verifier
            if name in COMPOSED:
                # verifier path with a random signature (rejected only at the root comparison)
                rnd = hashlib.shake_256(name.encode()).digest(siglen(*prm) + 32)
                msg, sig, pk = rnd[:32], rnd[32:], hashlib.sha256(b"pk").digest()
                data = sh("cast", "calldata", "verify(bytes,bytes,bytes32,bytes32)",
                          "0x" + msg.hex(), "0x" + sig.hex(), "0x" + pk[:16].hex() + "00" * 16,
                          "0x" + pk[16:].hex() + "00" * 16)
                direct.append({"set": name, "valid": 0, **send(verifier, data)})
                print(name, "verifier path measured", flush=True)
                continue
            par = param(*prm)
            sk, (seed, root) = low.keygen(par)
            pq = "0x" + seed.hex() + root.hex()
            for mode, code in MODES.items():
                acct = deploy("HybridAccount", "constructor(address,address,uint8,bytes32)",
                              OWNER, verifier, str(code), pq)
                for i in range(N_TX):
                    path = mode
                    if mode == "OR":
                        path = "OR-classical" if i % 2 == 0 else "OR-pq"
                    h = sh("cast", "call", "--rpc-url", RPC, acct,
                           "messageHash(uint256,address,uint256,bytes)(bytes32)", str(i),
                           "0x" + "00" * 20, "0", "0x")
                    hb = bytes.fromhex(h[2:])
                    need_pq = path in ("PQ", "AND", "OR-pq")
                    s_pq = low.sign(hb, sk, par, randomize=False) if need_pq else b""
                    sig = {"ECDSA": lambda: ecdsa(h), "PQ": lambda: s_pq,
                           "AND": lambda: ecdsa(h) + s_pq,
                           "OR-classical": lambda: b"\x00" + ecdsa(h),
                           "OR-pq": lambda: b"\x01" + s_pq}[path]()
                    data = sh("cast", "calldata", "execute(address,uint256,bytes,bytes)",
                              "0x" + "00" * 20, "0", "0x", "0x" + sig.hex())
                    r = send(acct, data)
                    assert r["status"] == 1, (name, path, i)
                    rows.append({"set": name, "mode": mode, "path": path, "nonce": i,
                                 "source": "measured", **r})
                    if path == "PQ":
                        vd = sh("cast", "calldata", "verify(bytes,bytes,bytes32,bytes32)", h,
                                "0x" + s_pq.hex(), "0x" + seed.hex() + "00" * 16,
                                "0x" + root.hex() + "00" * 16)
                        direct.append({"set": name, "valid": 1, **send(verifier, vd)})
            print(name, "done in %.0fs" % (time.time() - t0), flush=True)
        compose(rows, direct)
    finally:
        anvil.terminate()
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    for fname, data in (("account_gas.csv", rows), ("verifier_gas.csv", direct)):
        with open(out / fname, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0].keys()))
            w.writeheader()
            w.writerows(data)


def compose(rows: list[dict], direct: list[dict]) -> None:
    """Add 128-24 account rows: its verifier execution gas plus the measured account overhead."""
    steady = [r for r in rows if r["nonce"] >= 1]
    pq_exec = {s: statistics.mean(r["exec_gas"] for r in steady if r["set"] == s
                                  and r["path"] == "PQ") for s in SETS}
    v_exec = {s: statistics.mean(d["exec_gas"] for d in direct if d["set"] == s) for s in SETS}
    overhead = statistics.mean(pq_exec[s] - v_exec[s] for s in SETS)
    ecdsa_extra = statistics.mean(
        statistics.mean(r["exec_gas"] for r in steady if r["set"] == s and r["path"] == "AND")
        - pq_exec[s] for s in SETS)
    or_pq_extra = statistics.mean(
        statistics.mean(r["exec_gas"] for r in steady if r["set"] == s and r["path"] == "OR-pq")
        - pq_exec[s] for s in SETS)
    for name, prm in COMPOSED.items():
        ve = statistics.mean(d["exec_gas"] for d in direct if d["set"] == name)
        L = siglen(*prm)
        for path, extra, nsig in (("PQ", 0, L), ("AND", ecdsa_extra, 65 + L),
                                  ("OR-pq", or_pq_extra, 1 + L)):
            data = sh("cast", "calldata", "execute(address,uint256,bytes,bytes)",
                      "0x" + "00" * 20, "0", "0x", "0x" + "ab" * nsig)
            tok, nbytes = tokens(data)
            e = ve + overhead + extra
            gas = 21000 + max(4 * tok + e, 10 * tok)
            mode = path.split("-")[0]
            rows.append({"set": name, "mode": mode, "path": path, "nonce": 1,
                         "source": "composed", "status": 1, "gas_used": round(gas),
                         "calldata_bytes": nbytes, "tokens": tok,
                         "floor_binds": int(10 * tok > 4 * tok + e), "exec_gas": round(e)})


if __name__ == "__main__":
    sys.exit(main())
