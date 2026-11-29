"""EVM gas for classical, post-quantum and hybrid authorization.

Unit of account: transaction gas. A quantum-aware account is a smart account (ERC-4337, or an
EOA delegated with EIP-7702) whose validation code verifies the signatures carried in calldata.
The classical baseline is a native EOA transfer, whose ECDSA signature sits in the transaction
envelope and is covered by the 21,000 base cost.

Calldata pricing (EIP-2028, EIP-7623, EIP-7976, draft EIP-8311): a nonzero byte is 4 tokens and a
zero byte 1 token; the standard cost is 4 gas per token plus execution gas, and the floor is
`floor` gas per token. Gas = 21,000 + max(standard + execution, floor). Signature bytes are
random, so they are treated as nonzero.

Verification execution gas is the fit measured in hbs-workload (main/gasbench, receipt gasUsed of
optimized Yul verifiers on a local Prague chain):
    exec = G0 + g * sv + c * chains     (SHA-256 precompile: G0 = 37,906, g = 363.2, c = 70.1)
G0 was measured with the public key and the message passed in calldata.

The smart-account overhead (nonce, message hash, decoding, the call to a shared verifier) is
measured with gasbench/src/HybridAccount.sol. Not included (identical across smart-account
modes): the ERC-4337 EntryPoint and bundler overhead and the call payload. Calldata counts the
signature bytes only; ABI framing adds about 230 mostly-zero bytes (about 0.3k gas) to every
smart-account mode.
"""
from .schemes import Scheme

TX_BASE = 21_000
STD_PER_TOKEN = 4
TOKENS_NONZERO = 4
FLOOR_PER_TOKEN = {"pectra": 10, "glamsterdam": 16, "eip8311": 24}   # 40, 64, 96 gas per byte

ECRECOVER = 3_000
SLOAD_COLD = 2_100
SSTORE_NEW = 20_000 + 2_100          # zero to nonzero, cold slot
SSTORE_UPDATE_WARM = 2_900           # nonzero to nonzero, slot already read
SHA256_FIT = (37_906, 363.2, 70.1)   # G0, gas per compression, gas per WOTS chain

# Smart-account overhead, measured with gasbench/src/HybridAccount.sol (receipts on a local Prague
# chain, steady state with an existing nonce slot; gasbench/results/account_gas.csv):
ACCOUNT_BASE = 7_182        # nonce read and update, message hash, ABI decoding (ECDSA exec - 3,000)
PQ_CALL = 2_760             # call to the shared verifier (cold account access, ABI encoding)
PQ_COPY_PER_BYTE = 0.233    # copying the signature into the verifier call
SELECTOR = 386              # OR mode: reading the path byte and slicing the signature


def tx_gas(nonzero_bytes: int, exec_gas: float, regime: str = "pectra") -> float:
    tokens = TOKENS_NONZERO * nonzero_bytes
    std = STD_PER_TOKEN * tokens + exec_gas
    floor = FLOOR_PER_TOKEN[regime] * tokens
    return TX_BASE + max(std, floor)


def floor_binds(nonzero_bytes: int, exec_gas: float, regime: str) -> bool:
    tokens = TOKENS_NONZERO * nonzero_bytes
    return FLOOR_PER_TOKEN[regime] * tokens > STD_PER_TOKEN * tokens + exec_gas


def pq_exec(q: Scheme, pk_in_storage: bool = True) -> float:
    g0, g, c = SHA256_FIT
    e = g0 + g * q.sv + c * q.chains
    return e + (SLOAD_COLD if pk_in_storage else 0)


def pq_calldata(q: Scheme, pk_in_storage: bool = True) -> int:
    return q.sig + (0 if pk_in_storage else q.pk)


def verifier_direct(q: Scheme) -> tuple[int, float]:
    """Transaction straight to the verifier with key and message in calldata (hbs-workload)."""
    return pq_calldata(q, False), pq_exec(q, False)


def pq_via_account(q: Scheme) -> float:
    """Execution gas of the PQ check inside the account, without the account base."""
    return pq_exec(q, True) + PQ_CALL + PQ_COPY_PER_BYTE * q.sig


# ---------------------------------------------------------------- per-transaction costs
def native_eoa() -> float:
    return TX_BASE


def account_classical(c: Scheme, or_path: bool = False) -> tuple[int, float]:
    """Smart account validating ECDSA (wrapped mode, or the OR mode's classical path)."""
    return c.sig + or_path, ACCOUNT_BASE + ECRECOVER + (SELECTOR if or_path else 0)


def account_pq(q: Scheme, or_path: bool = False) -> tuple[int, float]:
    return q.sig + or_path, ACCOUNT_BASE + pq_via_account(q) + (SELECTOR if or_path else 0)


def account_and(c: Scheme, q: Scheme) -> tuple[int, float]:
    """Both signatures over the same message; both must verify."""
    b, e = account_pq(q)
    return b + c.sig, e + ECRECOVER + SELECTOR


def commit_tx(regime: str = "pectra") -> float:
    """One-time registration of a 32-byte commitment to a future PQ key (dormant mode)."""
    return tx_gas(32, SSTORE_NEW, regime)


def migrate_tx(q: Scheme, regime: str = "pectra") -> float:
    """Activation: read the commitment, reveal the PQ key that opens it, verify one PQ signature
    and overwrite the commitment slot with the key."""
    b = q.sig + q.pk
    e = (ACCOUNT_BASE + pq_exec(q, pk_in_storage=False) + PQ_CALL + PQ_COPY_PER_BYTE * q.sig
         + SLOAD_COLD + SSTORE_UPDATE_WARM)
    return tx_gas(b, e, regime)
