// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface ISlhDsa {
    function verify(bytes calldata msg, bytes calldata sig, bytes32 pkSeed, bytes32 pkRoot)
        external view returns (bool);
}

/// @title Minimal smart account with classical, post-quantum and hybrid authorization
/// @notice The account authorizes a call with one of four rules, fixed at deployment:
///         ECDSA   secp256k1 signature of the owner (the "wrapped" classical mode)
///         PQ      SLH-DSA signature under the stored public key
///         AND     both signatures over the same message (sig = ecdsa65 || slhdsa)
///         OR      either signature (sig = 0x00 || ecdsa65, or 0x01 || slhdsa)
///         The signed message binds chain id, account, nonce and the call. The SLH-DSA public key
///         (PK.seed || PK.root, 16 bytes each) is packed in one storage slot. Verification uses a
///         shared verifier contract, as a deployed account would.
contract HybridAccount {
    enum Mode { ECDSA, PQ, AND, OR }

    address public immutable owner;
    ISlhDsa public immutable verifier;
    Mode public immutable mode;
    bytes32 public pq;          // PK.seed (high 16 bytes) || PK.root (low 16 bytes)
    uint256 public nonce;

    error Unauthorized();

    constructor(address owner_, ISlhDsa verifier_, Mode mode_, bytes32 pq_) {
        owner = owner_;
        verifier = verifier_;
        mode = mode_;
        pq = pq_;
    }

    function messageHash(uint256 n, address to, uint256 value, bytes calldata data)
        public view returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, address(this), n, to, value, keccak256(data)));
    }

    function execute(address to, uint256 value, bytes calldata data, bytes calldata sig) external {
        uint256 n = nonce;
        if (!_auth(messageHash(n, to, value, data), sig)) revert Unauthorized();
        unchecked { nonce = n + 1; }
        if (to != address(0)) {
            (bool ok, bytes memory ret) = to.call{value: value}(data);
            if (!ok) assembly { revert(add(ret, 32), mload(ret)) }
        }
    }

    function _auth(bytes32 h, bytes calldata sig) internal view returns (bool) {
        Mode m = mode;
        if (m == Mode.ECDSA) return _ecdsa(h, sig);
        if (m == Mode.PQ) return _pq(h, sig);
        if (m == Mode.AND) return sig.length > 65 && _ecdsa(h, sig[:65]) && _pq(h, sig[65:]);
        if (sig.length == 0) return false;
        return sig[0] == 0x00 ? _ecdsa(h, sig[1:]) : _pq(h, sig[1:]);
    }

    function _ecdsa(bytes32 h, bytes calldata s) internal view returns (bool) {
        if (s.length != 65) return false;
        bytes32 r = bytes32(s[0:32]);
        bytes32 ss = bytes32(s[32:64]);
        uint8 v = uint8(s[64]);
        address a = ecrecover(h, v, r, ss);
        return a != address(0) && a == owner;
    }

    function _pq(bytes32 h, bytes calldata s) internal view returns (bool) {
        bytes32 k = pq;
        bytes32 seed = k & 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000;
        bytes32 root = k << 128;
        return verifier.verify(abi.encodePacked(h), s, seed, root);
    }

    receive() external payable {}
}
