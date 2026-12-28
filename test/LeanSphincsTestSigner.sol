// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice TEST ONLY. Produces leanSPHINCS-160 signatures that a conforming verifier accepts, so tests can
/// sign any digest with fresh keys. Never use it for real keys.
/// @dev Upstream's STANDARD profile keeps 2^10 leaves of the top tree and replaces the other subtrees by
/// surrogate nodes. This signer does the same with an aligned 2^5-leaf window starting at `baseLeaf`. It
/// derives secrets with Keccak-256 instead of SHAKE256. It also uses arbitrary siblings in FORS and in the
/// two lower layers, whose roots are only signed, never committed in advance. A key is therefore insecure and
/// differs from the upstream key of the same seed, but its signatures satisfy every verification equation.
library LeanSphincsTestSigner {
    struct Key {
        bytes32 secret;
        bytes20 p;
        bytes20 root;
        uint256 baseLeaf;
        bytes32[] leaves;
    }

    uint256 private constant KEPT_LEAVES = 32;
    // Layer 2, tree 0, node type 2.
    uint256 private constant TOP_TREE = (2 << 168) | (2 << 96);

    function keygen(bytes32 secret, bytes20 p) internal pure returns (Key memory) {
        return keygen(secret, p, 0);
    }

    function keygen(bytes32 secret, bytes20 p, uint256 baseLeaf) internal pure returns (Key memory key) {
        require((baseLeaf & (KEPT_LEAVES - 1)) == 0 && baseLeaf < (1 << 20), "baseLeaf");
        key.secret = secret;
        key.p = p;
        key.baseLeaf = baseLeaf;
        key.leaves = new bytes32[](KEPT_LEAVES);
        for (uint256 i; i < KEPT_LEAVES; ++i) {
            (, bytes20 leaf) = _wots(secret, p, (uint256(2) << 168) | ((baseLeaf + i) << 64), 0);
            key.leaves[i] = leaf;
        }
        key.root = _climb(p, TOP_TREE, baseLeaf, bytes20(key.leaves[0]), _topPath(key, baseLeaf), 0, 20);
    }

    /// @notice Signs "CALSHR01" || digest.
    function sign(Key memory key, bytes32 digest) internal pure returns (bytes memory) {
        return sign(key, digest, [uint256(375), 375, 375]);
    }

    /// @notice As above, with a chosen WOTS+C digit sum per layer. For any sum other than 375 the signature
    /// still leads to the key's root, so only the digit-sum check can reject it.
    function sign(Key memory key, bytes32 digest, uint256[3] memory sums) internal pure returns (bytes memory sig) {
        sig = _filler(key.secret, digest);
        (bytes20 randomizer, uint256 d) = _randomizer(key, digest);
        _write(sig, 0, abi.encodePacked(randomizer));
        uint256 index = (((d >> 48) & 0x1ffffff) << 5) | ((d >> 40) & 31);
        _write(sig, 6372, _topPath(key, index >> 10));
        bytes20 node = _fors(key.p, index, d, sig);
        for (uint256 layer; layer < 3; ++layer) {
            node = _layer(key, sig, layer, index, node, sums[layer]);
            index >>= 5;
        }
        require(node == key.root, "test signer");
    }

    function _hash(bytes20 p, uint256 adrs, bytes memory data) private pure returns (bytes20) {
        return bytes20(keccak256(abi.encodePacked(p, uint176(adrs), data)));
    }

    function _at(bytes memory data, uint256 offset) private pure returns (bytes20 value) {
        assembly ("memory-safe") {
            value := shl(96, shr(96, mload(add(add(data, 32), offset))))
        }
    }

    function _write(bytes memory out, uint256 offset, bytes memory data) private pure {
        require(offset + data.length <= out.length, "write");
        assembly ("memory-safe") {
            mcopy(add(add(out, 32), offset), add(data, 32), mload(data))
        }
    }

    /// @dev Fills the whole signature. What sign() does not overwrite serves as FORS openings and siblings.
    function _filler(bytes32 secret, bytes32 digest) private pure returns (bytes memory sig) {
        sig = new bytes(6772);
        for (uint256 i; i < 6772; i += 32) {
            bytes32 word = keccak256(abi.encode(secret, digest, i));
            assembly ("memory-safe") {
                // The allocation is rounded up to 6,784 bytes, which the last word fills exactly.
                mstore(add(add(sig, 32), i), word)
            }
        }
    }

    /// @dev Searches for a randomizer whose top-tree leaf lies in [baseLeaf, baseLeaf + 31], about 2^15 tries.
    function _randomizer(Key memory key, bytes32 digest) private pure returns (bytes20 randomizer, uint256 d) {
        bytes memory message =
            abi.encodePacked(bytes20(0), key.p, key.root, hex"0012", "leanSPHINCS:160-v1", "CALSHR01", digest);
        require(message.length == 120, "message");
        uint256 window = key.baseLeaf >> 5;
        uint256 r;
        assembly ("memory-safe") {
            let ptr := add(message, 32)
            let low := mload(ptr)
            for { r := 1 } 1 { r := add(r, 1) } {
                mstore(ptr, or(low, shl(96, r)))
                d := keccak256(ptr, 120)
                // index >> 10 is (d >> 53) & 0xfffff, so its high 15 window bits are (d >> 58) & 0x7fff.
                if eq(and(shr(58, d), 0x7fff), window) { break }
            }
        }
        randomizer = bytes20(uint160(r));
    }

    /// @dev Finds the least counter whose 40 digits have the given sum, about 2^11 tries for 375.
    function _counter(bytes20 p, uint256 adrs, bytes20 message, uint256 sum)
        private
        pure
        returns (uint256 counter, bytes32 digits)
    {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, p)
            mstore(add(buf, 20), shl(80, or(adrs, shl(96, 7))))
            mstore(add(buf, 42), message)
            for {} 1 { counter := add(counter, 1) } {
                mstore(add(buf, 62), shl(224, counter))
                digits := keccak256(buf, 66)
                let n := shr(96, digits)
                n := add(and(n, div(not(0), 17)), and(shr(4, n), div(not(0), 17)))
                n := add(and(n, div(not(0), 257)), and(shr(8, n), div(not(0), 257)))
                if eq(mod(n, 0xffff), sum) { break }
            }
        }
    }

    /// @return values The chain values at the given digits, 800 bytes.
    /// @return leaf The compressed one-time public key.
    function _wots(bytes32 secret, bytes20 p, uint256 adrs, bytes32 digits)
        private
        pure
        returns (bytes memory values, bytes20 leaf)
    {
        // Word-sized writes overrun 800 bytes by 12, so allocate one more word and trim the lengths.
        values = new bytes(832);
        bytes memory ends = new bytes(832);
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, p)
            for { let i := 0 } lt(i, 40) { i := add(i, 1) } {
                mstore(0x00, secret)
                mstore(0x20, or(adrs, shl(32, i)))
                let x := keccak256(0x00, 0x40)
                for { let j := 0 } 1 { j := add(j, 1) } {
                    if eq(j, shr(252, digits)) { mstore(add(add(values, 32), mul(i, 20)), x) }
                    if eq(j, 15) { break }
                    mstore(add(buf, 20), shl(80, or(adrs, or(shl(32, i), j))))
                    mstore(add(buf, 42), x)
                    x := keccak256(buf, 62)
                }
                mstore(add(add(ends, 32), mul(i, 20)), x)
                digits := shl(4, digits)
            }
            mstore(values, 800)
            mstore(ends, 800)
        }
        leaf = _hash(p, adrs | (1 << 96), ends);
    }

    /// @dev path holds height siblings of 20 bytes from offset at, lowest first.
    function _climb(bytes20 p, uint256 adrs, uint256 index, bytes20 node, bytes memory path, uint256 at, uint256 height)
        private
        pure
        returns (bytes20)
    {
        for (uint256 z = 1; z <= height; ++z) {
            bytes20 sibling = _at(path, at + 20 * (z - 1));
            bytes memory children =
                ((index >> (z - 1)) & 1) == 0 ? abi.encodePacked(node, sibling) : abi.encodePacked(sibling, node);
            node = _hash(p, adrs | (z << 32) | (index >> z), children);
        }
        return node;
    }

    function _topPath(Key memory key, uint256 leaf) private pure returns (bytes memory path) {
        require(leaf >= key.baseLeaf && leaf < key.baseLeaf + KEPT_LEAVES, "leaf");
        uint256 local = leaf - key.baseLeaf;
        bytes32[] memory level = new bytes32[](KEPT_LEAVES);
        for (uint256 i; i < KEPT_LEAVES; ++i) {
            level[i] = key.leaves[i];
        }
        for (uint256 z; z < 5; ++z) {
            path = bytes.concat(path, bytes20(level[(local >> z) ^ 1]));
            uint256 baseNode = key.baseLeaf >> (z + 1);
            for (uint256 i; i < (16 >> z); ++i) {
                bytes memory children = abi.encodePacked(bytes20(level[2 * i]), bytes20(level[2 * i + 1]));
                level[i] = _hash(key.p, TOP_TREE | ((z + 1) << 32) | (baseNode + i), children);
            }
        }
        for (uint256 z = 5; z < 20; ++z) {
            path = bytes.concat(path, bytes20(keccak256(abi.encode(key.secret, "surrogate", z))));
        }
    }

    function _fors(bytes20 p, uint256 index, uint256 d, bytes memory sig) private pure returns (bytes20) {
        uint256 adrs = ((index >> 5) << 104) | ((index & 31) << 64);
        bytes memory roots;
        for (uint256 i; i < 17; ++i) {
            uint256 leaf = (i << 10) | ((d >> (246 - 10 * i)) & 1023);
            bytes20 node = _hash(p, adrs | (3 << 96) | leaf, abi.encodePacked(_at(sig, 20 + 220 * i)));
            node = _climb(p, adrs | (3 << 96), leaf, node, sig, 40 + 220 * i, 10);
            roots = bytes.concat(roots, node);
        }
        return _hash(p, adrs | (4 << 96), roots);
    }

    /// @dev Signs node at one hypertree layer and returns the root of that layer's tree.
    function _layer(Key memory key, bytes memory sig, uint256 layer, uint256 index, bytes20 node, uint256 sum)
        private
        pure
        returns (bytes20)
    {
        uint256 height = layer == 2 ? 20 : 5;
        uint256 at = 3760 + 904 * layer;
        uint256 adrs = (layer << 168) | ((index >> height) << 104);
        index &= (1 << height) - 1;
        node = _signNode(key, adrs | (index << 64), node, sig, at, sum);
        return _climb(key.p, adrs | (2 << 96), index, node, sig, at + 804, height);
    }

    function _signNode(Key memory key, uint256 adrs, bytes20 message, bytes memory sig, uint256 at, uint256 sum)
        private
        pure
        returns (bytes20 leaf)
    {
        (uint256 counter, bytes32 digits) = _counter(key.p, adrs, message, sum);
        bytes memory values;
        (values, leaf) = _wots(key.secret, key.p, adrs, digits);
        _write(sig, at, abi.encodePacked(uint32(counter), values));
    }
}
