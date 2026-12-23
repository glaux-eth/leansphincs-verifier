// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ILeanSphincsVerifier} from "../src/ILeanSphincsVerifier.sol";

/// @title Previous leanSPHINCS-160 verifier, kept as the oracle for differential tests
/// @notice Reference verifier for `"CALSHR01" || digest` leanSPHINCS-160 signatures.
/// Stateless, makes no external calls and returns false for wrong lengths and invalid signatures.
/// @dev Signature layout, 6,772 bytes:
///      0  randomizer R (20)
///     20  17 FORS openings of 220 bytes: secret (20), then 10 siblings (200)
///   3760  layer 0: WOTS+C counter (4), 40 chain values (800), 5 siblings (100)
///   4664  layer 1: as layer 0
///   5568  layer 2: WOTS+C counter (4), 40 chain values (800), 20 siblings (400)
///
/// Every tweakable hash is keccak256(P || ADRSc || data)[:20]. ADRSc is held as a right-aligned 176-bit
/// integer: layer << 168 | tree << 104 | type << 96 | keypair << 64 | word2 << 32 | word3.
/// Nodes are left-aligned words whose low 96 bits may be dirty. Later writes or the hash length
/// always exclude those bits.
///
/// Nothing is allocated, so the free pointer stays at 0x80 and these buffers lie above it:
///   0x080  message hash input, then the 62-byte chain step input
///   0x0c0  P || ADRSc || children: tree nodes, FORS leaves and WOTS+C digits. P is written once.
///   0x140  P || ADRSc || 17 FORS roots, or P || ADRSc || 40 chain ends
contract LeanSphincs160Legacy is ILeanSphincsVerifier {
    function verify(bytes calldata pk, bytes32 digest, bytes calldata proof) external pure override returns (bool ok) {
        if (pk.length != 40 || proof.length != 6772) return false;
        assembly ("memory-safe") {
            // Climbs from a node to its root. path..end holds the siblings, lowest first.
            // adrs carries the node type with word2 = word3 = 0. index is the leaf position.
            function climb(adrs, index, node, path, end) -> root {
                for {} lt(path, end) { path := add(path, 20) } {
                    let sibling := calldataload(path)
                    let right := and(index, 1)
                    index := shr(1, index)
                    adrs := add(adrs, 0x100000000)
                    mstore(0xd4, shl(80, or(adrs, index)))
                    switch right
                    case 0 {
                        mstore(0xea, node)
                        mstore(0xfe, sibling)
                    }
                    default {
                        mstore(0xea, sibling)
                        mstore(0xfe, node)
                    }
                    node := keccak256(0xc0, 82)
                }
                root := node
            }

            // Recovers a WOTS+C leaf, or returns zero if the 40 digits do not sum to 375.
            function wots(seed, adrs, message, sig) -> leaf {
                mstore(0xd4, shl(80, or(adrs, shl(96, 7))))
                mstore(0xea, message)
                mstore(0xfe, calldataload(sig))
                let digits := keccak256(0xc0, 66)
                {
                    // Add nibbles in byte lanes, then in 16-bit lanes. The lane total is at most 600,
                    // and 2^16 = 1 mod 65535, so the remainder is the digit sum.
                    // div(not(0), 17) = 0x0f0f.. and div(not(0), 257) = 0x00ff00ff..
                    let n := shr(96, digits)
                    n := add(and(n, div(not(0), 17)), and(shr(4, n), div(not(0), 17)))
                    n := add(and(n, div(not(0), 257)), and(shr(8, n), div(not(0), 257)))
                    if iszero(eq(mod(n, 0xffff), 375)) { leave }
                }

                // Word 0 of a chain step is P and ADRSc[0:12]. Word 1 is ADRSc[12:22] and the 20-byte
                // value, so word2 (the chain) counts in units of 2^208 and word3 (the step) of 2^176.
                mstore(0x80, or(seed, shr(80, adrs)))
                mstore(0x140, seed)
                mstore(0x154, shl(80, or(adrs, shl(96, 1))))
                let prefix := shl(176, adrs)
                sig := add(sig, 4)
                for { let out := 0x16a } lt(out, 0x48a) { out := add(out, 20) } {
                    let x := calldataload(sig)
                    let n := shr(252, digits)
                    let w := or(prefix, shl(176, n))
                    // Exactly 15 - digit steps, unrolled by the bits of that count.
                    n := sub(15, n)
                    if and(n, 8) {
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                    }
                    if and(n, 4) {
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                    }
                    if and(n, 2) {
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                        w := add(w, shl(176, 1))
                    }
                    if and(n, 1) {
                        mstore(0xa0, or(w, shr(80, x)))
                        x := keccak256(0x80, 62)
                    }
                    mstore(out, x)
                    digits := shl(4, digits)
                    prefix := add(prefix, shl(208, 1))
                    sig := add(sig, 20)
                }
                leaf := keccak256(0x140, 842)
            }

            // Recovers the FORS public key signed by the bottom hypertree layer.
            function fors(seed, d, sig) -> root {
                let adrs := or(shl(104, and(shr(48, d), 0x1ffffff)), shl(64, and(shr(40, d), 31)))
                mstore(0x140, seed)
                mstore(0x154, shl(80, or(adrs, shl(96, 4))))
                adrs := or(adrs, shl(96, 3))
                let out := 0x16a
                for { let i := 0 } lt(i, 17) { i := add(i, 1) } {
                    let leaf := or(shl(10, i), and(shr(sub(246, mul(10, i)), d), 1023))
                    mstore(0xd4, shl(80, or(adrs, leaf)))
                    mstore(0xea, calldataload(sig))
                    let node := keccak256(0xc0, 62)
                    let end := add(sig, 220)
                    mstore(out, climb(adrs, leaf, node, add(sig, 20), end))
                    out := add(out, 20)
                    sig := end
                }
                root := keccak256(0x140, 382)
            }

            // Recovers the top root through layers of height 5, 5 and 20, or returns zero.
            function hypertree(seed, index, node, sig) -> root {
                let height := 5
                for { let layer := 0 } lt(layer, 3) { layer := add(layer, 1) } {
                    if eq(layer, 2) { height := 20 }
                    let leaf := and(index, sub(shl(height, 1), 1))
                    index := shr(height, index)
                    let adrs := or(shl(168, layer), shl(104, index))
                    node := wots(seed, or(adrs, shl(64, leaf)), node, sig)
                    if iszero(node) { leave }
                    sig := add(sig, 804)
                    let end := add(sig, mul(20, height))
                    node := climb(or(adrs, shl(96, 2)), leaf, node, sig, end)
                    sig := end
                }
                root := node
            }

            // R || P || root || 0x0012 || "leanSPHINCS:160-v1" || "CALSHR01" || digest
            calldatacopy(0x80, proof.offset, 20)
            calldatacopy(0x94, pk.offset, 40)
            mstore(0xbc, shl(240, 0x0012))
            mstore(0xbe, "leanSPHINCS:160-v1CALSHR01")
            mstore(0xd8, digest)
            let d := keccak256(0x80, 120)

            let seed := shl(96, shr(96, calldataload(pk.offset)))
            mstore(0xc0, seed)
            let node := fors(seed, d, add(proof.offset, 20))
            let index := or(shl(5, and(shr(48, d), 0x1ffffff)), and(shr(40, d), 31))
            node := hypertree(seed, index, node, add(proof.offset, 3760))
            // A zero node marks a failed digit sum and must not match a key whose root is zero.
            ok := and(iszero(iszero(node)), eq(shr(96, node), shr(96, calldataload(add(pk.offset, 20)))))
        }
    }
}
