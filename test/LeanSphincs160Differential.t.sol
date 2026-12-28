// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ILeanSphincsVerifier} from "../src/ILeanSphincsVerifier.sol";
import {LeanSphincs160, LeanSphincs160Verifier} from "../src/LeanSphincs160Verifier.sol";
import {ForkTest} from "./ForkTest.sol";
import {LeanSphincs160Legacy} from "./LeanSphincs160Legacy.sol";
import {LeanSphincsTestSigner} from "./LeanSphincsTestSigner.sol";

/// @dev Every comparison sends the same calldata to both verifiers and requires identical return data.
contract LeanSphincs160DifferentialTest is ForkTest {
    string private constant KAT = "test/fixtures/upstream_leansphincs_kat.json";
    uint256 private constant SIZE = 6772;

    LeanSphincs160Verifier private verifier;
    LeanSphincs160Legacy private legacy;

    function setUp() public fork {
        verifier = new LeanSphincs160Verifier();
        legacy = new LeanSphincs160Legacy();
    }

    // ---------------------------------------------------------------- helpers

    function _comparePayload(bytes memory payload) private view returns (bool) {
        (bool expectedOk, bytes memory expected) = address(legacy).staticcall(payload);
        (bool ok, bytes memory result) = address(verifier).staticcall(payload);
        require(ok == expectedOk && keccak256(result) == keccak256(expected), "different result");
        require(ok && result.length == 32, "verifier reverted");
        return abi.decode(result, (bool));
    }

    function _compare(bytes memory pk, bytes32 digest, bytes memory sig) private view returns (bool) {
        return _comparePayload(abi.encodeCall(ILeanSphincsVerifier.verify, (pk, digest, sig)));
    }

    function _kat() private view returns (bytes memory pk, bytes32 digest, bytes memory sig) {
        string memory json = vm.readFile(KAT);
        pk = vm.parseJsonBytes(json, ".pk");
        digest = bytes32(vm.parseJsonBytes(json, ".digest"));
        sig = vm.parseJsonBytes(json, ".sig");
        require(pk.length == 40 && sig.length == SIZE, "KAT shape");
    }

    function _key(uint256 i) private pure returns (LeanSphincsTestSigner.Key memory) {
        return LeanSphincsTestSigner.keygen(keccak256(abi.encode("differential", i)), bytes20(uint160(i + 1)));
    }

    function _topLeaf(LeanSphincsTestSigner.Key memory key, bytes32 digest, bytes memory sig)
        private
        pure
        returns (uint256)
    {
        bytes20 r;
        assembly ("memory-safe") {
            r := shl(96, shr(96, mload(add(sig, 32))))
        }
        uint256 d = LeanSphincs160.messageDigest(key.p, key.root, r, digest);
        return LeanSphincs160.hypertreeIndex(d) >> 10;
    }

    // ---------------------------------------------------------------- against the previous verifier

    function testDifferentialUpstreamKat() public fork {
        (bytes memory pk, bytes32 digest, bytes memory sig) = _kat();
        require(_compare(pk, digest, sig), "upstream KAT rejected");
        require(!_compare(pk, digest ^ bytes32(uint256(1)), sig), "digest");
        require(!_compare(new bytes(39), digest, sig), "short key");
        require(!_compare(bytes.concat(pk, hex"00"), digest, sig), "long key");
        require(!_compare(pk, digest, new bytes(SIZE - 1)), "short signature");
        require(!_compare(pk, digest, bytes.concat(sig, hex"00")), "long signature");
        for (uint256 i; i < 40; ++i) {
            pk[i] ^= 0x01;
            require(!_compare(pk, digest, sig), "key bit");
            pk[i] ^= 0x01;
        }
        // Both ends of every section of the signature.
        uint16[14] memory at = [uint16(0), 19, 20, 3759, 3760, 3763, 4563, 4564, 4664, 5468, 5568, 6371, 6372, 6771];
        for (uint256 i; i < at.length; ++i) {
            sig[at[i]] ^= 0x80;
            require(!_compare(pk, digest, sig), "signature bit");
            sig[at[i]] ^= 0x80;
        }
        require(_compare(pk, digest, sig), "restored KAT");
    }

    function testFuzzDifferentialMutation(uint16 offset, uint8 bit) public fork {
        (bytes memory pk, bytes32 digest, bytes memory sig) = _kat();
        sig[offset % SIZE] ^= bytes1(uint8(1 << (bit % 8)));
        require(!_compare(pk, digest, sig), "mutation accepted");
    }

    function testFuzzDifferentialRandom(bytes32 seed, bytes20 p, bytes20 root, bytes32 digest) public fork {
        bytes memory sig = new bytes(SIZE);
        for (uint256 i; i < SIZE; i += 32) {
            bytes32 word = keccak256(abi.encode(seed, i));
            assembly ("memory-safe") {
                // The allocation is rounded up to 6,784 bytes, which the last word fills exactly.
                mstore(add(add(sig, 32), i), word)
            }
        }
        require(!_compare(abi.encodePacked(p, root), digest, sig), "junk accepted");
    }

    /// Several independent keys sign the same digest.
    function testDifferentialSeveralSigners() public fork {
        bytes32 digest = keccak256("several signers");
        bytes memory previous = new bytes(40);
        for (uint256 i; i < 4; ++i) {
            LeanSphincsTestSigner.Key memory key = _key(i);
            bytes memory pk = abi.encodePacked(key.p, key.root);
            bytes memory sig = LeanSphincsTestSigner.sign(key, digest);
            require(_compare(pk, digest, sig), "signature rejected");
            require(!_compare(previous, digest, sig), "other signer");
            require(!_compare(pk, ~digest, sig), "other digest");
            sig[1693 * i] ^= 0x01;
            require(!_compare(pk, digest, sig), "tampered signature");
            previous = pk;
        }
    }

    /// Alternating high top-tree windows cover every bit 5..19 of the 20-bit top-tree leaf in both 0 and 1 states.
    function testDifferentialHighHypertreeIndices() public fork {
        uint256 mask5to19 = 0xFFFE0;
        uint256[2] memory windows = [uint256(0xAAAA0), uint256(0x55540)];
        uint256 seenOnes;
        uint256 seenZeros;
        for (uint256 w; w < windows.length; ++w) {
            uint256 baseLeaf = windows[w];
            LeanSphincsTestSigner.Key memory key = LeanSphincsTestSigner.keygen(
                keccak256(abi.encode("high-hypertree", baseLeaf)), bytes20(uint160(baseLeaf + 1)), baseLeaf
            );
            bytes memory pk = abi.encodePacked(key.p, key.root);
            bytes32 digest = keccak256(abi.encode("high-hypertree-digest", baseLeaf));
            bytes memory sig = LeanSphincsTestSigner.sign(key, digest);

            uint256 topLeaf = _topLeaf(key, digest, sig);
            require((topLeaf & ~uint256(31)) == baseLeaf, "top leaf window");
            seenOnes |= topLeaf;
            seenZeros |= ~topLeaf;

            require(_compare(pk, digest, sig), "high index rejected");
            require(!_compare(pk, digest ^ bytes32(uint256(1)), sig), "tampered digest");

            pk[0] ^= 0x01;
            require(!_compare(pk, digest, sig), "tampered seed");
            pk[0] ^= 0x01;
            pk[39] ^= 0x01;
            require(!_compare(pk, digest, sig), "tampered root");
            pk[39] ^= 0x01;

            // Tamper every sibling in the 20-level top-tree authentication path.
            for (uint256 z; z < 20; ++z) {
                uint256 offset = 6372 + 20 * z;
                sig[offset] ^= 0x80;
                require(!_compare(pk, digest, sig), "tampered top path");
                sig[offset] ^= 0x80;
            }
            require(_compare(pk, digest, sig), "restored high index");
        }
        require((seenOnes & mask5to19) == mask5to19 && (seenZeros & mask5to19) == mask5to19, "bit 5..19 coverage");
    }

    /// Fuzzes aligned 32-leaf windows across the full 20-bit top-tree leaf index space [0, 2^20).
    function testFuzzDifferentialHypertreeIndex(uint16 rawWindow, bytes32 digest) public fork {
        uint256 baseLeaf = (uint256(rawWindow) & 0x7fff) << 5;
        LeanSphincsTestSigner.Key memory key = LeanSphincsTestSigner.keygen(
            keccak256(abi.encode("fuzz-hypertree", baseLeaf, digest)), bytes20(uint160(baseLeaf + 1)), baseLeaf
        );
        bytes memory pk = abi.encodePacked(key.p, key.root);
        bytes memory sig = LeanSphincsTestSigner.sign(key, digest);

        uint256 topLeaf = _topLeaf(key, digest, sig);
        require((topLeaf & ~uint256(31)) == baseLeaf, "top leaf window");
        require(_compare(pk, digest, sig), "high index rejected");
        require(!_compare(pk, digest ^ bytes32(uint256(1)), sig), "tampered digest");

        uint256 pathOffset = 6372 + 20 * (5 + ((baseLeaf >> 5) % 15));
        sig[pathOffset] ^= 0x01;
        require(!_compare(pk, digest, sig), "tampered top path");
    }

    /// The signer completes every chain and path, so a sum of 374 or 376 fails the digit-sum check alone.
    function testDifferentialDigitSumPerLayer() public fork {
        LeanSphincsTestSigner.Key memory key = _key(0);
        bytes memory pk = abi.encodePacked(key.p, key.root);
        bytes32 digest = keccak256("digit sums");
        for (uint256 layer; layer < 3; ++layer) {
            for (uint256 sum = 374; sum <= 376; ++sum) {
                uint256[3] memory sums = [uint256(375), 375, 375];
                sums[layer] = sum;
                bytes memory sig = LeanSphincsTestSigner.sign(key, digest, sums);
                require(_compare(pk, digest, sig) == (sum == 375), "digit sum");
            }
        }
    }

    /// Nonzero ABI padding after the key and the signature must not cause a rejection.
    function testDifferentialDirtyPadding() public fork {
        (bytes memory pk, bytes32 digest, bytes memory sig) = _kat();
        bytes memory payload = abi.encodeCall(ILeanSphincsVerifier.verify, (pk, digest, sig));
        require(payload.length == 7012, "layout");
        // The key ends at 132 + 40 and is padded to 196. The signature ends at 228 + 6772.
        for (uint256 i = 172; i < 196; ++i) {
            payload[i] = 0xff;
        }
        for (uint256 i = 7000; i < 7012; ++i) {
            payload[i] = 0xff;
        }
        require(_comparePayload(payload), "dirty padding rejected");
    }

    // ---------------------------------------------------------------- WOTS+C against a plain Solidity model

    /// P, address and message are zero, so only the four-byte big-endian counter changes the digits.
    function compareWots(bytes calldata proof, uint256 expectedSum) external pure returns (uint256 seen) {
        uint256 sum;
        bytes20 expected;
        (sum, seen, expected) = _modelWots(proof);
        require(sum == expectedSum, "counter");
        (bool ok, bytes20 node) = LeanSphincs160.wotsWithTable(LeanSphincs160.chainTable(), 0, 0, 0, 20, proof);
        require(ok == (sum == 375), "digit sum");
        require(node == (ok ? expected : bytes20(0)), "WOTS+C node");
    }

    function _modelWots(bytes calldata proof) private pure returns (uint256 sum, uint256 seen, bytes20 node) {
        bytes32 digits = keccak256(abi.encodePacked(bytes20(0), uint176(7 << 96), bytes20(0), proof[:4]));
        bytes memory ends;
        for (uint256 i; i < 40; ++i) {
            uint256 digit = (uint256(digits) >> (252 - 4 * i)) & 15;
            sum += digit;
            seen |= 1 << digit;
            bytes20 end = _modelChain(i, digit, bytes20(proof[4 + 20 * i:24 + 20 * i]));
            ends = bytes.concat(ends, end);
        }
        node = bytes20(keccak256(abi.encodePacked(bytes20(0), uint176(1 << 96), ends)));
    }

    function _modelChain(uint256 chain, uint256 digit, bytes20 value) private pure returns (bytes20) {
        for (uint256 step = digit; step < 15; ++step) {
            value = bytes20(keccak256(abi.encodePacked(bytes20(0), uint176((chain << 32) | step), value)));
        }
        return value;
    }

    /// Together these two counters start chains at every digit from 0 to 15.
    function testFuzzWotsChainEndpoints(bytes32[25] calldata chains) public fork {
        uint256 seen = this.compareWots(abi.encodePacked(uint32(2877), chains), 375);
        seen |= this.compareWots(abi.encodePacked(uint32(4330), chains), 375);
        require(seen == 0xffff, "digit coverage");
    }

    function testWotsDigitSumBoundaries() public fork {
        bytes memory chains = new bytes(800);
        this.compareWots(abi.encodePacked(uint32(2175), chains), 374);
        this.compareWots(abi.encodePacked(uint32(2877), chains), 375);
        this.compareWots(abi.encodePacked(uint32(70), chains), 376);
    }
}
