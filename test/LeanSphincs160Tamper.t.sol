// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {LeanSphincs160, LeanSphincs160Verifier} from "../src/LeanSphincs160Verifier.sol";
import {ForkTest} from "./ForkTest.sol";
import {LeanSphincs160Legacy} from "./LeanSphincs160Legacy.sol";
import {LeanSphincsTestSigner} from "./LeanSphincsTestSigner.sol";

/// @dev Negative tests on a signature made by the test signer, so they need no fixture.
contract LeanSphincs160TamperTest is ForkTest {
    uint256 private constant SIZE = 6772;
    bytes32 private constant DIGEST = keccak256("tamper");

    LeanSphincs160Verifier private verifier;
    LeanSphincs160Legacy private legacy;
    bytes private validPk;
    bytes private validSig;

    function setUp() public fork {
        verifier = new LeanSphincs160Verifier();
        legacy = new LeanSphincs160Legacy();
        LeanSphincsTestSigner.Key memory key = _key(1);
        validPk = abi.encodePacked(key.p, key.root);
        validSig = LeanSphincsTestSigner.sign(key, DIGEST);
        require(validSig.length == SIZE, "signature size");
    }

    function _key(uint256 i) private pure returns (LeanSphincsTestSigner.Key memory) {
        return LeanSphincsTestSigner.keygen(keccak256(abi.encode("tamper", i)), bytes20(uint160(i)));
    }

    function _verify(bytes memory pk, bytes32 digest, bytes memory sig) private view returns (bool ok) {
        ok = verifier.verify(pk, digest, sig);
        require(ok == legacy.verify(pk, digest, sig), "verifiers disagree");
    }

    function _resize(bytes memory data, uint256 length) private pure returns (bytes memory out) {
        out = new bytes(length);
        uint256 kept = length < data.length ? length : data.length;
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(data, 32), kept)
        }
    }

    function testValidSignature() public fork {
        require(_verify(validPk, DIGEST, validSig), "valid signature rejected");
    }

    /// The signed message is "CALSHR01" || digest, bound to R, P, the root and the leanSPHINCS-160 context.
    function testFuzzMessageDomain(bytes20 p, bytes20 root, bytes20 r, bytes32 digest) public fork {
        bytes memory message = abi.encodePacked(r, p, root, hex"0012", "leanSPHINCS:160-v1", "CALSHR01", digest);
        require(message.length == 120, "message size");
        require(LeanSphincs160.messageDigest(p, root, r, digest) == uint256(keccak256(message)), "message domain");
    }

    function testWrongPublicKey() public fork {
        bytes memory pk = validPk;
        bytes memory sig = validSig;
        for (uint256 i; i < 40; ++i) {
            pk[i] ^= 0x80;
            require(!_verify(pk, DIGEST, sig), "key bit");
            pk[i] ^= 0x80;
        }
        LeanSphincsTestSigner.Key memory other = _key(2);
        require(!_verify(abi.encodePacked(other.p, other.root), DIGEST, sig), "other key");
        require(!_verify(new bytes(40), DIGEST, sig), "zero key");
        require(_verify(pk, DIGEST, sig), "restored key");
    }

    function testWrongPublicKeyLength() public fork {
        uint256[6] memory lengths = [uint256(0), 20, 39, 41, 64, 80];
        for (uint256 i; i < lengths.length; ++i) {
            require(!_verify(_resize(validPk, lengths[i]), DIGEST, validSig), "key length");
        }
    }

    function testWrongDigestBits() public fork {
        bytes memory pk = validPk;
        bytes memory sig = validSig;
        for (uint256 i; i < 256; i += 15) {
            require(!_verify(pk, DIGEST ^ bytes32(uint256(1) << i), sig), "digest bit");
        }
    }

    function testFuzzWrongDigest(bytes32 digest) public fork {
        require(_verify(validPk, digest, validSig) == (digest == DIGEST), "digest");
    }

    function testFuzzBitFlip(uint16 offset, uint8 bit) public fork {
        bytes memory sig = validSig;
        sig[offset % SIZE] ^= bytes1(uint8(1 << (bit % 8)));
        require(!_verify(validPk, DIGEST, sig), "mutation accepted");
    }

    /// Flips bits at the start, middle and end of every section of the signature.
    function testBitFlipsInEverySection() public fork {
        bytes memory pk = validPk;
        bytes memory sig = validSig;
        // R, FORS, then the counter, chain values and path of each hypertree layer.
        uint256[12] memory bounds = [uint256(0), 20, 3760, 3764, 4564, 4664, 4668, 5468, 5568, 5572, 6372, 6772];
        for (uint256 i; i + 1 < bounds.length; ++i) {
            uint256 last = bounds[i + 1] - 1;
            uint256[3] memory at = [bounds[i], (bounds[i] + last) / 2, last];
            for (uint256 j; j < at.length; ++j) {
                sig[at[j]] ^= 0x01;
                require(!_verify(pk, DIGEST, sig), "low bit");
                sig[at[j]] ^= 0x81;
                require(!_verify(pk, DIGEST, sig), "high bit");
                sig[at[j]] ^= 0x80;
            }
        }
        require(_verify(pk, DIGEST, sig), "restored signature");
    }

    function testFuzzWrongSignatureLength(uint16 length) public fork {
        require(_verify(validPk, DIGEST, _resize(validSig, length)) == (length == SIZE), "signature length");
    }

    function testTruncatedAndTrailingBytes() public fork {
        bytes memory pk = validPk;
        bytes memory sig = validSig;
        require(!_verify(pk, DIGEST, ""), "empty");
        require(!_verify(pk, DIGEST, _resize(sig, SIZE - 1)), "one byte short");
        require(!_verify(pk, DIGEST, _resize(sig, SIZE - 32)), "one word short");
        require(!_verify(pk, DIGEST, bytes.concat(sig, hex"00")), "trailing zero");
        require(!_verify(pk, DIGEST, bytes.concat(sig, hex"ff")), "trailing byte");
        require(!_verify(pk, DIGEST, bytes.concat(sig, bytes32(0))), "trailing word");
        require(!_verify(pk, DIGEST, bytes.concat(sig, sig)), "two signatures");
    }
}
