// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ILeanSphincsVerifier} from "../src/ILeanSphincsVerifier.sol";
import {LeanSphincs160Verifier} from "../src/LeanSphincs160Verifier.sol";
import {ForkTest} from "./ForkTest.sol";
import {LeanSphincsTestSigner} from "./LeanSphincsTestSigner.sol";

/// @dev Properties of the deployed bytecode. scripts/check-runtime.sh also compares the two builds.
contract LeanSphincs160RuntimeTest is ForkTest {
    event log_named_uint(string key, uint256 val);

    uint256 private constant EIP170_LIMIT = 24576;
    uint256 private constant MAX_GAS = 100000;

    // CLZ, SLOAD, SSTORE, GAS, TLOAD, TSTORE, CREATE, CALL, CALLCODE, DELEGATECALL, CREATE2, STATICCALL,
    // SELFDESTRUCT.
    bytes private constant FORBIDDEN = hex"1e54555a5c5df0f1f2f4f5faff";

    LeanSphincs160Verifier private verifier;

    function setUp() public fork {
        verifier = new LeanSphincs160Verifier();
    }

    function testRuntimeSize() public fork {
        uint256 size = address(verifier).code.length;
        emit log_named_uint("runtime bytes", size);
        require(size > 0 && size <= EIP170_LIMIT, "runtime size");
    }

    function testRuntimeOpcodes() public fork {
        bytes memory forbidden = FORBIDDEN;
        uint256 mask;
        for (uint256 i; i < forbidden.length; ++i) {
            mask |= uint256(1) << uint8(forbidden[i]);
        }
        bytes memory code = address(verifier).code;
        require(code.length > 0, "no code");
        for (uint256 i; i < code.length; ++i) {
            uint256 op = uint8(code[i]);
            require(((mask >> op) & 1) == 0, "forbidden opcode");
            // Skip the immediate bytes of PUSH1 to PUSH32.
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f;
            }
        }
    }

    /// Gas used inside the verifier's call frame, without calldata, base transaction or account access cost.
    function testExecutionGas() public fork {
        LeanSphincsTestSigner.Key memory key = LeanSphincsTestSigner.keygen(keccak256("gas"), bytes20(uint160(1)));
        bytes32 digest = keccak256("gas digest");
        bytes memory pk = abi.encodePacked(key.p, key.root);
        bytes memory sig = LeanSphincsTestSigner.sign(key, digest);
        bytes memory payload = abi.encodeCall(ILeanSphincsVerifier.verify, (pk, digest, sig));
        (bool success, bytes memory result) = address(verifier).staticcall(payload);
        uint256 used = vm.lastCallGas().gasTotalUsed;
        require(success && abi.decode(result, (bool)), "valid signature rejected");
        emit log_named_uint("verify execution gas", used);
        require(used <= MAX_GAS, "gas regression");
    }
}
