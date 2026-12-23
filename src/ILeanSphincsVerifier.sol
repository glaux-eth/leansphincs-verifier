// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Stateless leanSPHINCS-160 signature verifier interface.
/// @dev The selector equals that of ERC-7913 verify(bytes,bytes32,bytes), but this interface returns a
/// Boolean. Callers must require the exact word 1, which an ERC-7913 magic value does not satisfy.
interface ILeanSphincsVerifier {
    /// @param pk 40 bytes, P || root.
    /// @param digest The signed message is the 40 bytes "CALSHR01" || digest.
    /// @param proof 6,772-byte signature.
    function verify(bytes calldata pk, bytes32 digest, bytes calldata proof) external view returns (bool);
}
