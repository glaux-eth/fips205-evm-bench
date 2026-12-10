// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @title SLH-DSA-SHA2-128s Pure verification interface
/// @notice The external surface of `GlauxSlhVerifier` (FIPS 205 Algorithm 24). The pure-Solidity verifier,
/// the Arc dual-path adapter and the consumers of either share this one call shape.
/// @dev Implementations return false for malformed lengths and may revert when no verdict can be produced.
/// Callers treat a revert as "not verified".
interface ISlhVerifier {
    /// @param pk The 32-byte public key, PK.seed || PK.root (16 bytes each).
    /// @param ctx The context string, at most 255 bytes.
    /// @param m The message, of arbitrary byte length.
    /// @param sig The 7,856-byte signature.
    /// @return Whether the signature is valid for the key, context and message.
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool);
}
