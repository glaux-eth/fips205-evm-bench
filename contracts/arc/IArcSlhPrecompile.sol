// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev Arc's SLH-DSA-SHA2-128s verification precompile.
address constant ARC_SLH_PRECOMPILE = 0x1800000000000000000000000000000000000004;

/// @notice Circle Arc's Pure SLH-DSA-SHA2-128s interface with empty context.
interface IArcSlhPrecompile {
    function verifySlhDsaSha2128s(bytes calldata vk, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool);
}
