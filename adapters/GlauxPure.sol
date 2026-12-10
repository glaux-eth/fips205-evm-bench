// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhVerifier} from "../contracts/arc/ISlhVerifier.sol";

/// @notice Four-argument ABI transport to the pinned Glaux verifier.
contract GlauxPure is ISlhVerifier {
    ISlhVerifier public immutable VERIFIER;

    constructor(ISlhVerifier verifier) {
        VERIFIER = verifier;
    }

    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return VERIFIER.verifyPure(pk, ctx, m, sig);
    }
}
