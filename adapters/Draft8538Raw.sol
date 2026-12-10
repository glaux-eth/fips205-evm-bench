// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {BoolStaticCall} from "../contracts/BoolStaticCall.sol";

/// @notice Raw SLH-DSA-SHA2-128s transport for the EIP-8538 draft.
contract Draft8538Raw {
    address public immutable TARGET;

    constructor(address target) {
        TARGET = target;
    }

    /// @return supported Whether an encodable empty-context request produced a canonical verdict.
    /// @return valid Whether the signature verified.
    function verify(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool supported, bool valid)
    {
        if (ctx.length != 0 || pk.length != 32 || sig.length != 7856) return (false, false);
        bytes memory input = abi.encodePacked(pk, sig, m);
        return BoolStaticCall.call(TARGET, gasleft(), input);
    }
}
