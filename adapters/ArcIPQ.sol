// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IArcSlhPrecompile, ARC_SLH_PRECOMPILE} from "../contracts/arc/IArcSlhPrecompile.sol";
import {BoolStaticCall} from "../contracts/BoolStaticCall.sol";

/// @notice Verification transport to Circle Arc's three-argument precompile.
contract ArcIPQ {
    /// @return supported Whether the empty-context request produced a canonical verdict.
    /// @return valid Whether the signature verified.
    function verify(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool supported, bool valid)
    {
        if (ctx.length != 0) return (false, false);
        bytes memory input = abi.encodeCall(IArcSlhPrecompile.verifySlhDsaSha2128s, (pk, m, sig));
        return BoolStaticCall.call(ARC_SLH_PRECOMPILE, gasleft(), input);
    }
}
