// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev Accepts only a successful static call returning exactly one canonical boolean word.
library BoolStaticCall {
    function call(address target, uint256 gasLimit, bytes memory input)
        internal
        view
        returns (bool answered, bool valid)
    {
        assembly ("memory-safe") {
            let ok := staticcall(gasLimit, target, add(input, 0x20), mload(input), 0, 0x20)
            let word := mload(0)
            answered := and(and(ok, eq(returndatasize(), 0x20)), lt(word, 2))
            valid := and(answered, word)
        }
    }
}
