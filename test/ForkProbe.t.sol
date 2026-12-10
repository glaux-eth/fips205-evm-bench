// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";

/// @dev Reports the hardfork that Foundry executed, using two independent Osaka behaviours.
/// The Python runners compare the report with the profile name, so an ignored hardfork setting fails.
contract ForkProbeTest is Test {
    address constant CLZ_PROBE = address(0xC1A0);
    address constant MODEXP = address(0x05);

    function testReportExecutedFork() external {
        // PUSH1 1, CLZ, PUSH0, MSTORE, PUSH1 32, PUSH0, RETURN. CLZ (EIP-7939) is undefined before Osaka.
        vm.etch(CLZ_PROBE, hex"60011e5f5260205ff3");
        (bool clzOk, bytes memory clzOut) = CLZ_PROBE.staticcall{gas: 100_000}("");
        bool hasClz = clzOk && clzOut.length == 32 && abi.decode(clzOut, (uint256)) == 255;

        // EIP-7823 rejects MODEXP inputs whose base exceeds 1,024 bytes from Osaka onwards.
        bytes memory input = abi.encodePacked(uint256(1025), uint256(0), uint256(1), new bytes(1025), hex"07");
        (bool modexpOk,) = MODEXP.staticcall{gas: 1_000_000}(input);

        assertEq(hasClz, !modexpOk, "inconsistent Osaka signals");
        console2.log(hasClz ? "FORK osaka" : "FORK prague");
    }
}
