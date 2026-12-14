// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {console2} from "forge-std/console2.sol";
import {ISlhVerifier} from "../contracts/arc/ISlhVerifier.sol";
import {CorpusTest} from "./helpers/BenchFixtures.sol";
import {WireMeter} from "./Adapters.t.sol";

/// @dev Optional same-ABI comparison. See docs/evmhash-compact.md for the pinned runtime.
contract EvmhashCompactTest is CorpusTest, WireMeter {
    address internal constant COMPACT = address(0xE0C0);

    function testCompactFixture() external {
        vm.skip(!vm.envExists("EVMHASH_COMPACT_RUNTIME"), "optional EVMHASH v0.1.0 runtime");
        bytes memory runtime = vm.envBytes("EVMHASH_COMPACT_RUNTIME");
        assertEq(sha256(runtime), 0xcdb18f2c0267c29eec31e4d2c688e7199e139721cac31e44620d211a7cfbdf8b);
        vm.etch(COMPACT, runtime);

        Vector memory v = fixture("pure-empty", "openssl-message-32");
        bytes memory input = abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, v.ctx, v.message, v.sig));
        assertEq(sha256(input), 0xcd011d86c845d21f28eb5f14df3c47dada74c584e9f731b42352f9a1637a6c3a);
        uint256 execution = checkCompact(input, true);
        assertEq(execution, 560_745);
        console2.log("E0Compact openssl-message-32 verifier gas", execution);

        // Keep lengths and signature fixed. A failed call is not a valid rejection.
        v.message[0] ^= 0x01;
        checkCompact(abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, v.ctx, v.message, v.sig)), false);
    }

    function checkCompact(bytes memory input, bool expected) internal view returns (uint256) {
        (bool ok, bytes memory result, uint256 execution) = this.sample(COMPACT, input);
        assertTrue(ok);
        assertEq(result, abi.encode(expected));
        return execution;
    }
}
