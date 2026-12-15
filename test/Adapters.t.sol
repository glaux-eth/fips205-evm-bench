// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {CommonBase} from "forge-std/Base.sol";
import {console2} from "forge-std/console2.sol";
import {GlauxSlhVerifier} from "../src/vendor/GlauxSlhVerifier.sol";
import {ISlhVerifier} from "../contracts/arc/ISlhVerifier.sol";
import {IArcSlhPrecompile, ARC_SLH_PRECOMPILE} from "../contracts/arc/IArcSlhPrecompile.sol";
import {ArcIPQ} from "../adapters/ArcIPQ.sol";
import {Draft8538Raw} from "../adapters/Draft8538Raw.sol";
import {GlauxPure} from "../adapters/GlauxPure.sol";
import {CorpusTest, ArcZero6Fixture, Draft8538Fixture} from "./helpers/BenchFixtures.sol";

/// @dev Each call is measured in a fresh frame, so corpus parsing does not affect memory expansion.
contract WireMeter is CommonBase {
    function sample(address target, bytes memory input)
        external
        view
        returns (bool ok, bytes memory result, uint256 execution)
    {
        (ok, result) = target.staticcall(input);
        // All sampled verifier calls are static and therefore accrue no storage refunds.
        execution = vm.lastCallGas().gasTotalUsed;
    }
}

abstract contract AdapterTestBase is CorpusTest {
    ISlhVerifier internal solidityVerifier;
    ArcZero6Fixture internal arcTarget;
    Draft8538Fixture internal rawTarget;
    GlauxPure internal glaux;
    ArcIPQ internal arc;
    Draft8538Raw internal draft;
    WireMeter internal meter;

    function setUp() external {
        solidityVerifier = ISlhVerifier(address(new GlauxSlhVerifier()));
        arcTarget = installArc();
        rawTarget = new Draft8538Fixture();
        glaux = new GlauxPure(solidityVerifier);
        arc = new ArcIPQ();
        draft = new Draft8538Raw(address(rawTarget));
        meter = new WireMeter();
    }
}

contract AdapterEdgeCasesTest is AdapterTestBase {
    function testWireSizesAndRawTruncation() external {
        Vector memory v = fixture("pure-empty", "openssl-message-32");
        assertEq(abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, v.ctx, v.message, v.sig)).length, 8196);
        assertEq(abi.encodeCall(IArcSlhPrecompile.verifySlhDsaSha2128s, (v.pk, v.message, v.sig)).length, 8132);
        assertEq(abi.encodePacked(v.pk, v.sig, v.message).length, 7920);
        assertEq(address(solidityVerifier).code.length, 2058);
        assertEq(address(solidityVerifier).codehash, 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039);

        bytes memory truncated = new bytes(7887);
        (bool ok, bytes memory result) = address(rawTarget).staticcall(truncated);
        assertTrue(ok);
        assertEq(result, abi.encode(false));
    }

    function testRejectSameLengthPublicKeyRootMutation() external {
        Vector memory v = fixture("pure-empty", "openssl-message-32");
        v.pk[31] ^= 0x01;
        v.expected = false;
        register(arcTarget, solidityVerifier, v);
        assertFalse(glaux.verifyPure(v.pk, v.ctx, v.message, v.sig));
        (bool supported, bool valid) = arc.verify(v.pk, v.ctx, v.message, v.sig);
        assertTrue(supported);
        assertFalse(valid);
        (supported, valid) = draft.verify(v.pk, v.ctx, v.message, v.sig);
        assertTrue(supported);
        assertFalse(valid);
    }

    function testEmptyAccountAndNonCanonicalReturnAreUnsupported() external {
        Vector memory v = fixture("pure-empty", "openssl-message-32");
        vm.etch(ARC_SLH_PRECOMPILE, "");
        (bool supported, bool valid) = arc.verify(v.pk, v.ctx, v.message, v.sig);
        assertFalse(supported || valid);
        vm.etch(ARC_SLH_PRECOMPILE, hex"60025f5260205ff3"); // Returns word 2.
        (supported, valid) = arc.verify(v.pk, v.ctx, v.message, v.sig);
        assertFalse(supported || valid);
        vm.etch(address(rawTarget), hex"60015f5260405ff3"); // Returns 64 bytes.
        (supported, valid) = draft.verify(v.pk, v.ctx, v.message, v.sig);
        assertFalse(supported || valid);
    }
}

contract AdaptersTest is AdapterTestBase {
    function testPureEmptyCorpus() external {
        checkCorpus("pure-empty");
    }

    function testPureContextCorpus() external {
        checkCorpus("pure-context");
    }

    function testDomainNegativesCorpus() external {
        checkCorpus("domain-negatives");
    }

    function testMalformedCorpus() external {
        checkCorpus("malformed");
    }

    function checkCorpus(string memory group) internal {
        string memory path = string.concat("corpus/", group, ".jsonl");
        uint256 count;
        while (true) {
            string memory line = vm.readLine(path);
            if (bytes(line).length == 0) break;
            Vector memory v = decode(line);
            checkPure(v);
            checkArc(v);
            checkDraft(v);
            ++count;
        }
        vm.closeFile(path);
        assertGt(count, 0);
    }

    function checkPure(Vector memory v) internal view {
        bool valid = glaux.verifyPure(v.pk, v.ctx, v.message, v.sig);
        assertEq(valid, v.expected, v.id);
        bytes memory input = abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, v.ctx, v.message, v.sig));
        measure(v, "GlauxPure", address(solidityVerifier), input, true, valid);
    }

    function checkArc(Vector memory v) internal {
        bool supported = v.ctx.length == 0 && v.pk.length == 32 && v.sig.length == 7856;
        if (supported) register(arcTarget, solidityVerifier, v);
        (bool answered, bool valid) = arc.verify(v.pk, v.ctx, v.message, v.sig);
        assertEq(answered, supported, v.id);
        assertEq(valid, supported && v.expected, v.id);
        bytes memory input;
        if (v.ctx.length == 0) {
            input = abi.encodeCall(IArcSlhPrecompile.verifySlhDsaSha2128s, (v.pk, v.message, v.sig));
        }
        measure(v, "ArcIPQ", ARC_SLH_PRECOMPILE, input, answered, valid);
    }

    function checkDraft(Vector memory v) internal view {
        bool supported = v.ctx.length == 0 && v.pk.length == 32 && v.sig.length == 7856;
        (bool answered, bool valid) = draft.verify(v.pk, v.ctx, v.message, v.sig);
        assertEq(answered, supported, v.id);
        assertEq(valid, supported && v.expected, v.id);
        bytes memory input;
        if (supported) input = abi.encodePacked(v.pk, v.sig, v.message);
        measure(v, "Draft8538Raw", address(rawTarget), input, answered, valid);
    }

    function measure(
        Vector memory v,
        string memory transport,
        address target,
        bytes memory input,
        bool adapterSupported,
        bool adapterValid
    ) internal view {
        bool supported;
        bool valid;
        uint256 execution;
        if (input.length != 0) {
            (bool ok, bytes memory result, uint256 gasUsed) = meter.sample(target, input);
            execution = gasUsed;
            if (ok) {
                assertEq(result.length, 32, v.id);
                uint256 verdict = abi.decode(result, (uint256));
                assertLt(verdict, 2, v.id);
                supported = true;
                valid = verdict == 1;
            } else {
                assertEq(result, abi.encodeWithSelector(ArcZero6Fixture.InvalidLength.selector), v.id);
            }
        }
        assertEq(supported, adapterSupported, v.id);
        assertEq(valid, adapterValid, v.id);
        console2.log(
            string.concat(
                "BENCH ",
                v.id,
                " ",
                transport,
                " ",
                supported ? "1" : "0",
                " ",
                valid ? "1" : "0",
                " ",
                vm.toString(input.length),
                " ",
                vm.toString(execution),
                " ",
                vm.toString(sha256(input))
            )
        );
    }
}
