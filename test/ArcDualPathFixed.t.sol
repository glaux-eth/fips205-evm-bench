// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {console2} from "forge-std/console2.sol";
import {GlauxSlhVerifier} from "../src/vendor/GlauxSlhVerifier.sol";
import {ISlhVerifier} from "../contracts/arc/ISlhVerifier.sol";
import {IArcSlhPrecompile, ARC_SLH_PRECOMPILE} from "../contracts/arc/IArcSlhPrecompile.sol";
import {ArcDualPathSlhVerifier} from "../contracts/arc/ArcDualPathSlhVerifier.sol";
import {ArcSlhPqModule} from "../contracts/arc/ArcSlhPqModule.sol";
import {CorpusTest, ArcZero6Fixture} from "./helpers/BenchFixtures.sol";

address constant ACCOUNT = address(0xA110);
address constant FACTORY = address(0xA140);
// The first CREATE from FACTORY, using nonce 1.
address constant MODULE = 0x1D19472dbf94A46a94C6b9D89862C4b2d2aE2f32;
address constant RECIPIENT = address(0xA130);

contract ModuleAccountFixture {
    fallback() external payable {
        address target = MODULE;
        assembly ("memory-safe") {
            let buffer := mload(0x40)
            calldatacopy(buffer, 0, calldatasize())
            let ok := delegatecall(gas(), target, buffer, calldatasize(), 0, 0)
            returndatacopy(buffer, 0, returndatasize())
            if iszero(ok) { revert(buffer, returndatasize()) }
            return(buffer, returndatasize())
        }
    }
}

contract ModuleFactoryFixture {
    function deploy(ISlhVerifier verifier, address usdc, bytes32[] memory signers) external returns (ArcSlhPqModule) {
        return new ArcSlhPqModule(verifier, usdc, signers);
    }
}

contract MockUsdc {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (balanceOf[msg.sender] < amount) return false;
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract WrongArcAbi is ISlhVerifier {
    function verifyPure(bytes calldata, bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }
}

abstract contract ArcDualPathTestBase is CorpusTest {
    uint256 constant NATIVE_GAS_LIMIT = 270_000;

    ISlhVerifier internal solidityVerifier;
    ArcDualPathSlhVerifier internal dual;
    Vector internal probe;

    function setUp() external {
        solidityVerifier = ISlhVerifier(address(new GlauxSlhVerifier()));
        Vector memory v = fixture("pure-empty", "openssl-message-32");
        dual = new ArcDualPathSlhVerifier(solidityVerifier, NATIVE_GAS_LIMIT, v.pk, v.message, v.sig);
        probe = v;
    }

    function healthyArc() internal returns (ArcZero6Fixture arc) {
        arc = installArc();
        Vector memory positive = probe;
        register(arc, solidityVerifier, positive);
        positive.message[0] ^= 0x01;
        positive.expected = false;
        register(arc, solidityVerifier, positive);
        assertTrue(dual.nativeHealthy());
    }

    function assertFallsBack() internal {
        Vector memory v = probe;
        // Deploy-time auto-latch must also refuse the current precompile.
        ArcDualPathSlhVerifier fresh =
            new ArcDualPathSlhVerifier(solidityVerifier, NATIVE_GAS_LIMIT, v.pk, v.message, v.sig);
        assertFalse(fresh.nativeLatched());
        assertFalse(dual.nativeLatched());
        assertFalse(dual.nativeHealthy());
        assertFalse(dual.latchNative());
        assertFalse(dual.nativeLatched());
        vm.expectCall(
            address(solidityVerifier), abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, "", v.message, v.sig)), 1
        );
        assertTrue(dual.verifyPure(v.pk, "", v.message, v.sig));
    }
}

contract ArcNativeLatchTest is ArcDualPathTestBase {
    function testHealthyAtDeploymentLatchesImmediately() external {
        healthyArc();
        Vector memory v = probe;
        vm.expectEmit();
        emit ArcDualPathSlhVerifier.NativePrecompileLatched(ARC_SLH_PRECOMPILE);
        ArcDualPathSlhVerifier deployed =
            new ArcDualPathSlhVerifier(solidityVerifier, NATIVE_GAS_LIMIT, v.pk, v.message, v.sig);
        assertTrue(deployed.nativeLatched());
        assertSingleNativeCall(deployed, v);
    }

    function testAnyoneCanLatchAfterActivation() external {
        assertFalse(dual.nativeLatched());
        ArcZero6Fixture arc = healthyArc();
        Vector memory v = fixture("pure-empty", "openssl-leading-zero");
        register(arc, solidityVerifier, v);
        vm.expectEmit(address(dual));
        emit ArcDualPathSlhVerifier.NativePrecompileLatched(ARC_SLH_PRECOMPILE);
        vm.prank(address(0xBEEF));
        assertTrue(dual.latchNative());
        assertTrue(dual.nativeLatched());
        assertSingleNativeCall(dual, v);
    }

    function assertSingleNativeCall(ArcDualPathSlhVerifier verifier, Vector memory v) internal {
        // Match every payload to count both probe vectors as well as the actual request.
        vm.expectCall(ARC_SLH_PRECOMPILE, bytes(""), 1);
        vm.expectCall(address(solidityVerifier), bytes(""), 0);
        assertTrue(verifier.verifyPure(v.pk, v.ctx, v.message, v.sig));
    }

    function testMissingPrecompileCannotLatch() external {
        assertFallsBack();
    }

    function testLostPrecompileFallsBackWithoutClearingLatch() external {
        healthyArc();
        assertTrue(dual.latchNative());
        vm.etch(ARC_SLH_PRECOMPILE, hex"");
        assertFalse(dual.latchNative());
        assertTrue(dual.nativeLatched());

        Vector memory v = probe;
        vm.expectCall(ARC_SLH_PRECOMPILE, bytes(""), 1);
        vm.expectCall(
            address(solidityVerifier), abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, "", v.message, v.sig)), 1
        );
        assertTrue(dual.verifyPure(v.pk, "", v.message, v.sig));
    }
}

contract ArcDualPathFixedTest is ArcDualPathTestBase {
    function testUnlatchedNativeUsesThreeArgumentsAndSavesGas() external {
        Vector memory v = fixture("pure-empty", "openssl-leading-zero");
        bytes memory positive =
            abi.encodeCall(IArcSlhPrecompile.verifySlhDsaSha2128s, (probe.pk, probe.message, probe.sig));
        assertEq(dual.PROBE_POINTER().code, abi.encodePacked(hex"00", positive));
        assertEq(positive[dual.PROBE_FLIP_INDEX()], probe.message[0]);

        uint256 beforeCall = gasleft();
        bool fallbackVerdict = dual.verifyPure(v.pk, "", v.message, v.sig);
        uint256 fallbackGas = beforeCall - gasleft();
        assertTrue(fallbackVerdict);

        ArcZero6Fixture arc = healthyArc();
        register(arc, solidityVerifier, v);
        vm.expectCall(
            ARC_SLH_PRECOMPILE, abi.encodeCall(IArcSlhPrecompile.verifySlhDsaSha2128s, (v.pk, v.message, v.sig)), 1
        );
        vm.mockCallRevert(
            address(solidityVerifier),
            abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, v.ctx, v.message, v.sig)),
            hex"dead"
        );
        beforeCall = gasleft();
        bool verdict = dual.verifyPure(v.pk, "", v.message, v.sig);
        uint256 nativeGas = beforeCall - gasleft();
        assertTrue(verdict);
        assertFalse(dual.nativeLatched());
        assertGt(nativeGas, 3 * 230_006);
        assertLt(nativeGas, fallbackGas);
        console2.log("Dual-path simulated native gas", nativeGas);
        console2.log("Dual-path fallback gas", fallbackGas);
    }

    function testNonemptyContextPreservesPureEncoding() external {
        healthyArc();
        assertTrue(dual.latchNative());
        Vector memory v = fixture("pure-context", "context-255-bound");
        vm.expectCall(
            address(solidityVerifier), abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, v.ctx, v.message, v.sig)), 1
        );
        vm.expectCall(ARC_SLH_PRECOMPILE, bytes(""), 0);
        assertTrue(dual.verifyPure(v.pk, v.ctx, v.message, v.sig));
    }

    function testHealthyTargetWithoutAnswerFallsBack() external {
        healthyArc();
        Vector memory v = fixture("pure-empty", "openssl-message-33");
        vm.expectCall(
            address(solidityVerifier), abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, "", v.message, v.sig)), 1
        );
        assertTrue(dual.verifyPure(v.pk, "", v.message, v.sig));
    }

    function testNativeFalseIsACompleteAnswer() external {
        ArcZero6Fixture arc = healthyArc();
        assertTrue(dual.latchNative());
        Vector memory v = fixture("pure-context", "context-21-stripped");
        register(arc, solidityVerifier, v);
        vm.expectCall(address(solidityVerifier), bytes(""), 0);
        assertFalse(dual.verifyPure(v.pk, "", v.message, v.sig));
    }

    function testRejectsProbeThatFailsPureVerification() external {
        Vector memory v = fixture("pure-context", "context-21-stripped");
        vm.expectRevert(ArcDualPathSlhVerifier.ProbeRejectedByFallback.selector);
        new ArcDualPathSlhVerifier(solidityVerifier, NATIVE_GAS_LIMIT, v.pk, v.message, v.sig);
    }
}

contract ArcFallbackPinTest is ArcDualPathTestBase {
    function testRejectsDelegatedFallbackAtConstruction() external {
        address delegated = address(0x7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(solidityVerifier)));
        Vector memory v = probe;
        vm.expectRevert(ArcDualPathSlhVerifier.BadProbeShape.selector);
        new ArcDualPathSlhVerifier(ISlhVerifier(delegated), NATIVE_GAS_LIMIT, v.pk, v.message, v.sig);
    }

    function testRejectsChangedFallbackCode() external {
        address target = address(solidityVerifier);
        assertEq(dual.VERIFIER_CODEHASH(), target.codehash);
        // Appending a byte changes the code hash while preserving the verifier's verdict.
        vm.etch(target, bytes.concat(target.code, hex"00"));
        Vector memory v = probe;
        assertTrue(solidityVerifier.verifyPure(v.pk, v.ctx, v.message, v.sig));
        vm.expectCall(target, bytes(""), 0);
        assertFalse(dual.verifyPure(v.pk, v.ctx, v.message, v.sig));
    }
}

contract ArcDualPathGuardsTest is ArcDualPathTestBase {
    function testAlwaysTrueFailsHealthCheckAndFallsBack() external {
        vm.etch(ARC_SLH_PRECOMPILE, hex"60015f5260205ff3");
        assertFallsBack();
    }

    function testWrongAbiFailsHealthCheckAndFallsBack() external {
        vm.etch(ARC_SLH_PRECOMPILE, type(WrongArcAbi).runtimeCode);
        assertFallsBack();
    }

    function testAlwaysFalseFailsHealthCheckAndFallsBack() external {
        vm.etch(ARC_SLH_PRECOMPILE, hex"5f5f5260205ff3");
        assertFallsBack();
    }

    function testMalformedLengthsSkipNative() external {
        healthyArc();
        assertTrue(dual.latchNative());
        assertSkipsNative(fixture("malformed", "key-short"));
        assertSkipsNative(fixture("malformed", "signature-long"));
    }

    function assertSkipsNative(Vector memory v) internal {
        vm.expectCall(
            ARC_SLH_PRECOMPILE, abi.encodeCall(IArcSlhPrecompile.verifySlhDsaSha2128s, (v.pk, v.message, v.sig)), 0
        );
        vm.expectCall(
            address(solidityVerifier), abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, v.ctx, v.message, v.sig)), 1
        );
        assertFalse(dual.verifyPure(v.pk, v.ctx, v.message, v.sig));
    }
}

contract ArcDualPathCanonicalReplyTest is ArcDualPathTestBase {
    function testNoncanonicalPositiveWordFailsHealthCheckAndFallsBack() external {
        // Positive probe returns word 3 (truthy under `and(1, word)` if `lt(word, 2)` is dropped); flipped returns 0.
        mockProbeResponses(abi.encode(uint256(3)), abi.encode(uint256(0)));
        assertFallsBack();
    }

    function testNoncanonicalFlippedWordFailsHealthCheckAndFallsBack() external {
        // Positive probe returns 1; flipped returns word 2 (falsy under `and(1, word)` if `lt(word, 2)` is dropped).
        mockProbeResponses(abi.encode(uint256(1)), abi.encode(uint256(2)));
        assertFallsBack();
    }

    function testOversizedReturnFailsHealthCheckAndFallsBack() external {
        // Positive probe returns 64 bytes with word 0 == 1; flipped returns canonical 32-byte 0.
        mockProbeResponses(abi.encode(uint256(1), uint256(0)), abi.encode(uint256(0)));
        assertFallsBack();
    }

    function mockProbeResponses(bytes memory positiveRet, bytes memory flippedRet) internal {
        vm.clearMockedCalls();
        bytes memory pos = abi.encodeCall(IArcSlhPrecompile.verifySlhDsaSha2128s, (probe.pk, probe.message, probe.sig));
        bytes memory neg = bytes.concat(pos);
        neg[dual.PROBE_FLIP_INDEX()] = neg[dual.PROBE_FLIP_INDEX()] ^ bytes1(0x01);
        vm.mockCall(ARC_SLH_PRECOMPILE, pos, positiveRet);
        vm.mockCall(ARC_SLH_PRECOMPILE, neg, flippedRet);
    }

    function testLatchedNoncanonicalAnswerFallsBack() external {
        healthyArc();
        assertTrue(dual.latchNative());
        vm.etch(ARC_SLH_PRECOMPILE, hex"60025f5260205ff3");
        Vector memory v = probe;
        vm.expectCall(ARC_SLH_PRECOMPILE, bytes(""), 1);
        vm.expectCall(
            address(solidityVerifier), abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, "", v.message, v.sig)), 1
        );
        assertTrue(dual.verifyPure(v.pk, "", v.message, v.sig));
        assertTrue(dual.nativeLatched());
    }

    function testLatchedOversizedAnswerFallsBack() external {
        healthyArc();
        assertTrue(dual.latchNative());
        vm.etch(ARC_SLH_PRECOMPILE, hex"60015f5260405ff3");
        Vector memory v = probe;
        vm.expectCall(ARC_SLH_PRECOMPILE, bytes(""), 1);
        vm.expectCall(
            address(solidityVerifier), abi.encodeCall(ISlhVerifier.verifyPure, (v.pk, "", v.message, v.sig)), 1
        );
        assertTrue(dual.verifyPure(v.pk, "", v.message, v.sig));
        assertTrue(dual.nativeLatched());
    }
}

abstract contract ArcSlhPqModuleTestBase is ArcDualPathTestBase {
    address constant USDC = address(0xA150);
    uint256 constant VALID_UNTIL = 2_000_000_000;
    uint256 constant AMOUNT = 25;
    bytes32 constant SIGNED_HASH = keccak256("Arc module ERC-1271 fixture");

    function moduleProof(string memory action) internal returns (ArcSlhPqModule.Proof memory proof, bytes32 digest) {
        Vector memory a = fixture("pure-empty", string.concat("module-", action, "-0"));
        Vector memory b = fixture("pure-empty", string.concat("module-", action, "-1"));
        assertEq(a.message, b.message);
        assertEq(a.ctx.length + b.ctx.length, 0);
        assertTrue(solidityVerifier.verifyPure(a.pk, "", a.message, a.sig));
        assertTrue(solidityVerifier.verifyPure(b.pk, "", b.message, b.sig));
        if (ARC_SLH_PRECOMPILE.code.length != 0) {
            ArcZero6Fixture arc = ArcZero6Fixture(ARC_SLH_PRECOMPILE);
            arc.record(a.pk, a.message, a.sig, true);
            arc.record(b.pk, b.message, b.sig, true);
        }
        bytes32[] memory signers = new bytes32[](2);
        signers[0] = bytes32(a.pk);
        signers[1] = bytes32(b.pk);
        proof = ArcSlhPqModule.Proof(signers, 0, 1, a.sig, b.sig);
        digest = bytes32(a.message);
    }

    function configureModule(address usdc)
        internal
        returns (ArcSlhPqModule account, ArcSlhPqModule.Proof memory proof)
    {
        vm.chainId(31337);
        vm.warp(1_900_000_000);
        bytes32 digest;
        (proof, digest) = moduleProof("transfer");
        address factoryCode = deployCode("ArcDualPathFixed.t.sol:ModuleFactoryFixture");
        vm.etch(FACTORY, factoryCode.code);
        vm.setNonce(FACTORY, 1);
        ArcSlhPqModule module = ModuleFactoryFixture(FACTORY).deploy(ISlhVerifier(address(dual)), usdc, proof.signers);
        assertEq(address(module), MODULE);
        assertEq(module.SELF(), MODULE);
        vm.etch(ACCOUNT, type(ModuleAccountFixture).runtimeCode);
        vm.deal(ACCOUNT, 1 ether);
        account = ArcSlhPqModule(ACCOUNT);
        assertEq(account.arcPqTransferDigest(address(0), RECIPIENT, AMOUNT, 0, VALID_UNTIL), digest);
    }
}

contract ArcSlhPqModuleTest is ArcSlhPqModuleTestBase {
    function testModuleTransferAnd1271Fallback() external {
        exerciseModule(false);
    }

    function testModuleTransferAnd1271Native() external {
        exerciseModule(true);
    }

    function testModuleGuards() external {
        (ArcSlhPqModule account, ArcSlhPqModule.Proof memory proof) = configureModule(USDC);
        vm.expectRevert(ArcSlhPqModule.OnlyDelegatecall.selector);
        ArcSlhPqModule(MODULE).arcPqTransfer(address(0), RECIPIENT, AMOUNT, 0, VALID_UNTIL, proof);
        vm.expectRevert(ArcSlhPqModule.BadNonce.selector);
        account.arcPqTransfer(address(0), RECIPIENT, AMOUNT, 1, VALID_UNTIL, proof);
        vm.expectRevert(ArcSlhPqModule.Expired.selector);
        account.arcPqTransfer(address(0), RECIPIENT, AMOUNT, 0, block.timestamp - 1, proof);
        proof.indexB = 0;
        vm.expectRevert(ArcSlhPqModule.DuplicateSigner.selector);
        account.arcPqTransfer(address(0), RECIPIENT, AMOUNT, 0, VALID_UNTIL, proof);
        proof.indexB = 1;
        proof.signers[0] = bytes32(uint256(1));
        vm.expectRevert(ArcSlhPqModule.BadSignerSet.selector);
        account.arcPqTransfer(address(0), RECIPIENT, AMOUNT, 0, VALID_UNTIL, proof);
        assertEq(account.arcPqNonce(), 0);
        assertEq(account.isValidSignature(SIGNED_HASH, ""), bytes4(0xffffffff));
    }

    function exerciseModule(bool nativePath) internal {
        if (nativePath) healthyArc();
        (ArcSlhPqModule account, ArcSlhPqModule.Proof memory transfer) = configureModule(USDC);
        (ArcSlhPqModule.Proof memory messageProof, bytes32 digest) = moduleProof("message");
        assertEq(account.arcPqMessageDigest(SIGNED_HASH), digest);

        if (nativePath) vm.expectCall(address(solidityVerifier), bytes(""), 0);
        account.arcPqTransfer(address(0), RECIPIENT, AMOUNT, 0, VALID_UNTIL, transfer);
        assertEq(RECIPIENT.balance, AMOUNT);
        assertEq(ACCOUNT.balance, 1 ether - AMOUNT);
        assertEq(account.arcPqNonce(), 1);
        assertEq(account.isValidSignature(SIGNED_HASH, abi.encode(messageProof)), bytes4(0x1626ba7e));
    }
}

contract ArcModuleSignatureTest is ArcSlhPqModuleTestBase {
    function testRejectsInvalidTransferSignature() external {
        (ArcSlhPqModule account, ArcSlhPqModule.Proof memory proof) = configureModule(USDC);
        bytes32 digest = account.arcPqTransferDigest(address(0), RECIPIENT, AMOUNT, 0, VALID_UNTIL);
        proof.sigA[0] ^= 0x01;
        vm.expectCall(
            address(solidityVerifier),
            abi.encodeCall(
                ISlhVerifier.verifyPure, (abi.encodePacked(proof.signers[0]), "", abi.encodePacked(digest), proof.sigA)
            ),
            1
        );
        vm.expectRevert(ArcSlhPqModule.BadSignature.selector);
        account.arcPqTransfer(address(0), RECIPIENT, AMOUNT, 0, VALID_UNTIL, proof);
        assertEq(account.arcPqNonce(), 0);
        assertEq(RECIPIENT.balance, 0);
    }

    function test1271RejectsInvalidSecondSignature() external {
        (ArcSlhPqModule account,) = configureModule(USDC);
        (ArcSlhPqModule.Proof memory proof, bytes32 digest) = moduleProof("message");
        assertEq(account.arcPqMessageDigest(SIGNED_HASH), digest);
        proof.sigB[0] ^= 0x01;
        vm.expectCall(
            address(solidityVerifier),
            abi.encodeCall(
                ISlhVerifier.verifyPure, (abi.encodePacked(proof.signers[1]), "", abi.encodePacked(digest), proof.sigB)
            ),
            1
        );
        assertEq(account.isValidSignature(SIGNED_HASH, abi.encode(proof)), bytes4(0xffffffff));
    }
}

contract ArcModuleVerifierPinTest is ArcSlhPqModuleTestBase {
    function testRejectsBadConfig() external {
        (ArcSlhPqModule.Proof memory proof,) = moduleProof("transfer");
        ModuleFactoryFixture factory = ModuleFactoryFixture(deployCode("ArcDualPathFixed.t.sol:ModuleFactoryFixture"));
        ISlhVerifier verifier = ISlhVerifier(address(dual));
        vm.expectRevert(ArcSlhPqModule.BadConfig.selector);
        factory.deploy(verifier, address(0), proof.signers);

        vm.expectRevert(ArcSlhPqModule.BadConfig.selector);
        factory.deploy(ISlhVerifier(address(0)), USDC, proof.signers);

        proof.signers[1] = proof.signers[0];
        vm.expectRevert(ArcSlhPqModule.BadConfig.selector);
        factory.deploy(verifier, USDC, proof.signers);
    }

    function testRejectsDelegatedVerifierAtConstruction() external {
        (ArcSlhPqModule.Proof memory proof,) = moduleProof("transfer");
        ModuleFactoryFixture factory = ModuleFactoryFixture(deployCode("ArcDualPathFixed.t.sol:ModuleFactoryFixture"));
        address delegated = address(0x7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(dual)));
        vm.expectRevert(ArcSlhPqModule.BadConfig.selector);
        factory.deploy(ISlhVerifier(delegated), USDC, proof.signers);
    }

    function testRejectsChangedVerifierCode() external {
        (ArcSlhPqModule account, ArcSlhPqModule.Proof memory transfer) = configureModule(USDC);
        (ArcSlhPqModule.Proof memory messageProof,) = moduleProof("message");
        bytes memory approval = abi.encode(messageProof);
        assertEq(account.VERIFIER_CODEHASH(), address(dual).codehash);
        assertEq(account.isValidSignature(SIGNED_HASH, approval), bytes4(0x1626ba7e));

        vm.etch(address(dual), bytes.concat(address(dual).code, hex"00"));
        vm.expectCall(address(dual), bytes(""), 0);
        vm.expectRevert(ArcSlhPqModule.BadSignature.selector);
        account.arcPqTransfer(address(0), RECIPIENT, AMOUNT, 0, VALID_UNTIL, transfer);
        assertEq(account.isValidSignature(SIGNED_HASH, approval), bytes4(0xffffffff));
        assertEq(account.arcPqNonce(), 0);
    }
}

contract ArcSlhPqModuleUsdcTest is ArcSlhPqModuleTestBase {
    function testUsdcTransferAndReplay() external {
        MockUsdc token = new MockUsdc();
        (ArcSlhPqModule account, ArcSlhPqModule.Proof memory proof) = configureModule(address(token));
        mockUsdcApproval(account, token, proof);
        token.mint(ACCOUNT, 2 * AMOUNT);

        account.arcPqTransfer(address(token), RECIPIENT, AMOUNT, 0, VALID_UNTIL, proof);
        assertEq(token.balanceOf(RECIPIENT), AMOUNT);
        assertEq(token.balanceOf(ACCOUNT), AMOUNT);
        assertEq(ACCOUNT.balance, 1 ether);
        assertEq(account.arcPqNonce(), 1);

        vm.expectRevert(ArcSlhPqModule.BadNonce.selector);
        account.arcPqTransfer(address(token), RECIPIENT, AMOUNT, 0, VALID_UNTIL, proof);
        assertEq(token.balanceOf(RECIPIENT), AMOUNT);
    }

    function testUsdcTransferFailedRollsBackNonce() external {
        MockUsdc token = new MockUsdc();
        (ArcSlhPqModule account, ArcSlhPqModule.Proof memory proof) = configureModule(address(token));
        mockUsdcApproval(account, token, proof);

        vm.expectRevert(ArcSlhPqModule.TransferFailed.selector);
        account.arcPqTransfer(address(token), RECIPIENT, AMOUNT, 0, VALID_UNTIL, proof);
        assertEq(token.balanceOf(RECIPIENT), 0);
        assertEq(account.arcPqNonce(), 0);

        token.mint(ACCOUNT, AMOUNT);
        account.arcPqTransfer(address(token), RECIPIENT, AMOUNT, 0, VALID_UNTIL, proof);
        assertEq(token.balanceOf(RECIPIENT), AMOUNT);
        assertEq(account.arcPqNonce(), 1);
    }

    function testUsdcRejectsBadAssetAndRecipient() external {
        MockUsdc token = new MockUsdc();
        (ArcSlhPqModule account, ArcSlhPqModule.Proof memory proof) = configureModule(address(token));

        vm.expectRevert(ArcSlhPqModule.BadAsset.selector);
        account.arcPqTransfer(USDC, RECIPIENT, AMOUNT, 0, VALID_UNTIL, proof);
        vm.expectRevert(ArcSlhPqModule.BadRecipient.selector);
        account.arcPqTransfer(address(token), address(0), AMOUNT, 0, VALID_UNTIL, proof);
        assertEq(account.arcPqNonce(), 0);
    }

    function mockUsdcApproval(ArcSlhPqModule account, MockUsdc token, ArcSlhPqModule.Proof memory proof) internal {
        // The signed transfer fixture binds the native asset. Stub only the two ERC-20 digest checks.
        bytes32 digest = account.arcPqTransferDigest(address(token), RECIPIENT, AMOUNT, 0, VALID_UNTIL);
        vm.mockCall(
            address(dual),
            abi.encodeCall(
                ISlhVerifier.verifyPure, (abi.encodePacked(proof.signers[0]), "", abi.encodePacked(digest), proof.sigA)
            ),
            abi.encode(true)
        );
        vm.mockCall(
            address(dual),
            abi.encodeCall(
                ISlhVerifier.verifyPure, (abi.encodePacked(proof.signers[1]), "", abi.encodePacked(digest), proof.sigB)
            ),
            abi.encode(true)
        );
    }
}
