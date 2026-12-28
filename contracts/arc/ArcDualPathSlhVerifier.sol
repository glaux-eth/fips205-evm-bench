// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhVerifier} from "./ISlhVerifier.sol";
import {IArcSlhPrecompile, ARC_SLH_PRECOMPILE} from "./IArcSlhPrecompile.sol";
import {BoolStaticCall} from "../BoolStaticCall.sol";

/// @title Dual-path SLH-DSA-SHA2-128s verifier for Arc
/// @notice Uses Arc's precompile for empty-context signatures after a live or latched two-vector probe.
/// All other requests use the configured Pure verifier.
/// @dev The fallback validates the empty-context probe and rejects its flipped-message counterpart at
/// construction. The pointer stores the positive probe in Arc's three-argument ABI. The probe checks
/// availability and response shape using two known answers.
contract ArcDualPathSlhVerifier is ISlhVerifier {
    error BadProbeShape();
    error ProbeRejectedByFallback();
    error FlippedProbeAcceptedByFallback();

    event NativePrecompileLatched(address indexed precompile);

    /// @notice Once set, eligible verifications trust the precompile without repeating the probe.
    bool public nativeLatched;

    /// @notice The deployed pure-Solidity `GlauxSlhVerifier`.
    ISlhVerifier public immutable FALLBACK_VERIFIER;
    /// @notice Runtime code hash of the fallback verifier at deployment.
    bytes32 public immutable VERIFIER_CODEHASH;
    /// @notice Upper bound on gas forwarded per precompile call.
    uint256 public immutable NATIVE_CALL_GAS;
    /// @notice PK.seed and PK.root of the probe vector.
    bytes16 public immutable PROBE_PK_SEED;
    bytes16 public immutable PROBE_PK_ROOT;
    /// @notice keccak256 commitments to the probe message and the probe signature.
    bytes32 public immutable PROBE_MSG;
    bytes32 public immutable PROBE_SIG;
    /// @notice Contract whose code is 0x00 followed by the ABI-encoded positive probe call.
    address public immutable PROBE_POINTER;
    /// @notice Byte index, inside the encoded probe call, of the first message byte.
    uint256 public immutable PROBE_FLIP_INDEX;

    /// @param fallbackVerifier The deployed `GlauxSlhVerifier` whose runtime code is pinned.
    /// @param nativeCallGas Gas forwarded to each precompile call.
    /// @param pk Probe public key (32 bytes), from a verified FIPS 205 SLH-DSA-SHA2-128s vector.
    /// @param m Probe message, at least one byte.
    /// @param sig Probe signature (7,856 bytes).
    constructor(
        ISlhVerifier fallbackVerifier,
        uint256 nativeCallGas,
        bytes memory pk,
        bytes memory m,
        bytes memory sig
    ) {
        address verifierAddress = address(fallbackVerifier);
        bytes memory verifierCode = verifierAddress.code;
        // EIP-7702 delegation designations begin with 0xef01.
        if (
            verifierCode.length == 0 || bytes2(verifierCode) == 0xef01 || nativeCallGas == 0 || pk.length != 32
                || m.length == 0 || sig.length != 7856
        ) {
            revert BadProbeShape();
        }
        if (!fallbackVerifier.verifyPure(pk, "", m, sig)) revert ProbeRejectedByFallback();
        bytes memory positive = abi.encodeCall(IArcSlhPrecompile.verifySlhDsaSha2128s, (pk, m, sig));
        bytes1 firstMessageByte = m[0];
        bytes32 messageHash = keccak256(m);
        m[0] = firstMessageByte ^ bytes1(0x01);
        if (fallbackVerifier.verifyPure(pk, "", m, sig)) revert FlippedProbeAcceptedByFallback();
        (address pointer, uint256 flipIndex) = _storeProbe(positive, firstMessageByte);

        FALLBACK_VERIFIER = fallbackVerifier;
        VERIFIER_CODEHASH = verifierAddress.codehash;
        NATIVE_CALL_GAS = nativeCallGas;
        PROBE_PK_SEED = bytes16(bytes32(pk));
        PROBE_PK_ROOT = bytes16(uint128(uint256(bytes32(pk))));
        PROBE_MSG = messageHash;
        PROBE_SIG = keccak256(sig);
        PROBE_POINTER = pointer;
        PROBE_FLIP_INDEX = flipIndex;
        _latchNative();
    }

    /// @notice Anyone can latch the precompile after activation. Returns the current probe result.
    /// @dev A failed recheck never clears the latch.
    function latchNative() external returns (bool) {
        return _latchNative();
    }

    function _latchNative() private returns (bool) {
        if (!nativeHealthy()) return false;
        if (!nativeLatched) {
            nativeLatched = true;
            emit NativePrecompileLatched(ARC_SLH_PRECOMPILE);
        }
        return true;
    }

    /// @inheritdoc ISlhVerifier
    /// @dev Passes the original context and message to the fallback. Arc receives the original message
    /// through its empty-context ABI.
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool)
    {
        if (address(FALLBACK_VERIFIER).codehash != VERIFIER_CODEHASH) return false;
        if (ctx.length == 0 && pk.length == 32 && sig.length == 7856 && (nativeLatched || nativeHealthy())) {
            (bool answered, bool verdict) =
                _native(abi.encodeCall(IArcSlhPrecompile.verifySlhDsaSha2128s, (pk, m, sig)));
            if (answered) return verdict;
        }
        return FALLBACK_VERIFIER.verifyPure(pk, ctx, m, sig);
    }

    /// @notice Two-vector probe: the precompile accepts the known vector and refuses its flipped-message twin.
    /// @dev An empty account, an always-true contract and an always-false contract all fail it.
    function nativeHealthy() public view returns (bool) {
        bytes memory probe = _loadProbe();
        (bool answered, bool verdict) = _native(probe);
        if (!answered || !verdict) return false;
        uint256 flipIndex = PROBE_FLIP_INDEX;
        probe[flipIndex] = probe[flipIndex] ^ bytes1(0x01);
        (answered, verdict) = _native(probe);
        return answered && !verdict;
    }

    /// @dev `answered` requires success and exactly one 32-byte word equal to 0 or 1.
    function _native(bytes memory callData) private view returns (bool answered, bool verdict) {
        return BoolStaticCall.call(ARC_SLH_PRECOMPILE, NATIVE_CALL_GAS, callData);
    }

    function _loadProbe() private view returns (bytes memory probe) {
        address pointer = PROBE_POINTER;
        assembly ("memory-safe") {
            let size := sub(extcodesize(pointer), 1)
            probe := mload(0x40)
            mstore(0x40, and(add(add(probe, size), 0x3f), not(0x1f)))
            mstore(probe, size)
            extcodecopy(pointer, add(probe, 0x20), 1, size)
        }
    }

    /// @dev Deploys 0x00 || positive as code. The init code is PUSH2 size, DUP1, PUSH1 10, RETURNDATASIZE,
    /// CODECOPY, RETURNDATASIZE, RETURN (10 bytes), followed by the runtime.
    function _storeProbe(bytes memory positive, bytes1 firstMessageByte)
        private
        returns (address pointer, uint256 flipIndex)
    {
        assembly ("memory-safe") {
            // The second argument's offset word starts after the selector and the first offset word.
            // The message starts after the selector, the encoded offset and its 32-byte length word.
            flipIndex := add(mload(add(positive, 0x44)), 0x24)
        }
        if (positive.length >= 24576 || flipIndex >= positive.length || positive[flipIndex] != firstMessageByte) {
            revert BadProbeShape();
        }
        bytes memory init = abi.encodePacked(hex"61", uint16(positive.length + 1), hex"80600a3d393df300", positive);
        assembly ("memory-safe") {
            pointer := create(0, add(init, 0x20), mload(init))
        }
        if (pointer == address(0)) revert BadProbeShape();
    }
}
