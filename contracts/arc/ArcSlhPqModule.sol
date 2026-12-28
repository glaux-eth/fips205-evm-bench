// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhVerifier} from "./ISlhVerifier.sol";

/// @title Arc USDC module for a Glaux account in PQ mode
/// @notice A 2-of-m SLH-DSA-SHA2-128s quorum moves ERC-20 USDC or native Arc USDC out of the account and
/// answers ERC-1271 queries. Meant to be installed as the (module, moduleCodeHash) pair of a `GlauxAccount`
/// that has migrated to PQ mode: the account pins this contract by EXTCODEHASH and reaches it by
/// DELEGATECALL for every selector it does not handle itself.
/// @dev The pinned code hash commits to the verifier address and runtime code hash, USDC address and signer set.
/// The constructor fixes `SIGNER_SET_HASH` independently of `GlauxAccount`'s `PQ_ROOT_SLOT`.
/// After rotating reserve keys with `pqCert`, use `pqSetModule` to install a module with the new signers.
/// The module stores its nonce in a dedicated account storage slot.
contract ArcSlhPqModule {
    /// @dev `signers` is the whole signer set, in the strictly ascending order fixed at construction.
    struct Proof {
        bytes32[] signers;
        uint256 indexA;
        uint256 indexB;
        bytes sigA;
        bytes sigB;
    }

    error BadConfig();
    error OnlyDelegatecall();
    error BadAsset();
    error BadRecipient();
    error Reentrant();
    error Expired();
    error BadNonce();
    error BadSignerSet();
    error DuplicateSigner();
    error BadSignature();
    error TransferFailed();

    event ArcPqTransfer(address indexed asset, address indexed to, uint256 amount, uint256 nonce);

    /// @notice FIPS 205 context for version 2, shared by Arc and the Solidity fallback.
    bytes public constant CONTEXT = "";
    /// @notice Version of the signed digest profile.
    uint256 public constant VERSION = 2;
    /// @notice Domain tag included in every signed digest.
    bytes32 public constant DOMAIN_TAG = keccak256("glaux.arc.pqmodule.v2");
    /// @notice Asset value that selects a native transfer.
    address public constant NATIVE_USDC = address(0);
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;
    bytes32 internal constant NONCE_SLOT = bytes32(uint256(keccak256("glaux.arc.pqmodule.nonce")) - 1);
    bytes32 internal constant LOCK_SLOT = bytes32(uint256(keccak256("glaux.arc.pqmodule.lock")) - 1);
    bytes32 internal constant TRANSFER_TYPEHASH = keccak256(
        "ArcPqTransfer(bytes32 domain,address asset,address to,uint256 amount,uint256 nonce,uint256 validUntil)"
    );
    bytes32 internal constant MESSAGE_TYPEHASH = keccak256("ArcPqMessage(bytes32 domain,bytes32 hash)");

    address public immutable SELF;
    /// @notice The SLH-DSA verifier, expected to be an `ArcDualPathSlhVerifier`.
    ISlhVerifier public immutable VERIFIER;
    /// @notice Runtime code hash of the verifier at deployment.
    bytes32 public immutable VERIFIER_CODEHASH;
    /// @notice The ERC-20 interface of USDC (6 decimals).
    address public immutable USDC;
    /// @notice keccak256 of the concatenated 32-byte signer keys (PK.seed || PK.root each).
    /// @dev Set by the constructor. Use `pqSetModule` to change the signers used by the account.
    bytes32 public immutable SIGNER_SET_HASH;

    /// @param verifier Deployed SLH-DSA verifier whose runtime code is pinned. Delegation designations are rejected.
    /// @param usdc Nonzero address of the ERC-20 USDC token.
    /// @param signers At least two public keys in strictly ascending order, hence pairwise distinct.
    constructor(ISlhVerifier verifier, address usdc, bytes32[] memory signers) {
        address verifierAddress = address(verifier);
        bytes memory verifierCode = verifierAddress.code;
        // EIP-7702 delegation designations begin with 0xef01.
        if (verifierCode.length == 0 || bytes2(verifierCode) == 0xef01 || usdc == NATIVE_USDC || signers.length < 2) {
            revert BadConfig();
        }
        for (uint256 i = 1; i < signers.length; ++i) {
            if (signers[i - 1] >= signers[i]) revert BadConfig();
        }
        SELF = address(this);
        VERIFIER = verifier;
        VERIFIER_CODEHASH = verifierAddress.codehash;
        USDC = usdc;
        SIGNER_SET_HASH = keccak256(abi.encodePacked(signers));
    }

    /// @notice Transfers `amount` of `asset` from the account to `to` on a 2-of-m approval.
    /// @dev ERC-20 amounts are USDC base units (6 decimals). A native amount is passed unchanged as the
    /// call value, in the unit of the chain's native balance.
    function arcPqTransfer(
        address asset,
        address to,
        uint256 amount,
        uint256 nonce,
        uint256 validUntil,
        Proof calldata proof
    ) external {
        if (address(this) == SELF) revert OnlyDelegatecall();
        if (asset != USDC && asset != NATIVE_USDC) revert BadAsset();
        if (to == address(0)) revert BadRecipient();
        if (validUntil == 0 || block.timestamp > validUntil) revert Expired();
        if (nonce != arcPqNonce()) revert BadNonce();
        bytes4 failure = _check(arcPqTransferDigest(asset, to, amount, nonce, validUntil), proof);
        if (failure != bytes4(0)) {
            assembly ("memory-safe") {
                mstore(0, failure)
                revert(0, 4)
            }
        }
        bytes32 slot = NONCE_SLOT;
        bytes32 lockSlot = LOCK_SLOT;
        bool locked;
        assembly ("memory-safe") {
            locked := tload(lockSlot)
            if iszero(locked) {
                tstore(lockSlot, 1)
                sstore(slot, add(nonce, 1))
            }
        }
        if (locked) revert Reentrant();
        emit ArcPqTransfer(asset, to, amount, nonce);
        _pay(asset, to, amount);
        assembly ("memory-safe") {
            tstore(lockSlot, 0)
        }
    }

    /// @notice ERC-1271: `signature` is an ABI-encoded `Proof` over `arcPqMessageDigest(hash)`.
    /// @dev Malformed or refused encoded proofs return `0xffffffff`. Applications control approval
    /// expiry through their signed message. Replacing the module also revokes prior approvals.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (address(this) == SELF) return ERC1271_INVALID;
        (bool ok, Proof memory proof) = _tryDecodeProof(signature);
        if (!ok) return ERC1271_INVALID;
        return _check(arcPqMessageDigest(hash), proof) == bytes4(0) ? ERC1271_MAGIC : ERC1271_INVALID;
    }

    /// @notice The next nonce an `arcPqTransfer` must carry.
    function arcPqNonce() public view returns (uint256 value) {
        bytes32 slot = NONCE_SLOT;
        assembly ("memory-safe") {
            value := sload(slot)
        }
    }

    /// @notice The 32-byte message the two signers sign, under `CONTEXT`, to approve a transfer.
    function arcPqTransferDigest(address asset, address to, uint256 amount, uint256 nonce, uint256 validUntil)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(TRANSFER_TYPEHASH, _domain(), asset, to, amount, nonce, validUntil));
    }

    /// @notice The 32-byte message the two signers sign, under `CONTEXT`, to approve an ERC-1271 hash.
    function arcPqMessageDigest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(MESSAGE_TYPEHASH, _domain(), hash));
    }

    /// @dev Binds the digest profile, chain, account and module deployment.
    function _domain() private view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TAG, VERSION, block.chainid, address(this), SELF));
    }

    /// @dev Zero when two distinct members of the signer set signed `digest`; the error selector otherwise.
    function _check(bytes32 digest, Proof memory proof) private view returns (bytes4) {
        if (keccak256(abi.encodePacked(proof.signers)) != SIGNER_SET_HASH) return BadSignerSet.selector;
        if (proof.indexA == proof.indexB) return DuplicateSigner.selector;
        if (proof.indexA > proof.indexB || proof.indexB >= proof.signers.length) return BadSignerSet.selector;
        bytes memory message = abi.encodePacked(digest);
        if (
            !_verify(proof.signers[proof.indexA], message, proof.sigA)
                || !_verify(proof.signers[proof.indexB], message, proof.sigB)
        ) return BadSignature.selector;
        return bytes4(0);
    }

    /// @dev A changed verifier or a reverted call counts as "not verified".
    function _verify(bytes32 pk, bytes memory message, bytes memory sig) private view returns (bool) {
        if (address(VERIFIER).codehash != VERIFIER_CODEHASH) return false;
        try VERIFIER.verifyPure(abi.encodePacked(pk), CONTEXT, message, sig) returns (bool valid) {
            return valid;
        } catch {
            return false;
        }
    }

    function _wordAt(bytes calldata data, uint256 pos) private pure returns (uint256 word) {
        assembly ("memory-safe") {
            word := calldataload(add(data.offset, pos))
        }
    }

    function _bytesField(bytes calldata data, uint256 base, uint256 relOffsetPos)
        private
        pure
        returns (bool ok, bytes memory out)
    {
        uint256 rel = _wordAt(data, base + relOffsetPos);
        if (rel > data.length - base || data.length - base - rel < 0x20) return (false, out);
        uint256 pos = base + rel;
        uint256 len = _wordAt(data, pos);
        if (len > data.length - pos - 0x20) return (false, out);
        out = data[pos + 0x20:pos + 0x20 + len];
        return (true, out);
    }

    function _signersField(bytes calldata data, uint256 base) private pure returns (bool ok, bytes32[] memory signers) {
        uint256 rel = _wordAt(data, base);
        if (rel > data.length - base || data.length - base - rel < 0x20) return (false, signers);
        uint256 pos = base + rel;
        uint256 len = _wordAt(data, pos);
        if (len > (data.length - pos - 0x20) / 0x20) return (false, signers);
        signers = new bytes32[](len);
        uint256 cur = pos + 0x20;
        for (uint256 i = 0; i < len; ++i) {
            signers[i] = bytes32(_wordAt(data, cur));
            cur += 0x20;
        }
        return (true, signers);
    }

    function _tryDecodeProof(bytes calldata signature) private pure returns (bool ok, Proof memory proof) {
        if (signature.length < 0xc0) return (false, proof);
        uint256 base = _wordAt(signature, 0);
        if (base > signature.length || signature.length - base < 0xa0) return (false, proof);
        (ok, proof.signers) = _signersField(signature, base);
        if (!ok) return (false, proof);
        proof.indexA = _wordAt(signature, base + 0x20);
        proof.indexB = _wordAt(signature, base + 0x40);
        (ok, proof.sigA) = _bytesField(signature, base, 0x60);
        if (!ok) return (false, proof);
        (ok, proof.sigB) = _bytesField(signature, base, 0x80);
    }

    function _pay(address asset, address to, uint256 amount) private {
        bool ok;
        if (asset == NATIVE_USDC) {
            (ok,) = to.call{value: amount}("");
        } else {
            bytes memory ret;
            (ok, ret) = asset.call(abi.encodeWithSelector(0xa9059cbb, to, amount)); // transfer(address,uint256)
            ok = ok && ret.length == 32 && abi.decode(ret, (bool));
        }
        if (!ok) revert TransferFailed();
    }
}
