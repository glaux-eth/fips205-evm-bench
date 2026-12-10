// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../../src/vendor/GlauxSlhVerifier.sol";
import {ISlhVerifier} from "../../contracts/arc/ISlhVerifier.sol";
import {IArcSlhPrecompile, ARC_SLH_PRECOMPILE} from "../../contracts/arc/IArcSlhPrecompile.sol";

abstract contract CorpusTest is Test {
    struct Vector {
        string id;
        bytes pk;
        bytes ctx;
        bytes message;
        bytes sig;
        bool expected;
    }

    function decode(string memory line) internal pure returns (Vector memory v) {
        v.id = vm.parseJsonString(line, ".id");
        v.pk = vm.parseJsonBytes(line, ".pk");
        v.ctx = vm.parseJsonBytes(line, ".ctx");
        v.message = vm.parseJsonBytes(line, ".message");
        v.sig = vm.parseJsonBytes(line, ".sig");
        v.expected = vm.parseJsonBool(line, ".expected");
    }

    function fixture(string memory group, string memory name) internal returns (Vector memory) {
        string memory path = string.concat("corpus/", group, ".jsonl");
        bytes32 id = keccak256(bytes(name));
        while (true) {
            string memory line = vm.readLine(path);
            require(bytes(line).length != 0, "missing fixture");
            if (keccak256(bytes(vm.parseJsonString(line, ".id"))) == id) {
                vm.closeFile(path);
                return decode(line);
            }
        }
        revert("unreachable");
    }

    function installArc() internal returns (ArcZero6Fixture) {
        vm.etch(ARC_SLH_PRECOMPILE, type(ArcZero6Fixture).runtimeCode);
        return ArcZero6Fixture(ARC_SLH_PRECOMPILE);
    }

    function register(ArcZero6Fixture arc, ISlhVerifier verifier, Vector memory v) internal {
        require(v.ctx.length == 0 && v.pk.length == 32 && v.sig.length == 7856, "bad fixture shape");
        bool verdict = verifier.verifyPure(v.pk, v.ctx, v.message, v.sig);
        assertEq(verdict, v.expected, v.id);
        arc.record(v.pk, v.message, v.sig, verdict);
    }
}

/// @dev Models Zero6's message-word charge with a gas-burning loop. Fixture verdicts are
/// checked by the pinned verifier before registration. Unknown inputs deliberately give no answer.
contract ArcZero6Fixture is IArcSlhPrecompile {
    mapping(bytes32 => uint256) private answers;

    error InvalidLength();
    error UnregisteredFixture();

    function record(bytes calldata pk, bytes calldata message, bytes calldata sig, bool valid) external {
        answers[keccak256(abi.encode(pk, message, sig))] = valid ? 2 : 1;
    }

    function verifySlhDsaSha2128s(bytes calldata pk, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool)
    {
        uint256 start = gasleft();
        uint256 charge = 230_000 + 6 * ((message.length + 31) / 32);
        uint256 answer = answers[keccak256(abi.encode(pk, message, sig))];
        assembly ("memory-safe") {
            for {} lt(sub(start, gas()), charge) {} {}
        }
        if (pk.length != 32 || sig.length != 7856) revert InvalidLength();
        if (answer == 0) revert UnregisteredFixture();
        return answer == 2;
    }
}

/// @dev Models the raw wire protocol and runs the pinned Solidity verifier on the decoded fields.
contract Draft8538Fixture is GlauxSlhVerifier {
    fallback(bytes calldata data) external returns (bytes memory) {
        if (data.length < 7888) return abi.encode(false);
        return abi.encode(this.verifyPure(data[:32], "", data[7888:], data[32:7888]));
    }
}
