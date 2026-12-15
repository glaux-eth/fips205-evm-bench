#!/usr/bin/env python3
"""Verify the vendored verifier and a Foundry runtime against the upstream lock."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_json(path):
    return json.loads(path.read_bytes())


def check_equal(label, actual, expected):
    if type(actual) is not type(expected) or actual != expected:
        raise ValueError(f"{label}: expected {expected!r}, got {actual!r}")


def check_parity(out):
    lock = read_json(ROOT / "parity.lock.json")
    pins = read_json(ROOT / "pins.lock.json")["verifier"]
    for field, pin in (
        ("upstream_repo", "repository"),
        ("upstream_tag", "tag"),
        ("upstream_commit", "commit"),
        ("upstream_source_path", "upstream_path"),
        ("source_path", "vendored_path"),
        ("source_sha256", "sha256"),
    ):
        check_equal(f"verifier pin {pin}", pins[pin], lock[field])
    source = lock["source_path"]
    check_equal(f"{source} SHA-256", hashlib.sha256((ROOT / source).read_bytes()).hexdigest(),
                lock["source_sha256"])

    artifact = read_json(out / "GlauxSlhVerifier.sol/GlauxSlhVerifier.json")
    metadata = artifact["metadata"]
    settings = metadata["settings"]
    check_equal("compilation target", settings["compilationTarget"], {source: "GlauxSlhVerifier"})
    observed_compiler = {
        "solc": metadata["compiler"]["version"],
        "via_ir": settings.get("viaIR", False),
        "evm_version": settings["evmVersion"],
        "optimizer": settings["optimizer"]["enabled"],
        "optimizer_runs": settings["optimizer"]["runs"],
        "bytecode_hash": settings["metadata"]["bytecodeHash"],
    }
    for field, expected in lock["compiler"].items():
        check_equal(f"compiler {field}", observed_compiler[field], expected)
    runtime = bytes.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))
    check_equal("runtime length", len(runtime), lock["runtime_bytes"])
    digest = subprocess.check_output(["cast", "keccak", "0x" + runtime.hex()], text=True).strip()
    check_equal("runtime Keccak-256", digest, lock["runtime_keccak"])
    print(f"{out}: verified {pins['repository']} {pins['tag']} source and {len(runtime):,}-byte runtime {digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="directory containing the Foundry artifact")
    args = parser.parse_args()
    try:
        check_parity(args.out)
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Parity check failed: {error}\n")


if __name__ == "__main__":
    main()
