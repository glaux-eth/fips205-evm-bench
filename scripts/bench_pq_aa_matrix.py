#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate a comparison of post-quantum EVM authentication paths."""

import argparse
import json
import sys
from fractions import Fraction
from pathlib import Path

NOTE = Path(__file__).resolve().parents[1] / "docs/pq-aa-comparison-matrix.md"
EXECUTION = 856_821
SIGNATURE_BYTES = 7_856
TX_BASE = 21_000
QUORUM_ACTUAL = 5_474_744
QUORUM_WORST = 5_490_276
BATCH_TOTAL = 4_899_342
BATCH_SIZE = 128
WIRE_PROOF_BYTES = 103_993
CALLDATA_GAS_PER_BYTE = 16
QUORUM_THRESHOLD = 9
QUORUM_SIGNERS = 12
HASH_GAS_PER_PERMUTATION = 60
LEAN_160_PERMUTATIONS = 920
LEAN_EIP8141_PERMUTATIONS = 829
FRAGMENT_SOURCE = "https://github.com/glaux-eth/slh-dsa-verifier/blob/main/docs/CAPABILITY_FRAGMENTS.md"
CPU_BENCH_SOURCE = "https://github.com/andreolf/mldsa-gas-bench"
CPU_DISCUSSION_SOURCE = "https://github.com/ethereum/EIPs/pull/12945"


def direct_gas(threshold):
    return TX_BASE + threshold * (EXECUTION + CALLDATA_GAS_PER_BYTE * SIGNATURE_BYTES)


def first_strict_win(cost, base, per_signer):
    """First nonnegative integer t for which cost < base + t * per_signer."""
    if per_signer <= 0:
        raise ValueError("per-signer gas must be positive")
    return max(0, (cost - base) // per_signer + 1)


def report():
    ratio = Fraction(direct_gas(QUORUM_THRESHOLD), QUORUM_WORST)
    return {
        "forks": ["Prague", "Osaka", "Hegotá"],
        "cpu_benchmark": {
            "date": "2026-12-18", "scheme": "SLH-DSA-SHAKE-256s", "invalid_signatures": 5,
            "sources": [CPU_BENCH_SOURCE, CPU_DISCUSSION_SOURCE],
            "measurements": [
                {"hardware": "Haswell", "implementation": "circl", "tariff_ratio": 1.01},
                {"hardware": "Axion Neoverse V2", "implementation": "RustCrypto", "tariff_ratio": 1.32},
            ],
        },
        "rows": [
            {"path": "Standalone SLH-DSA-SHA2-128s Solidity", "basis": "measured",
             "runtime_bytes": 2058, "signature_bytes": SIGNATURE_BYTES,
             "median_execution_gas": 831665, "accepted_signatures": 32},
            {"path": "SLH-DSA Capability Fragments", "basis": "measured (external repo)",
             "source": FRAGMENT_SOURCE,
             "fragment_of_warm_gas": 5775, "execute_fragment_gas": 946291},
            {"path": "pq-stark-prover v0.3.1 recursive batch", "basis": "measured",
             "batch_size": BATCH_SIZE, "transaction_gas": BATCH_TOTAL,
             "gas_per_signature_rounded_up": (BATCH_TOTAL + BATCH_SIZE - 1) // BATCH_SIZE},
            {"path": "Zero-DKG STARK Quorum", "basis": "computed",
             "fixture_capacity": 16, "fixture_approvals": 2,
             "transaction_gas_actual_calldata": QUORUM_ACTUAL,
             "transaction_gas_worst_case": QUORUM_WORST,
             "direct_execution_gas_per_signature": EXECUTION,
             "direct_signature_bytes": SIGNATURE_BYTES, "direct_transaction_base_gas": TX_BASE,
             "direct_calldata_gas_per_byte": CALLDATA_GAS_PER_BYTE,
             "gas_break_even_strict": first_strict_win(QUORUM_WORST, TX_BASE, EXECUTION + CALLDATA_GAS_PER_BYTE * SIGNATURE_BYTES),
             "calldata_break_even_strict": first_strict_win(WIRE_PROOF_BYTES, 0, SIGNATURE_BYTES),
             "wire_proof_bytes": WIRE_PROOF_BYTES, "direct_9_gas": direct_gas(QUORUM_THRESHOLD),
             "threshold": QUORUM_THRESHOLD, "signers": QUORUM_SIGNERS,
             "ratio_9_of_12_exact": str(ratio)},
            {"path": "leanSPHINCS-160 on EIP-8563", "basis": "tariff/floor",
             "signature_bytes": 6772, "permutations": LEAN_160_PERMUTATIONS, "gas_per_permutation": HASH_GAS_PER_PERMUTATION,
             "hash_gas_floor": LEAN_160_PERMUTATIONS * HASH_GAS_PER_PERMUTATION,
             "lean_eip8141": {"signature_bytes": 5646, "permutations": LEAN_EIP8141_PERMUTATIONS,
                              "hash_gas_floor": LEAN_EIP8141_PERMUTATIONS * HASH_GAS_PER_PERMUTATION}},
            {"path": "EIP-8562 proof-frame verifiers", "basis": "tariff/floor",
             "shake_256s_gas": 215700, "shake_256f_gas": 447500},
        ],
    }


def markdown(data):
    rows = data["rows"]
    q = rows[3]
    ratio = Fraction(q["ratio_9_of_12_exact"])
    cpu = data["cpu_benchmark"]
    lean = rows[4]["lean_eip8141"]
    return f'''# Post-quantum EVM authentication comparison

I compare different authentication paths, not interchangeable signature schemes or gas measurements. Prague and Osaka have measured Solidity results; Hegotá denotes a prospective context for the proposed EIPs, not a measured fork or a deployment commitment. The proposed operations require a protocol upgrade. Gas figures have different boundaries, and do not by themselves establish security equivalence.

| Path | Basis | Gas and scope | Size or conditions |
| --- | --- | --- | --- |
| Standalone `SLH-DSA-SHA2-128s` Solidity | measured | {rows[0]["median_execution_gas"]:,} median verifier-frame gas over {rows[0]["accepted_signatures"]} accepted signatures on Prague and Osaka; excludes transaction calldata | `GlauxSlhVerifier`: {rows[0]["runtime_bytes"]:,} B runtime, {SIGNATURE_BYTES:,} B signature |
| SLH-DSA Capability Fragments | measured (external repo) | {rows[1]["fragment_of_warm_gas"]:,} warm `fragmentOf`; {rows[1]["execute_fragment_gas"]:,} `executeFragment` | Separate operations; not a single per-signature total |
| `pq-stark-prover v0.3.1` recursive batch | measured | {BATCH_TOTAL:,} Mainnet transaction gas; {rows[2]["gas_per_signature_rounded_up"]:,} gas/signature rounded up | {BATCH_SIZE} signatures; off-chain proving excluded |
| Zero-DKG STARK Quorum (`v0.5.0` blinded) | computed | {QUORUM_ACTUAL:,} transaction gas from measured execution and actual calldata; {QUORUM_WORST:,} worst-case transaction gas | Capacity {q["fixture_capacity"]} fixture, {q["fixture_approvals"]} approvals; {q["threshold"]}-of-{q["signers"]} and threshold comparisons modeled below |
| `leanSPHINCS-160` on EIP-8563 | tariff/floor | {rows[4]["hash_gas_floor"]:,} hash gas = {rows[4]["permutations"]:,} permutations × {rows[4]["gas_per_permutation"]} gas | {rows[4]["signature_bytes"]:,} B signature; `lean-eip8141`: {lean["permutations"]:,} permutations, {lean["hash_gas_floor"]:,} gas, {lean["signature_bytes"]:,} B; excludes sponge framing and other verification costs |
| EIP-8562 proof-frame verifiers | tariff/floor | {rows[5]["shake_256s_gas"]:,} / {rows[5]["shake_256f_gas"]:,} proposed gas tariffs | SHAKE-256s / SHAKE-256f, category 5; claim-only proof frames |

## Quorum comparison

I use the [quorum cost model](https://ethresear.ch/t/zero-dkg-hash-only-post-quantum-threshold-quorums-on-todays-evm-4-69m-gas-t-5-break-even/26464) updated to the [`pq-stark-prover v0.5.0`](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v0.5.0) blinded quorum fixture. The {q["transaction_gas_actual_calldata"]:,} figure is a calculated transaction total, using measured capacity-{q["fixture_capacity"]} execution, the actual calldata mix and no refund; the {q["transaction_gas_worst_case"]:,} figure assumes all calldata bytes are nonzero and no refund. For direct verification I use {TX_BASE:,} transaction base gas plus `t × ({EXECUTION:,} + {CALLDATA_GAS_PER_BYTE} × {SIGNATURE_BYTES:,})` gas, with all signature bytes nonzero. This is a model, not the standalone median above. It omits other transaction-specific overhead and assumes the fixture cost is fixed as the threshold changes.

The first strict gas win is **t-star = {q["gas_break_even_strict"]}**: direct verification at {q["gas_break_even_strict"] - 1} costs {direct_gas(q["gas_break_even_strict"] - 1):,} gas and at {q["gas_break_even_strict"]} costs {direct_gas(q["gas_break_even_strict"]):,} gas, against {QUORUM_WORST:,} gas. The first strict raw signature-data win is **t-star = {q["calldata_break_even_strict"]}**, comparing the {q["wire_proof_bytes"]:,} B wire proof with `t × {SIGNATURE_BYTES:,} B`; this is not a full transaction-size comparison. For {q["threshold"]}-of-{q["signers"]}, direct verification costs {q["direct_9_gas"]:,} gas, or **{float(ratio):.2f}×** the quorum worst-case total (exact ratio `{ratio}`). The measured fixture has {q["fixture_approvals"]} approvals, so the {q["threshold"]}-of-{q["signers"]} figure is an extrapolation. Using the worst-case quorum total increases the denominator and biases the ratio downward relative to the actual-calldata quorum total. For the modeled proof and signatures, the EIP-7623 calldata floor is non-binding: even an all-nonzero payload floor is below the modeled execution-inclusive totals; other transaction data could change that conclusion.

## Availability and measurements

I use the [standalone and batch comparison](eip-8562-comparison.md) and the [leanSPHINCS hash schedule](eip-8563-crossover.md). The batch transaction is a Mainnet observation; no Hegotá measurements are implied. The [external Capability Fragments measurements]({rows[1]["source"]}) describe their respective calls, with warm access specified only for `fragmentOf`. EIP-8562 is claim-only: ordinary contract calls cannot verify arbitrary signatures through these addresses. EIP-8563 pricing is provisional and its hash floor omits EVM framing.

In andreolf's [{cpu['date']} CPU benchmark]({cpu['sources'][1]}) using [mldsa-gas-bench]({cpu['sources'][0]}), {cpu['invalid_signatures']} constructed slow invalid {cpu['scheme']} signatures, rejected at the final root comparison, cost an implied {cpu['measurements'][0]['tariff_ratio']:.2f}× the proposed tariff on {cpu['measurements'][0]['hardware']} with `{cpu['measurements'][0]['implementation']}`, and {cpu['measurements'][1]['tariff_ratio']:.2f}× on {cpu['measurements'][1]['hardware']} with `{cpu['measurements'][1]['implementation']}`. These are CPU timing estimates relative to the tariff, not EVM transaction measurements; results depend on implementation and hardware.

## Reproduce

I generate this note with Python 3.9+ and the standard library:

```sh
python3 scripts/bench_pq_aa_matrix.py
python3 scripts/bench_pq_aa_matrix.py --json
python3 scripts/bench_pq_aa_matrix.py --check
python3 scripts/bench_pq_aa_matrix.py --write
python3 -m unittest tests.test_pq_aa_matrix
```

`--check` compares the entire note byte for byte; `--write` regenerates it. JSON preserves the inputs and the exact quorum ratio.
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    mode.add_argument("--check", action="store_true", help="compare the published note byte for byte")
    mode.add_argument("--write", action="store_true", help="regenerate the published note")
    args = parser.parse_args()
    data = report()
    if args.json:
        sys.stdout.buffer.write((json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        return 0
    content = markdown(data).encode("utf-8")
    if args.write:
        NOTE.write_bytes(content)
        print("Generated", len(data["rows"]), "paths")
    elif args.check:
        if not NOTE.is_file() or NOTE.read_bytes() != content:
            parser.exit(1, f"Missing or stale {NOTE.name}. Regenerate with --write.\n")
        print("Checked", len(data["rows"]), "paths")
    else:
        sys.stdout.buffer.write(content)
    return 0


if __name__ == "__main__":
    sys.exit(main())
