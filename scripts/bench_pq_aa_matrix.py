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
QUORUM_ACTUAL = 4_692_557
QUORUM_WORST = 4_725_381
BATCH_TOTAL = 4_899_342
BATCH_SIZE = 128


def direct_gas(threshold):
    return TX_BASE + threshold * (EXECUTION + 16 * SIGNATURE_BYTES)


def first_strict_win(cost, base, per_signer):
    """First nonnegative integer t for which cost < base + t * per_signer."""
    if per_signer <= 0:
        raise ValueError("per-signer gas must be positive")
    return max(0, (cost - base) // per_signer + 1)


def report():
    ratio = Fraction(direct_gas(9), QUORUM_WORST)
    return {
        "forks": ["Prague", "Osaka", "Hegotá"],
        "rows": [
            {"path": "Standalone SLH-DSA-SHA2-128s Solidity", "basis": "measured",
             "runtime_bytes": 2058, "signature_bytes": SIGNATURE_BYTES,
             "median_execution_gas": 831665},
            {"path": "SLH-DSA Capability Fragments", "basis": "measured",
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
             "direct_calldata_gas_per_byte": 16,
             "gas_break_even_strict": first_strict_win(QUORUM_WORST, TX_BASE, EXECUTION + 16 * SIGNATURE_BYTES),
             "calldata_break_even_strict": 100177 // SIGNATURE_BYTES + 1,
             "wire_proof_bytes": 100177, "direct_9_gas": direct_gas(9),
             "ratio_9_of_12_exact": str(ratio)},
            {"path": "leanSPHINCS-160 on EIP-8563", "basis": "tariff/floor",
             "signature_bytes": 6772, "permutations": 920, "gas_per_permutation": 60,
             "hash_gas_floor": 920 * 60},
            {"path": "EIP-8562 proof-frame verifiers", "basis": "tariff/floor",
             "shake_256s_gas": 215700, "shake_256f_gas": 447500},
        ],
    }


def markdown(data):
    rows = data["rows"]
    q = rows[3]
    ratio = Fraction(q["ratio_9_of_12_exact"])
    return f'''# Post-quantum EVM authentication comparison

I compare different authentication paths, not interchangeable signature schemes or gas measurements. Prague and Osaka have measured Solidity results; Hegotá denotes a prospective context for the proposed EIPs, not a measured fork or a deployment commitment. The proposed operations require a protocol upgrade. Gas figures have different boundaries, and do not by themselves establish security equivalence.

| Path | Basis | Gas and scope | Size or conditions |
| --- | --- | --- | --- |
| Standalone `SLH-DSA-SHA2-128s` Solidity | measured | {rows[0]["median_execution_gas"]:,} median verifier-frame gas on Prague and Osaka; excludes transaction calldata | `GlauxSlhVerifier`: {rows[0]["runtime_bytes"]:,} B runtime, {SIGNATURE_BYTES:,} B signature |
| SLH-DSA Capability Fragments | measured | {rows[1]["fragment_of_warm_gas"]:,} warm `fragmentOf`; {rows[1]["execute_fragment_gas"]:,} `executeFragment` | Separate operations; not a single per-signature total |
| `pq-stark-prover v0.3.1` recursive batch | measured | {BATCH_TOTAL:,} Mainnet transaction gas; {rows[2]["gas_per_signature_rounded_up"]:,} gas/signature rounded up | {BATCH_SIZE} signatures; off-chain proving excluded |
| Zero-DKG STARK Quorum | computed | {QUORUM_ACTUAL:,} transaction gas from measured execution and actual calldata; {QUORUM_WORST:,} worst-case transaction gas | Capacity 16 fixture, two approvals; 9-of-12 and threshold comparisons modeled below |
| `leanSPHINCS-160` on EIP-8563 | tariff/floor | {rows[4]["hash_gas_floor"]:,} hash gas = {rows[4]["permutations"]:,} permutations × {rows[4]["gas_per_permutation"]} gas | {rows[4]["signature_bytes"]:,} B signature; excludes sponge framing and other verification costs |
| EIP-8562 proof-frame verifiers | tariff/floor | {rows[5]["shake_256s_gas"]:,} / {rows[5]["shake_256f_gas"]:,} proposed gas tariffs | SHAKE-256s / SHAKE-256f, category 5; claim-only proof frames |

## Quorum comparison

I use the [quorum cost model](https://ethresear.ch/t/zero-dkg-hash-only-post-quantum-threshold-quorums-on-todays-evm-4-69m-gas-t-5-break-even/26464). The 4,692,557 figure is a calculated transaction total, using measured capacity-16 execution, the actual calldata mix and refund; the 4,725,381 figure assumes all calldata bytes are nonzero and no refund. For direct verification I use 21,000 transaction base gas plus `t × (856,821 + 16 × 7,856)` gas, with all signature bytes nonzero. This is a model, not the standalone median above. It omits other transaction-specific overhead and assumes the fixture cost is fixed as the threshold changes.

The first strict gas win is **t* = {q["gas_break_even_strict"]}**: direct verification at four costs {direct_gas(4):,} gas and at five costs {direct_gas(5):,} gas, against {QUORUM_WORST:,} gas. The first strict raw signature-data win is **t* = {q["calldata_break_even_strict"]}**, comparing the 100,177 B wire proof with `t × 7,856 B`; this is not a full transaction-size comparison. For 9-of-12, direct verification costs {direct_gas(9):,} gas, or **{float(ratio):.2f}×** the quorum worst-case total (exact ratio `{ratio}`). The measured fixture has two approvals, so the 9-of-12 figure is an extrapolation.

## Availability and measurements

I use the [standalone and batch comparison](eip-8562-comparison.md) and the [leanSPHINCS hash schedule](eip-8563-crossover.md). The batch transaction is a Mainnet observation; no Hegotá measurements are implied. The fragment figures describe their respective calls, with warm access specified only for `fragmentOf`. EIP-8562 is claim-only: ordinary contract calls cannot verify arbitrary signatures through these addresses. EIP-8563 pricing is provisional and its hash floor omits EVM framing.

In [andreolf's December 18 CPU benchmark](https://github.com/ethereum/EIPs/pull/12945), constructed slow SHAKE-256s signatures cost an implied 1.01× the proposed tariff on Haswell with `circl`, and 1.32× on Axion with `RustCrypto`. These are CPU timing estimates relative to the tariff, not EVM transaction measurements; results depend on implementation and hardware.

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
        print(json.dumps(data, indent=2, ensure_ascii=False))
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
        sys.stdout.write(content.decode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
