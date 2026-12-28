#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate a comparison of post-quantum EVM authentication paths."""

import argparse
import json
import sys
from fractions import Fraction
from pathlib import Path

NOTE = Path(__file__).resolve().parents[1] / "docs/pq-aa-comparison-matrix.md"
EXECUTION = 856_821  # ACVP reference sample used by the quorum cost model.
KIT_MEDIAN_EXECUTION = 831_665
SIGNATURE_BYTES = 7_856
TX_BASE = 21_000
CALLDATA_GAS_PER_BYTE = 16
ZERO_BYTE_GAS = 4
EIP_7825_CAP = 16_777_216
BATCH_TOTAL = 4_899_342
BATCH_SIZE = 128
QUORUM_VERSION = "v1.2.0"
# Release the quorum figures below were measured at; change only after re-measuring.
QUORUM_MEASURED_VERSION = "v0.9.0"
QUORUM_VERIFY = 3_110_749
QUORUM_EXECUTE = 3_224_648
WIRE_PROOF_BYTES = 103_993
QUORUM_CALLDATA_BYTES = 104_388
QUORUM_ZERO_BYTES = 1_061
QUORUM_REFUND = 2_800
QUORUM_WORST = TX_BASE + QUORUM_EXECUTE + CALLDATA_GAS_PER_BYTE * QUORUM_CALLDATA_BYTES
QUORUM_ACTUAL = QUORUM_WORST - (CALLDATA_GAS_PER_BYTE - ZERO_BYTE_GAS) * QUORUM_ZERO_BYTES - QUORUM_REFUND
QUORUM_THRESHOLD = 9
QUORUM_SIGNERS = 12
HASH_GAS_PER_PERMUTATION = 60
LEAN_160_PERMUTATIONS = 920
LEAN_EIP8141_PERMUTATIONS = 829
FRAGMENT_SOURCE = "https://github.com/glaux-eth/slh-dsa-verifier/blob/main/docs/CAPABILITY_FRAGMENTS.md"
CPU_BENCH_SOURCE = "https://github.com/andreolf/mldsa-gas-bench"
CPU_DISCUSSION_SOURCE = "https://github.com/ethereum/EIPs/pull/12945"


def direct_gas(threshold, execution_gas=EXECUTION):
    return TX_BASE + threshold * (execution_gas + CALLDATA_GAS_PER_BYTE * SIGNATURE_BYTES)


def first_strict_win(cost, base, per_signer):
    """First nonnegative integer t for which cost < base + t * per_signer."""
    if per_signer <= 0:
        raise ValueError("per-signer gas must be positive")
    return max(0, (cost - base) // per_signer + 1)


def report():
    ratio = Fraction(direct_gas(QUORUM_THRESHOLD), QUORUM_WORST)
    median_direct_9 = direct_gas(QUORUM_THRESHOLD, KIT_MEDIAN_EXECUTION)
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
             "median_execution_gas": KIT_MEDIAN_EXECUTION, "accepted_signatures": 32},
            {"path": "SLH-DSA Capability Fragments", "basis": "measured (external repo)",
             "source": FRAGMENT_SOURCE,
             "fragment_of_warm_gas": 5775, "execute_fragment_gas": 946291},
            {"path": "pq-stark-prover v0.3.0 recursive batch (frozen v0.3.1 core)", "basis": "measured",
             "batch_size": BATCH_SIZE, "transaction_gas": BATCH_TOTAL,
             "gas_per_signature_rounded_up": (BATCH_TOTAL + BATCH_SIZE - 1) // BATCH_SIZE},
            {"path": "Zero-DKG STARK Quorum", "basis": "computed",
             "version": QUORUM_VERSION,
             "source": f"https://github.com/glaux-eth/pq-stark-prover/releases/tag/{QUORUM_VERSION}",
             "measured_version": QUORUM_MEASURED_VERSION,
             "measured_source": f"https://github.com/glaux-eth/pq-stark-prover/releases/tag/{QUORUM_MEASURED_VERSION}",
             "fixture_capacity": 16, "fixture_approvals": 2,
             "verify_gas": QUORUM_VERIFY, "execute_gas": QUORUM_EXECUTE,
             "calldata_bytes": QUORUM_CALLDATA_BYTES, "signed_tx_bytes": 104_504,
             "fixture_zero_bytes": QUORUM_ZERO_BYTES, "fixture_refund_gas": QUORUM_REFUND,
             "transaction_gas_actual_calldata": QUORUM_ACTUAL,
             "transaction_gas_worst_case": QUORUM_WORST,
             "eip_7825_cap": EIP_7825_CAP,
             "worst_case_cap_percent": round(100 * QUORUM_WORST / EIP_7825_CAP, 1),
             "direct_execution_gas_per_signature": EXECUTION,
             "direct_signature_bytes": SIGNATURE_BYTES, "direct_transaction_base_gas": TX_BASE,
             "direct_calldata_gas_per_byte": CALLDATA_GAS_PER_BYTE,
             "gas_break_even_strict": first_strict_win(QUORUM_WORST, TX_BASE, EXECUTION + CALLDATA_GAS_PER_BYTE * SIGNATURE_BYTES),
             "calldata_break_even_strict": first_strict_win(QUORUM_CALLDATA_BYTES, 0, SIGNATURE_BYTES),
             "wire_proof_bytes": WIRE_PROOF_BYTES, "direct_9_gas": direct_gas(QUORUM_THRESHOLD),
             "threshold": QUORUM_THRESHOLD, "signers": QUORUM_SIGNERS,
             "ratio_9_of_12_exact": str(ratio),
             "using_kit_median": {
                 "direct_execution_gas_per_signature": KIT_MEDIAN_EXECUTION,
                 "direct_5_gas": direct_gas(5, KIT_MEDIAN_EXECUTION),
                 "direct_9_gas": median_direct_9,
                 "gas_break_even_strict": first_strict_win(
                     QUORUM_WORST, TX_BASE, direct_gas(1, KIT_MEDIAN_EXECUTION) - TX_BASE
                 ),
                 "ratio_9_of_12_exact": str(Fraction(median_direct_9, QUORUM_WORST)),
             }},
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
    gas_win = q["gas_break_even_strict"]
    median = q["using_kit_median"]
    median_ratio = Fraction(median["ratio_9_of_12_exact"])
    cpu = data["cpu_benchmark"]
    lean = rows[4]["lean_eip8141"]
    return f'''# Post-quantum EVM authentication comparison

The Solidity measurements cover Prague and Osaka. Hegotá is a prospective context for the proposed EIPs, which require a protocol upgrade. The gas figures cover different operations and do not establish security equivalence.

| Path | Basis | Gas and scope | Size or conditions |
| --- | --- | --- | --- |
| Standalone `SLH-DSA-SHA2-128s` Solidity | measured | {rows[0]["median_execution_gas"]:,} median verifier-frame gas over {rows[0]["accepted_signatures"]} accepted signatures on Prague and Osaka; excludes transaction calldata | `GlauxSlhVerifier`: {rows[0]["runtime_bytes"]:,} B runtime, {SIGNATURE_BYTES:,} B signature |
| SLH-DSA Capability Fragments | measured (external repo) | {rows[1]["fragment_of_warm_gas"]:,} warm `fragmentOf`; {rows[1]["execute_fragment_gas"]:,} `executeFragment` | Separate operations; not a single per-signature total |
| `pq-stark-prover v0.3.0` recursive batch (bytecode unchanged in frozen `v0.3.1` core) | measured | {BATCH_TOTAL:,} Mainnet transaction gas; {rows[2]["gas_per_signature_rounded_up"]:,} gas/signature rounded up | {BATCH_SIZE} signatures; off-chain proving excluded |
| Zero-DKG STARK Quorum (`{q["measured_version"]}` blinded baseline) | computed | {q["transaction_gas_actual_calldata"]:,} fixture transaction gas after refund, {q["transaction_gas_worst_case"]:,} worst-case transaction gas | Capacity {q["fixture_capacity"]} fixture with {q["fixture_approvals"]} approvals. Threshold comparisons modeled below |
| `leanSPHINCS-160` on EIP-8563 | tariff/floor | {rows[4]["hash_gas_floor"]:,} hash gas = {rows[4]["permutations"]:,} permutations × {rows[4]["gas_per_permutation"]} gas | {rows[4]["signature_bytes"]:,} B signature; `lean-eip8141`: {lean["permutations"]:,} permutations, {lean["hash_gas_floor"]:,} gas, {lean["signature_bytes"]:,} B; excludes sponge framing and other verification costs |
| EIP-8562 proof-frame verifiers | tariff/floor | {rows[5]["shake_256s_gas"]:,} / {rows[5]["shake_256f_gas"]:,} proposed gas tariffs | SHAKE-256s / SHAKE-256f, category 5; claim-only proof frames |

On `openssl-message-32`, the [optional EVMHASH replay](evmhash-compact.md) measured 560,745 verifier-frame gas for `E0Compact` (3,905 B runtime) and 826,860 gas for the frozen `GlauxSlhVerifier` ({rows[0]["runtime_bytes"]:,} B runtime). `E0Compact` is an unaudited candidate fast path. The standalone median above covers only `GlauxSlhVerifier`.

## Quorum comparison

The [`pq-stark-prover {q["measured_version"]}`]({q["measured_source"]}) blinded cubic `Fp3` fixture (unchanged from `v0.5.1`) uses {q["fixture_approvals"]} approvals at capacity {q["fixture_capacity"]}. Its figures were not re-run for the companion [`{q["version"]}` release]({q["source"]}). The {q["wire_proof_bytes"]:,} B wire proof produces {q["calldata_bytes"]:,} B of calldata and an estimated {q["signed_tx_bytes"]:,} B signed transaction. `QuorumRecursiveVerifier.verifyQuorumProof` costs {q["verify_gas"]:,} gas. `ZeroDkgQuorumController.execute` costs {q["execute_gas"]:,} gas including verification and the target call.

The fixture transaction costs {q["transaction_gas_actual_calldata"]:,} gas with {q["fixture_zero_bytes"]:,} zero calldata bytes and a {q["fixture_refund_gas"]:,} gas refund. Pricing all calldata bytes as nonzero with no refund gives {q["transaction_gas_worst_case"]:,} gas, **{q["worst_case_cap_percent"]:.1f}%** of the [EIP-7825 cap](https://eips.ethereum.org/EIPS/eip-7825) of {q["eip_7825_cap"]:,} gas.

The [quorum cost model](https://ethresear.ch/t/zero-dkg-hash-only-post-quantum-threshold-quorums-on-todays-evm-4-69m-gas-t-5-break-even/26464) holds the worst-case fixture cost fixed as the threshold changes. It uses an ACVP reference sample of {EXECUTION:,} execution gas per direct `SLH-DSA-SHA2-128s` signature. Direct verification costs `{TX_BASE:,} + t × ({EXECUTION:,} + {CALLDATA_GAS_PER_BYTE} × {SIGNATURE_BYTES:,})` gas, assuming all signature bytes are nonzero and excluding other transaction overhead. The EIP-7623 calldata floor stays below both modeled totals for these payloads.

- **Gas at the ACVP sample** favors the quorum starting at **`t* = {gas_win}` signers**. Direct verification costs {direct_gas(gas_win - 1):,} gas at {gas_win - 1} signers and {direct_gas(gas_win):,} gas at {gas_win}, against {q["transaction_gas_worst_case"]:,} gas for the quorum.
- **Calldata** favors the quorum starting at **`t* = {q["calldata_break_even_strict"]}` signers**, comparing {q["calldata_bytes"]:,} B of `execute` calldata with `t × {SIGNATURE_BYTES:,} B` of signatures.
- For a **{q["threshold"]}-of-{q["signers"]} council**, direct verification at the ACVP sample costs {q["direct_9_gas"]:,} gas, **{float(ratio):.4f}×** the worst-case quorum total (exact ratio `{ratio}`).
- **Gas at this kit's {median["direct_execution_gas_per_signature"]:,} median** favors the quorum starting at **`t* = {median["gas_break_even_strict"]}` signers**. Five direct signers cost {median["direct_5_gas"]:,} gas, below the {q["transaction_gas_worst_case"]:,} gas quorum total. At {q["threshold"]}-of-{q["signers"]}, direct verification costs {median["direct_9_gas"]:,} gas, about **{float(median_ratio):.3f}×** the quorum total.

Both gas estimates extrapolate from the same {q["fixture_approvals"]}-approval fixture.

## Availability and measurements

The [standalone and batch comparison](eip-8562-comparison.md) includes a Mainnet batch transaction. The [external Capability Fragments measurements]({rows[1]["source"]}) specify warm access only for `fragmentOf`. EIP-8562 is claim-only. Ordinary contract calls cannot verify arbitrary signatures through these addresses. EIP-8563 pricing is provisional and the [leanSPHINCS hash floor](eip-8563-crossover.md) omits EVM framing.

In andreolf's [{cpu['date']} CPU benchmark]({cpu['sources'][1]}) using [mldsa-gas-bench]({cpu['sources'][0]}), {cpu['invalid_signatures']} constructed slow invalid {cpu['scheme']} signatures, rejected at the final root comparison, cost an implied {cpu['measurements'][0]['tariff_ratio']:.2f}× the proposed tariff on {cpu['measurements'][0]['hardware']} with `{cpu['measurements'][0]['implementation']}`, and {cpu['measurements'][1]['tariff_ratio']:.2f}× on {cpu['measurements'][1]['hardware']} with `{cpu['measurements'][1]['implementation']}`. These are CPU timing estimates relative to the tariff, not EVM transaction measurements; results depend on implementation and hardware.

## Reproduce

The generator requires Python 3.9+ and the standard library.

```sh
python3 scripts/bench_pq_aa_matrix.py
python3 scripts/bench_pq_aa_matrix.py --json
python3 scripts/bench_pq_aa_matrix.py --check
python3 scripts/bench_pq_aa_matrix.py --write
python3 -m unittest tests.test_pq_aa_matrix
```

`--check` compares the entire note byte for byte. `--write` regenerates it. JSON preserves the inputs and exact quorum ratios for both gas estimates.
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
