# Post-quantum EVM authentication comparison

I compare different authentication paths, not interchangeable signature schemes or gas measurements. Prague and Osaka have measured Solidity results; Hegotá denotes a prospective context for the proposed EIPs, not a measured fork or a deployment commitment. The proposed operations require a protocol upgrade. Gas figures have different boundaries, and do not by themselves establish security equivalence.

| Path | Basis | Gas and scope | Size or conditions |
| --- | --- | --- | --- |
| Standalone `SLH-DSA-SHA2-128s` Solidity | measured | 831,665 median verifier-frame gas over 32 accepted signatures on Prague and Osaka; excludes transaction calldata | `GlauxSlhVerifier`: 2,058 B runtime, 7,856 B signature |
| SLH-DSA Capability Fragments | measured (external repo) | 5,775 warm `fragmentOf`; 946,291 `executeFragment` | Separate operations; not a single per-signature total |
| `pq-stark-prover v0.3.1` recursive batch | measured | 4,899,342 Mainnet transaction gas; 38,277 gas/signature rounded up | 128 signatures; off-chain proving excluded |
| Zero-DKG STARK Quorum (`v0.5.0` blinded) | computed | 5,474,744 transaction gas from measured execution and actual calldata; 5,490,276 worst-case transaction gas | Capacity 16 fixture, 2 approvals; 9-of-12 and threshold comparisons modeled below |
| `leanSPHINCS-160` on EIP-8563 | tariff/floor | 55,200 hash gas = 920 permutations × 60 gas | 6,772 B signature; `lean-eip8141`: 829 permutations, 49,740 gas, 5,646 B; excludes sponge framing and other verification costs |
| EIP-8562 proof-frame verifiers | tariff/floor | 215,700 / 447,500 proposed gas tariffs | SHAKE-256s / SHAKE-256f, category 5; claim-only proof frames |

## Quorum comparison

I use the [quorum cost model](https://ethresear.ch/t/zero-dkg-hash-only-post-quantum-threshold-quorums-on-todays-evm-4-69m-gas-t-5-break-even/26464) updated to the [`pq-stark-prover v0.5.0`](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v0.5.0) blinded quorum fixture. The 5,474,744 figure is a calculated transaction total, using measured capacity-16 execution, the actual calldata mix and no refund; the 5,490,276 figure assumes all calldata bytes are nonzero and no refund. For direct verification I use 21,000 transaction base gas plus `t × (856,821 + 16 × 7,856)` gas, with all signature bytes nonzero. This is a model, not the standalone median above. It omits other transaction-specific overhead and assumes the fixture cost is fixed as the threshold changes.

The first strict gas win is **t-star = 6**: direct verification at 5 costs 4,933,585 gas and at 6 costs 5,916,102 gas, against 5,490,276 gas. The first strict raw signature-data win is **t-star = 14**, comparing the 103,993 B wire proof with `t × 7,856 B`; this is not a full transaction-size comparison. For 9-of-12, direct verification costs 8,863,653 gas, or **1.61×** the quorum worst-case total (exact ratio `2954551/1830092`). The measured fixture has 2 approvals, so the 9-of-12 figure is an extrapolation. Using the worst-case quorum total increases the denominator and biases the ratio downward relative to the actual-calldata quorum total. For the modeled proof and signatures, the EIP-7623 calldata floor is non-binding: even an all-nonzero payload floor is below the modeled execution-inclusive totals; other transaction data could change that conclusion.

## Availability and measurements

I use the [standalone and batch comparison](eip-8562-comparison.md) and the [leanSPHINCS hash schedule](eip-8563-crossover.md). The batch transaction is a Mainnet observation; no Hegotá measurements are implied. The [external Capability Fragments measurements](https://github.com/glaux-eth/slh-dsa-verifier/blob/main/docs/CAPABILITY_FRAGMENTS.md) describe their respective calls, with warm access specified only for `fragmentOf`. EIP-8562 is claim-only: ordinary contract calls cannot verify arbitrary signatures through these addresses. EIP-8563 pricing is provisional and its hash floor omits EVM framing.

In andreolf's [2026-12-18 CPU benchmark](https://github.com/ethereum/EIPs/pull/12945) using [mldsa-gas-bench](https://github.com/andreolf/mldsa-gas-bench), 5 constructed slow invalid SLH-DSA-SHAKE-256s signatures, rejected at the final root comparison, cost an implied 1.01× the proposed tariff on Haswell with `circl`, and 1.32× on Axion Neoverse V2 with `RustCrypto`. These are CPU timing estimates relative to the tariff, not EVM transaction measurements; results depend on implementation and hardware.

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
