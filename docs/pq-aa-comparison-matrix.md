# Post-quantum EVM authentication comparison

The Solidity measurements cover Prague and Osaka. Hegotá is a prospective context for the proposed EIPs, which require a protocol upgrade. The gas figures cover different operations and do not establish security equivalence.

| Path | Basis | Gas and scope | Size or conditions |
| --- | --- | --- | --- |
| Standalone `SLH-DSA-SHA2-128s` Solidity | measured | 831,665 median verifier-frame gas over 32 accepted signatures on Prague and Osaka; excludes transaction calldata | `GlauxSlhVerifier`: 2,058 B runtime, 7,856 B signature |
| SLH-DSA Capability Fragments | measured (external repo) | 5,775 warm `fragmentOf`; 946,291 `executeFragment` | Separate operations; not a single per-signature total |
| `pq-stark-prover v0.3.0` recursive batch (bytecode unchanged in frozen `v0.3.1` core) | measured | 4,899,342 Mainnet transaction gas; 38,277 gas/signature rounded up | 128 signatures; off-chain proving excluded |
| Zero-DKG STARK Quorum (`v0.9.0` blinded baseline) | computed | 4,900,324 fixture transaction gas after refund, 4,915,856 worst-case transaction gas | Capacity 16 fixture with 2 approvals. Threshold comparisons modeled below |
| `leanSPHINCS-160` on EIP-8563 | tariff/floor | 55,200 hash gas = 920 permutations × 60 gas | 6,772 B signature; `lean-eip8141`: 829 permutations, 49,740 gas, 5,646 B; excludes sponge framing and other verification costs |
| EIP-8562 proof-frame verifiers | tariff/floor | 215,700 / 447,500 proposed gas tariffs | SHAKE-256s / SHAKE-256f, category 5; claim-only proof frames |

On `openssl-message-32`, the [optional EVMHASH replay](evmhash-compact.md) measured 560,745 verifier-frame gas for `E0Compact` (3,905 B runtime) and 826,860 gas for the frozen `GlauxSlhVerifier` (2,058 B runtime). `E0Compact` is an unaudited candidate fast path. The standalone median above covers only `GlauxSlhVerifier`.

## Quorum comparison

The [`pq-stark-prover v0.9.0`](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v0.9.0) blinded cubic `Fp3` fixture (unchanged from `v0.5.1`) uses 2 approvals at capacity 16. Its figures were not re-run for the companion [`v1.2.0` release](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v1.2.0). The 103,993 B wire proof produces 104,388 B of calldata and an estimated 104,504 B signed transaction. `QuorumRecursiveVerifier.verifyQuorumProof` costs 3,110,749 gas. `ZeroDkgQuorumController.execute` costs 3,224,648 gas including verification and the target call.

The fixture transaction costs 4,900,324 gas with 1,061 zero calldata bytes and a 2,800 gas refund. Pricing all calldata bytes as nonzero with no refund gives 4,915,856 gas, **29.3%** of the [EIP-7825 cap](https://eips.ethereum.org/EIPS/eip-7825) of 16,777,216 gas.

The [quorum cost model](https://ethresear.ch/t/zero-dkg-hash-only-post-quantum-threshold-quorums-on-todays-evm-4-69m-gas-t-5-break-even/26464) holds the worst-case fixture cost fixed as the threshold changes. It uses an ACVP reference sample of 856,821 execution gas per direct `SLH-DSA-SHA2-128s` signature. Direct verification costs `21,000 + t × (856,821 + 16 × 7,856)` gas, assuming all signature bytes are nonzero and excluding other transaction overhead. The EIP-7623 calldata floor stays below both modeled totals for these payloads.

- **Gas at the ACVP sample** favors the quorum starting at **`t* = 5` signers**. Direct verification costs 3,951,068 gas at 4 signers and 4,933,585 gas at 5, against 4,915,856 gas for the quorum.
- **Calldata** favors the quorum starting at **`t* = 14` signers**, comparing 104,388 B of `execute` calldata with `t × 7,856 B` of signatures.
- For a **9-of-12 council**, direct verification at the ACVP sample costs 8,863,653 gas, **1.8031×** the worst-case quorum total (exact ratio `8863653/4915856`).
- **Gas at this kit's 831,665 median** favors the quorum starting at **`t* = 6` signers**. Five direct signers cost 4,807,805 gas, below the 4,915,856 gas quorum total. At 9-of-12, direct verification costs 8,637,249 gas, about **1.757×** the quorum total.

Both gas estimates extrapolate from the same 2-approval fixture.

## Availability and measurements

The [standalone and batch comparison](eip-8562-comparison.md) includes a Mainnet batch transaction. The [external Capability Fragments measurements](https://github.com/glaux-eth/slh-dsa-verifier/blob/main/docs/CAPABILITY_FRAGMENTS.md) specify warm access only for `fragmentOf`. EIP-8562 is claim-only. Ordinary contract calls cannot verify arbitrary signatures through these addresses. EIP-8563 pricing is provisional and the [leanSPHINCS hash floor](eip-8563-crossover.md) omits EVM framing.

In andreolf's [2026-12-18 CPU benchmark](https://github.com/ethereum/EIPs/pull/12945) using [mldsa-gas-bench](https://github.com/andreolf/mldsa-gas-bench), 5 constructed slow invalid SLH-DSA-SHAKE-256s signatures, rejected at the final root comparison, cost an implied 1.01× the proposed tariff on Haswell with `circl`, and 1.32× on Axion Neoverse V2 with `RustCrypto`. These are CPU timing estimates relative to the tariff, not EVM transaction measurements; results depend on implementation and hardware.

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
