# Benchmark reproduction

The Python oracle and Solidity verifier agree across 180 vector entries representing 173 content-distinct inputs. The context-boundary subset contains 31/34 distinct inputs.
Tuple hashes length-prefix each field in `pk, ctx, m, sig` order. Unframed `sha256(pk || ctx || m || sig)` yields 164 digests overall and 23 for the context-boundary subset.

The report contains 540 executed, 687 replayed, 393 adapter-declined rows and 0 unexplained disagreements.
Executed rows cover the Python oracle and the sampled Solidity verifier on Prague and Osaka. Replayed rows cover the Arc fixture/model and draft simulation/model. Adapter-declined rows have no wire payload.

Solidity execution gas across accepted signatures and across all full verifications, including rejections.
Each vector ID contributes one sample per fork. Full verifications have correctly sized keys and signatures and contexts of at most 255 bytes.

| Fork | Verdicts | Samples | Min | Median | Mean | Max |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| prague | Accepted | 32 | 758,525 | 831,665.0 | 827,855.5 | 880,420 |
| prague | All full verifications | 153 | 758,525 | 827,569.0 | 836,215.7 | 1,148,620 |
| osaka | Accepted | 32 | 758,525 | 831,665.0 | 827,855.5 | 880,420 |
| osaka | All full verifications | 153 | 758,525 | 827,569.0 | 836,215.7 | 1,148,620 |

## Paired worst-case verification

Each pair uses the same key, 32-byte message and empty context. The valid signature passes and the worst-case signature fails at the root comparison. [Upstream files](../corpus/mldsa-gas-bench/MANIFEST.json) use the pair number as `count`.

The Python oracle counts one SHA-256 invocation per verifier precompile call, including both hashes in H_msg, and checks each worst-case count against `hash_calls` in the response file. These are whole hashes, independent of the number of compression blocks. Ratios divide worst by valid and are rounded to six decimal places.

| Fork | Pair | Valid calls | Worst calls | Calls ratio | Valid gas | Worst gas | Gas delta | Gas ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| prague | 0 | 2,025 | 3,105 | 1.533333x | 797,620 | 1,148,620 | +351,000 | 1.440059x |
| prague | 1 | 2,190 | 3,090 | 1.410959x | 851,095 | 1,143,595 | +292,500 | 1.343675x |
| prague | 2 | 2,130 | 3,090 | 1.450704x | 831,685 | 1,143,685 | +312,000 | 1.375142x |
| prague | 3 | 2,175 | 3,075 | 1.413793x | 846,360 | 1,138,860 | +292,500 | 1.345598x |
| prague | 4 | 2,040 | 3,090 | 1.514706x | 802,325 | 1,143,575 | +341,250 | 1.425326x |
| osaka | 0 | 2,025 | 3,105 | 1.533333x | 797,620 | 1,148,620 | +351,000 | 1.440059x |
| osaka | 1 | 2,190 | 3,090 | 1.410959x | 851,095 | 1,143,595 | +292,500 | 1.343675x |
| osaka | 2 | 2,130 | 3,090 | 1.450704x | 831,685 | 1,143,685 | +312,000 | 1.375142x |
| osaka | 3 | 2,175 | 3,075 | 1.413793x | 846,360 | 1,138,860 | +292,500 | 1.345598x |
| osaka | 4 | 2,040 | 3,090 | 1.514706x | 802,325 | 1,143,575 | +341,250 | 1.425326x |

| Metric | Set | Min | Median | Mean | Max |
| --- | --- | ---: | ---: | ---: | ---: |
| SHA-256 calls | Valid | 2,025 | 2,130 | 2,112.0 | 2,190 |
| SHA-256 calls | Worst | 3,075 | 3,090 | 3,090.0 | 3,105 |
| SHA-256 calls | Pair ratios | 1.410959x | 1.450704x | 1.464699x | 1.533333x |
| prague gas | Valid | 797,620 | 831,685 | 825,817.0 | 851,095 |
| prague gas | Worst | 1,138,860 | 1,143,595 | 1,143,667.0 | 1,148,620 |
| prague gas | Pair ratios | 1.343675x | 1.375142x | 1.385960x | 1.440059x |
| osaka gas | Valid | 797,620 | 831,685 | 825,817.0 | 851,095 |
| osaka gas | Worst | 1,138,860 | 1,143,595 | 1,143,667.0 | 1,148,620 |
| osaka gas | Pair ratios | 1.343675x | 1.375142x | 1.385960x | 1.440059x |

| Metric | Worst mean / valid mean | Worst median / valid median | Worst max / median of all accepted |
| --- | ---: | ---: | ---: |
| SHA-256 calls | 1.463068x | 1.450704x | — |
| prague gas | 1.384892x | 1.375034x | 1.381109x |
| osaka gas | 1.384892x | 1.375034x | 1.381109x |

## Standalone transaction estimates

Representative calldata and gas for the `openssl-message-32` fixture.

| Profile | Transport | Bytes | Local execution gas | Gas used for estimate | EIP-7623 floor | Estimated transaction gas |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| python | GlauxPure | 8,196 | — | — | 339,990 | — |
| python | ArcIPQ | 8,132 | — | 230,006 | 339,290 | 378,322 |
| python | Draft8538Raw | 7,920 | — | — | 336,840 | — |
| prague | GlauxPure | 8,196 | 826,860 | 826,860 | 339,990 | 975,456 |
| prague | ArcIPQ | 8,132 | 231,102 | 230,006 | 339,290 | 378,322 |
| prague | Draft8538Raw | 7,920 | 830,012 | — | 336,840 | — |
| osaka | GlauxPure | 8,196 | 826,860 | 826,860 | 339,990 | 975,456 |
| osaka | ArcIPQ | 8,132 | 231,102 | 230,006 | 339,290 | 378,322 |
| osaka | Draft8538Raw | 7,920 | 830,012 | — | 336,840 | — |

Local execution gas is measured inside the verifier's STATICCALL frame. The outer call, its calldata construction, and transaction intrinsic gas are excluded. The static calls accrue no storage refunds.

Arc estimates use the published Zero6 tariff of 230,000 plus 6 gas per rounded-up 32-byte message word. The local Arc fixture simulation includes fixture lookup and approximates the tariff with a gas-burning loop. No live Arc node was run.

The draft column shows local Solidity simulation gas. Native draft execution pricing is open, so only the standalone calldata floor is available for that transaction.

The EIP-7623 estimate takes the greater of standard gas and the calldata floor. This applies to a standalone Ethereum-format transaction with the transport payload as calldata.

See [Live client benchmarking](../docs/live-client-benchmarking.md) for a separate native run.

Run `make reproduce` to recreate these reports.
