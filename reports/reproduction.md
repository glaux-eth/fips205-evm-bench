# Benchmark reproduction

The Python oracle and Solidity verifier agree across 170 vector entries representing 163 content-distinct inputs. The context-boundary subset contains 31/34 distinct inputs.
Tuple hashes length-prefix each field in `pk, ctx, m, sig` order. Unframed `sha256(pk || ctx || m || sig)` yields 154 digests overall and 23 for the context-boundary subset.

The report contains 510 executed, 627 replayed, 393 adapter-declined rows and 0 unexplained disagreements.
Executed rows cover the Python oracle and the sampled Solidity verifier on Prague and Osaka. Replayed rows cover the Arc fixture/model and draft simulation/model. Adapter-declined rows have no wire payload.

Solidity execution gas across accepted signatures and across all full verifications, including rejections.
Each vector ID contributes one sample per fork. Full verifications have correctly sized keys and signatures and contexts of at most 255 bytes.

| Fork | Verdicts | Samples | Min | Median | Mean | Max |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| prague | Accepted | 27 | 758,525 | 831,645.0 | 828,233.0 | 880,420 |
| prague | All full verifications | 143 | 758,525 | 826,860.0 | 825,829.3 | 895,170 |
| osaka | Accepted | 27 | 758,525 | 831,645.0 | 828,233.0 | 880,420 |
| osaka | All full verifications | 143 | 758,525 | 826,860.0 | 825,829.3 | 895,170 |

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
