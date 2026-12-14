# Benchmark reproduction

Vectors: 140. Conformance comparisons: 1260. Unexplained disagreements: 0.
Foundry execution profiles included: prague, osaka. Python oracle and transport models included.

Representative calldata and gas for the `openssl-message-32` fixture.

| Profile | Transport | Bytes | Local execution gas | Gas used for estimate | EIP-7623 floor | Estimated transaction gas |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| python | GlauxPure | 8,196 | — | — | 339,990 | — |
| python | ArcIPQ | 8,132 | — | 230,006 | 339,290 | 378,322 |
| python | Draft8538Raw | 7,920 | — | — | 336,840 | — |
| prague | GlauxPure | 8,196 | 826,860 | 826,860 | 339,990 | 975,456 |
| prague | ArcIPQ | 8,132 | 231,118 | 230,006 | 339,290 | 378,322 |
| prague | Draft8538Raw | 7,920 | 830,012 | — | 336,840 | — |
| osaka | GlauxPure | 8,196 | 826,860 | 826,860 | 339,990 | 975,456 |
| osaka | ArcIPQ | 8,132 | 231,102 | 230,006 | 339,290 | 378,322 |
| osaka | Draft8538Raw | 7,920 | 830,012 | — | 336,840 | — |

Local execution gas is measured inside the verifier's STATICCALL frame. The outer call, its calldata construction, and transaction intrinsic gas are excluded. The static calls accrue no storage refunds.

Arc estimates use the published Zero6 tariff over message bytes. The local Arc fixture simulation includes fixture lookup and approximates the tariff with a gas-burning loop. No live Arc node was run.

The draft column shows local Solidity simulation gas. Native draft execution pricing is open, so only the standalone calldata floor is available for that transaction.

The EIP-7623 estimate takes the greater of standard gas and the calldata floor. This applies to a standalone Ethereum-format transaction with the transport payload as calldata.

See [Live client benchmarking](../docs/live-client-benchmarking.md) for a separate native run.

Run `make reproduce` to recreate these reports.
