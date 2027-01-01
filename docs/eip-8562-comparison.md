# Four models for on-chain FIPS 205 SLH-DSA verification

## Pure Solidity

`GlauxSlhVerifier` verifies `SLH-DSA-SHA2-128s` on Prague, Osaka and compatible EVM L2s without a hard fork. Its [2,058 B runtime](../README.md) uses the SHA-256 precompile. A public key is 32 B and a signature is 7,856 B. Any contract can use `STATICCALL` to check a signature, including ERC-1271 wallets, Safe and ERC-7579 modules, and contracts that validate [Capability Fragments](https://github.com/glaux-eth/slh-dsa-verifier/blob/main/docs/CAPABILITY_FRAGMENTS.md).

The [benchmark](../README.md#interpreting-the-results) measured identical verifier-frame gas for `GlauxSlhVerifier` on both forks, excluding transaction and calldata charges.

| Samples per fork | Execution gas range | Median |
| --- | ---: | ---: |
| 32 accepted vector entries | 758,525–880,420 | 831,665 |
| 153 full verifications including rejections | 758,525–1,148,620 | 827,569 |

For the single `openssl-message-32` fixture, the [reproduction report](../reports/reproduction.md#standalone-transaction-estimates) records **826,860 gas** for `GlauxSlhVerifier` (`GlauxPure`). The [optional EVMHASH replay](evmhash-compact.md) records **560,745 gas** for `E0Compact` on the same input with the same verifier-frame meter. The table above covers only `GlauxSlhVerifier`.

The `pq-stark-prover` quorum cost model uses 856,821 execution gas per signature for direct Solidity comparison, based on a separate ACVP reference sample from `slh-dsa-verifier`.

## Circle Arc and draft EIP-8538 precompiles

ERC-1271 wallets, account modules and multisigs can use `STATICCALL` where the chain provides the precompile. Adding one requires a protocol upgrade. Both [interfaces modeled here](live-client-benchmarking.md#pinned-wire-and-gas-assumptions) use SHA2-128s with an empty context.

For a 32-byte message, Circle Arc's Zero6 tariff is 230,006 gas. The pinned EIP-8538 draft leaves the native base price open. The [reported execution gas](../reports/reproduction.md#standalone-transaction-estimates) comes from local Solidity simulations.

## Draft EIP-8562 proof frames

[EIP-8562 (ethereum/EIPs#12945)](https://github.com/ethereum/EIPs/pull/12945) proposes native verification for NIST category 5 keys, including keys held in hardware security modules (HSMs) or key management services (KMSs).

| Parameter set | Provisional address | Public key | Signature | Native verification gas |
| --- | --- | ---: | ---: | ---: |
| `SLH-DSA-SHAKE-256s` | `0x81a4` | 64 B | 29,792 B | 215,700 |
| `SLH-DSA-SHAKE-256f` | `0x81a5` | 64 B | 49,856 B | 447,500 |

Both addresses are **claim-only**. Only an [EIP-8141 proof frame](https://eips.ethereum.org/EIPS/eip-8141#protocol-verifiers) targeting the address directly can invoke the verifier. An ordinary `CALL` or `STATICCALL` fails with an exceptional halt in the callee. Contracts can test a claim with `HASCLAIM`, but cannot use these addresses to inspect arbitrary signatures or verify signatures supplied to ERC-1271.

This separation allows future aggregation to strip signatures from proof frames. EIP-8562 itself retains them.

Five raw 256s signatures alone occupy 5 × 29,792 B = 148,960 B, exceeding [Geth's transaction pool limit](https://github.com/ethereum/go-ethereum/blob/master/core/txpool/legacypool/legacypool.go) for gossip on Ethereum (128 KiB, or 131,072 B). Separately, both tariffs exceed EIP-8141's proposed 100,000 gas public mempool validation budget.

## Recursive STARK aggregation

[`pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover) combines SHA2-128s signatures off-chain. A contract verifies one proof on today's EVM without a hard fork.

- **Batch.** An [Ethereum Mainnet transaction](https://etherscan.io/tx/0x7cd002451fa8a1f11860d078981096d83e86a76acc7f07d5939ed9c300690a32) used 4,899,342 gas for 128 signatures, or 38,277 gas per signature rounded up. The demo ran with `pq-stark-prover v0.3.0` (verifier bytecode preserved unchanged in the frozen `v0.3.1` core).
- **Threshold quorum ([`v2.0.0` companion](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v2.0.0)).** The prototype supports up to 128 signers. The measured blinded cubic `Fp3` fixture is the [`v0.9.0` baseline](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v0.9.0) (unchanged from `v0.5.1`, not re-run for `v2.0.0`). It used two approvals at capacity 16. The 103,993 B wire proof yielded 104,388 B of calldata and an estimated 104,504 B signed transaction, within 128 KiB.

Verification cost 3,110,749 gas, unchanged from `v0.5.1` (down 574,420 gas, 15.59%, from `v0.5.0`). The controller's 3,224,648 gas execution cost includes verification and the target call. The fixture transaction totals 4,900,324 gas with 1,061 zero calldata bytes and a 2,800 gas refund. With all calldata bytes nonzero and no refund, the worst case is 4,915,856 gas, or 29.3% of [EIP-7825's 16,777,216 gas cap](https://eips.ethereum.org/EIPS/eip-7825).

Holding the worst-case quorum cost fixed, the **5-signer gas break-even** uses the **856,821 gas ACVP sample**. At that price, five direct `SLH-DSA-SHA2-128s` signers cost 4,933,585 gas versus 4,915,856 gas for the quorum. For a 9-of-12 council, direct verification costs 8,863,653 gas, **1.8031×** the quorum total. [Quorum cost model](pq-aa-comparison-matrix.md#quorum-comparison)

Using this kit's **831,665 gas median** with the same model, five direct signers cost 4,807,805 gas, below the 4,915,856 gas quorum total. The gas break-even shifts to **6 signers**. At 9-of-12, direct verification costs 8,637,249 gas, about **1.757×** the quorum total. Both cases have a calldata break-even of 14 signers. Applying the fixture figures to other thresholds or capacities is an extrapolation.
