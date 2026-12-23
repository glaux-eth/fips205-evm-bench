# FIPS 205 EVM benchmark kit

Reproducible Foundry and Python benchmark and conformance suite for NIST FIPS 205 `SLH-DSA` signature verification on the EVM.

The Pure Solidity verifier `GlauxSlhVerifier` uses **826,860 gas** to verify the FIPS 205 `SLH-DSA-SHA2-128s` fixture `openssl-message-32` on both Prague and Osaka. Its median is **831,665 gas** across 32 accepted vector entries per fork. These local EVM measurements cover the verifier frame and exclude transaction and calldata charges. [Gas report](reports/gas.csv) · [Reproduction summary](reports/reproduction.md)

**Rejecting a crafted invalid signature cost 1,148,620 gas (+351,000 gas)** in the highest-cost matched pair on both forks. The valid signature cost **797,620 gas** with the same public key, message and context. This measured rejection cost informs denial-of-service analysis and precompile pricing. [Paired verification results](reports/reproduction.md#paired-worst-case-verification)

- **EEST / EIP-8538 fixtures.** Generate **46 curated vectors** for Ethereum Execution Spec Tests from the full **108-call** export. [EEST submission guide](docs/eip8538-upstream-submission.md) · [Full JSON export](reports/eip8538_test_vectors.json)
- **EIP-8563 `KECCAKF1600`.** Explore hash-gas crossover prices for leanSPHINCS, Merkle openings and SLH-DSA. [Pricing analysis](docs/eip-8563-crossover.md)
- **Post-quantum account abstraction (PQ-AA).** Compare Solidity verification, Capability Fragments, STARK batches and quorums, and proposed protocol operations. [PQ-AA comparison matrix](docs/pq-aa-comparison-matrix.md)

The contracts are unaudited and intended for benchmarking and conformance testing. [Security policy](SECURITY.md) · [FIPS 205 standard](https://doi.org/10.6028/NIST.FIPS.205)

## Conformance

The independent Python oracle and Solidity verifier agree across **180 vector entries representing 173 content-distinct inputs**. The matrix also checks the Circle Arc ABI and EIP-8538 draft wire format with local models and simulations.

| Conformance basis | Rows | What produced the result |
| --- | ---: | --- |
| `executed` | 540 | The Python oracle and the sampled Solidity verifier on Prague and Osaka |
| `replayed` | 687 | Arc fixture and draft simulation observations, and their Python model results. Arc length reverts have wire payloads and are included here. |
| `adapter-declined` | 393 | Requests the adapter skipped before constructing a verifier payload |

Zero rows disagree with their expected support and verdict. The `ctxneg-*` subset contains 31 distinct inputs across 34 entries. SHA-256 deduplication length-prefixes each field in `pk, ctx, m, sig` order to preserve boundary moves. The unframed hash `sha256(pk || ctx || m || sig)` yields 164 digests across the corpus and 23 in that subset. [Conformance report](reports/conformance.jsonl) · [Corpus vector schema](schemas/vector.schema.json) · [Conformance row schema](schemas/result.schema.json)

## Reproduce

Use Python 3.10 or later, Foundry 1.7.1, and Solidity 0.8.28. Run `forge build --use 0.8.28` once if the compiler is missing locally. OpenSSL 3.5 or later is required to regenerate the signed fixtures. The checked-in corpus and Python verifier support running against the existing signatures on systems with older OpenSSL. [OpenSSL SLH-DSA support](https://docs.openssl.org/master/man7/EVP_SIGNATURE-SLH-DSA/)

```sh
make reproduce
```

The entry point verifies the corpus inventory, runs the Foundry and Python checks, and writes these reports. By default it re-signs and compares fixtures only when OpenSSL supports SLH-DSA, and prints `SKIPPED` otherwise. Use `make reproduce REGENERATE=1` to require regeneration, or `make reproduce REGENERATE=0` to check the checked-in corpus without re-signing fixtures. Both profiles compile for Prague and use `isolate = true`. The Osaka profile executes the same bytecode under Osaka rules. `ForkProbeTest` detects the executed hardfork at runtime from CLZ (EIP-7939) and the MODEXP length bound (EIP-7823). The runners require both logs and check the detected fork and the complete sample inventory in each. CI checks that reproduction leaves the committed corpus and reports byte-for-byte unchanged. Run `python3 -m unittest discover` for the Python checks alone.

| Report | Contents |
| --- | --- |
| `reports/conformance.jsonl` | Vector verdicts, transport support and observation basis |
| `reports/gas.csv` | Calldata size and composition, execution gas where available, and EIP-7623 costs |
| `reports/reproduction.md` | Conformance counts, execution gas distributions, paired SHA-256 and gas ratios, and representative transaction estimates |
| `reports/eip8538_test_vectors.json` | Raw calls, provenance, expected return words and calldata floors for the pinned draft |

## EIP-8538 test vectors

[View the JSON vectors](reports/eip8538_test_vectors.json) · [JSON Schema](schemas/eip8538_test_vectors.schema.json) · [Replay instructions](docs/live-client-benchmarking.md#raw-eip-8538-vectors)

For client tests and `execution-spec-tests` parametrization, pass each `input` directly to the draft precompile and compare the full 32-byte return value with `expected_output`. The export has **102 distinct raw inputs across 108 calls**. The first 106 calls follow the corpus in runner order. Two `supplemental` controls cover a 7,887-byte short call and a positive NIST ACVP signing sample. The export records the `draft_commit`. A state test supplies its own fork, transaction and gas budget.

Regenerate with `make export-eip8538` using Python 3.10+ and the pinned files. Run `python3 python/export_eip8538_vectors.py --check` to check for drift without rewriting the report. The submission guide shows how to generate the 46-call subset and use it in an EEST state test. [Curated export and state test](docs/eip8538-upstream-submission.md)

## Interpreting the results

Each vector entry contributes one sample per fork. The 32 accepted entries represent 28 distinct inputs. The table covers the corpus entries that reach full SLH-DSA verification. The highest-cost sample, `andreolf-worst-0`, fails at the root comparison. [Gas report](reports/gas.csv)

| `GlauxSlhVerifier` on each fork | Samples | Min | Median | Mean | Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| Accepted vector entries | 32 | 758,525 | 831,665 | 827,855.5 | 880,420 |
| All full verifications, including rejections | 153 | 758,525 | 827,569 | 836,215.7 | 1,148,620 |

On `openssl-message-32`, the [optional EVMHASH comparison](docs/evmhash-compact.md) measures **560,745 gas** for `E0Compact` and **826,860 gas** for `GlauxSlhVerifier` using the same ABI and verifier-frame meter. Only `GlauxSlhVerifier` contributes to the table above.

Across the [five matched pairs](reports/reproduction.md#paired-worst-case-verification), mean SHA-256 calls rose from 2,112 to 3,090 (**1.463068×**). Mean Solidity execution gas rose from 825,817 to 1,143,667 (**1.384892×**) on both forks. Each additional WOTS+ chain step cost 325 gas in these pairs. Fixed work such as decoding the arguments and reading the authentication paths keeps the gas ratio below the hash ratio. The measurement excludes transaction calldata charges. The observed maximum applies to this corpus and gives no upper bound for other inputs.

The Arc simulation replays Solidity-verified fixtures and approximates the published Zero6 tariff. At the pinned Arc revision, well-formed ABI calls with a wrong key or signature length revert with `Error(string)` after the Zero6 base and message charge, and the adapter records `(false, false)`. The pinned EIP-8538 draft returns a successful 32-byte zero word for raw input below 7,888 bytes or signatures that fail verification. Its native base price is unspecified at that revision. [Live client assumptions](docs/live-client-benchmarking.md#pinned-wire-and-gas-assumptions)

For a standalone Ethereum transaction that uses the verifier payload as its entire calldata, the estimate applies EIP-7623 with `T = zero_bytes + 4 × nonzero_bytes` and takes `max(21,000 + 4 × T + net_execution_gas, 21,000 + 10 × T)`. For calls routed through a contract, use the outer transaction's full calldata and include execution in that transaction's gas calculation. Arc estimates use the same Ethereum envelope for comparison. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)

### EIP-8538 / EIP-8800 edge cases

Each vector's `expected` field gives the Pure verdict. The [conformance report](reports/conformance.jsonl) also checks whether each transport can answer. A supported rejection is `(true, false)`. An unsupported request is `(false, false)`.

| Inputs | Checks |
| --- | --- |
| Contexts of 1, 21 and 255 bytes | `GlauxPure` accepts the bound signature and rejects a changed context or a context added to an empty-context signature. Both empty-context adapters decline all three requests. Stripping the bound context gives a supported rejection on all three transports. |
| Context of 256 bytes | Extending the valid 255-byte context by one byte tests accidental truncation. `GlauxPure` rejects it and both empty-context adapters decline it. |
| Internal and prehash signatures | Algorithm 20 verifies the original signed bytes. Pure verification (Algorithm 24) rejects signatures made over the raw message or with the context length omitted. The SHA-256 pair holds the OID and digest fixed and changes only the domain byte between Pure and HashSLH-DSA (Algorithm 25). |
| 31/33-byte keys and 7,855/7,857-byte signatures | `GlauxPure` returns false. The Arc simulation reverts on malformed ABI fields and the draft adapter declines them before packing. Two cases shift the field boundary while preserving a valid raw byte string. |
| 32-byte key with a changed `PK.root` | The corpus and dedicated Python and Foundry checks cover a last-bit flip in the root of `openssl-message-32` with the original seed, message and signature. |
| Empty, 65-byte and 1,024-byte messages | All transports accept the signed messages and reject a flipped bit in the empty message's signature or the final byte of either longer message. |

## Precompile modeling and wire formats

| Transport | Input on the wire | FIPS 205 context | Bytes for a 32-byte message | Gas basis |
| --- | --- | --- | ---: | --- |
| `GlauxPure` | `verifyPure(pk, ctx, m, sig)` | 0–255 bytes | 8,196 | Foundry measurement of the pinned Solidity verifier, which uses the SHA-256 precompile at `0x02` |
| `ArcIPQ` | `verifySlhDsaSha2128s(pk, m, sig)` | Empty | 8,132 | Modeled from the published Zero6 tariff of `230,000 + 6 × ceil(len(m) / 32)`, equal to `230,006` for a 32-byte message |
| `Draft8538Raw` | `pk || sig || m` | Empty | 7,920 | Local Solidity simulation. The draft leaves the native base tariff open. |

The table uses a 32-byte public key, a 7,856-byte signature, and an empty context for all three transports. The counts apply to the verifier inputs, excluding any outer adapter wrapper. The pinned EIP-8538 draft, previously numbered 8800, proposes `0x14` for SHA2-128s. The adapter takes a configurable target for local simulation. [Arc precompile source](https://github.com/circlefin/arc-node/blob/69280c041718ae59a638fb4dd5744e70a12cf5b0/crates/pq-precompile/src/lib.rs) · [Pinned EIP-8538 draft](https://github.com/ethereum/EIPs/blob/c35f0ff6f5df37c5dbed8133adcd934f1d025ea6/EIPS/eip-8538.md)

The Arc fixture simulation used **231,102 gas** for `openssl-message-32` on each fork, including fixture lookup and a loop that approximates the tariff. Native client benchmarking is a separate procedure. [Transaction estimates and measurement scope](reports/reproduction.md#standalone-transaction-estimates) · [Live client benchmarking guide](docs/live-client-benchmarking.md)

`GlauxPure` calls the vendored `GlauxSlhVerifier` pinned to `slh-dsa-verifier` `v0.1.0` (the 2,058-byte runtime is identical in `v0.2.0`). It has no storage and calls only the SHA-256 precompile. The Prague and Osaka runs check the source SHA-256 and runtime Keccak-256 against the parity lock. [Vendored verifier](src/vendor/GlauxSlhVerifier.sol) · [Pinned release](https://github.com/glaux-eth/slh-dsa-verifier/releases/tag/v0.1.0) · [Latest standalone release](https://github.com/glaux-eth/slh-dsa-verifier/releases/latest) · [Parity lock](parity.lock.json)

## Circle Arc adapter and module

Arc's [precompile](https://github.com/circlefin/arc-node/blob/69280c041718ae59a638fb4dd5744e70a12cf5b0/crates/pq-precompile/src/lib.rs) at `0x1800000000000000000000000000000000000004` accepts three arguments and verifies Pure signatures with an empty context. [`ArcDualPathSlhVerifier`](contracts/arc/ArcDualPathSlhVerifier.sol) keeps the four-argument `verifyPure` interface. Nonempty contexts, keys other than 32 bytes and signatures other than 7,856 bytes go straight to `FALLBACK_VERIFIER` with the original inputs.

At deployment, `nativeHealthy()` checks that Arc accepts a known signature and rejects it after a message bit flips. Success sets `nativeLatched` permanently and emits `NativePrecompileLatched`. If Arc activates later, anyone can call `latchNative()` to repeat the check and set the latch. A failed check returns `false` and leaves the latch unchanged.

`verifyPure` is always read-only. While unlatched, it probes on each eligible request. A failed probe sends the request to Solidity. A successful probe takes two calls before the actual verification. **Once latched, each eligible request makes one native call.** The adapter trusts any canonical boolean verdict, including `false`, without rechecking the precompile. A revert, missing answer or malformed return still triggers the Solidity fallback.

`ArcSlhPqModule` v2 binds 2-of-m approvals to the chain ID, account, module deployment, and action fields in a 32-byte digest. Signers use an empty FIPS 205 context for transfers and ERC-1271 approvals, so both verifier paths receive the same signed digest. `SIGNER_SET_HASH` is immutable and independent of `GlauxAccount`'s `PQ_ROOT_SLOT`. Reserve rotation through `pqCert` requires a separate `pqSetModule` update to change the module's signers. [Arc account module](contracts/arc/ArcSlhPqModule.sol)

## Corpus coverage

The corpus combines NIST ACVP verification samples, deterministic OpenSSL signatures and malformed inputs. The context corpus retains the original nonempty-context Pure cases. Locally stripped cases carry `source: "acvp-derived"` and a `derived_from` ACVP case ID. The corpus also covers internal and prehash domain mismatches and the module's v2 action digests. The `ctxneg-*` rows use fixed-seed keys and contexts of 0, 1, 32 and 255 bytes. Negative cases alter context bytes, move bytes across the context and message boundary, or move the Pure prefix into the message. Two cases in this subset extend the context to 256 bytes and exercise the length guard. The single-bit mutations of `openssl-message-32` cover R, selected FORS and WOTS+ elements, all seven hypertree layers, and both halves of the public key. The reference verifier rejects all these mutations after full verification. The module fixture uses a deterministic account and deployment address so both action digests can be reproduced off-chain. [Corpus inventory](corpus/SHA256SUMS) · [Upstream pins](pins.lock.json) · [`pq-measure` context-negative artifact](https://github.com/siriusthemaster/pq-measure/blob/23769305ac8707866a084b3a59a48a2cf0d2224e/slh/corpus/context-negatives.json)

The [MIT-licensed response files](corpus/mldsa-gas-bench/MANIFEST.json) come from [andreolf/mldsa-gas-bench](https://github.com/andreolf/mldsa-gas-bench/tree/4328ebd719831016b83fc9b93e60bf671aeece7d). For counts 0–4, `andreolf-valid-*` and `andreolf-worst-*` share a public key, a 32-byte message and an empty context. The generator checks the message suffix before extracting each signature from `sm`. Python and OpenSSL verify both verdicts. The inventory covers both complete upstream files, including the 15 unused baselines.

## Documentation

| Guide | Covers |
| --- | --- |
| [Live client benchmarking](docs/live-client-benchmarking.md) | Replay pinned fixtures and measure native verdicts and gas |
| [EIP-8538 upstream submission](docs/eip8538-upstream-submission.md) | Generate the curated fixture and fill an EEST state test |
| [EIP-8562 comparison](docs/eip-8562-comparison.md) | Solidity, precompiles, proof frames and recursive STARKs |
| [EIP-8563 crossover](docs/eip-8563-crossover.md) | Hash-only gas models for `KECCAKF1600` |
| [EVMHASH E0Compact comparison](docs/evmhash-compact.md) | Replay a fixture with a second Solidity-compatible verifier |
| [Hegotá devnet-1 readiness](docs/hegota-devnet1-readiness.md) | Offline estimates for verification, calldata and delegation |
| [PQ-AA comparison matrix](docs/pq-aa-comparison-matrix.md) | Measured and modeled costs across account authentication paths |

## Related repositories

- [glaux](https://github.com/glaux-eth/glaux) for post-quantum Ethereum accounts.
- [slh-dsa-verifier](https://github.com/glaux-eth/slh-dsa-verifier) for the standalone Solidity verifier.
- [leansphincs-verifier](https://github.com/glaux-eth/leansphincs-verifier) (`v0.1.0`) for the standalone `leanSPHINCS-160` Solidity and Yul verifier (not FIPS 205).
- [pq-stark-prover](https://github.com/glaux-eth/pq-stark-prover) for recursive batch verification.
- [glaux-eth/.github](https://github.com/glaux-eth/.github) for the organization overview.

## License and attribution

[License](LICENSE) · [Notices](NOTICE) · [Security reporting](SECURITY.md)

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

AI tools assisted with implementation and review.

Contact `glaux-eth@protonmail.com`.
