# FIPS 205 EVM benchmark kit

This kit compares three EVM transports for verifying FIPS 205 `SLH-DSA-SHA2-128s` signatures. It checks each transport against a shared corpus and accounts for the calldata bytes and execution gas of each verification path. The contracts are unaudited and intended for benchmarking and conformance testing. [FIPS 205 standard](https://doi.org/10.6028/NIST.FIPS.205)

| Transport | Input on the wire | FIPS 205 context | Bytes for a 32-byte message | Execution gas basis |
| --- | --- | --- | ---: | --- |
| `GlauxPure` | `verifyPure(pk, ctx, m, sig)` | 0–255 bytes | 8,196 | Foundry measurement of the pinned Solidity verifier, which uses the SHA-256 precompile at `0x02` |
| `ArcIPQ` | `verifySlhDsaSha2128s(pk, m, sig)` | Empty | 8,132 | Zero6 tariff of `230,000 + 6 × ceil(len(m) / 32)`, equal to `230,006` for a 32-byte message |
| `Draft8538Raw` | `pk || sig || m` | Empty | 7,920 | Local Solidity simulation. The draft leaves the native base tariff open. |

The table uses a 32-byte public key, a 7,856-byte signature, and an empty context for all three transports. The counts apply to the verifier inputs, excluding any outer adapter wrapper. The raw input has no selector, padding, or length words and returns a 32-byte word containing `1` or `0`. The pinned EIP-8538 draft, previously numbered 8800, proposes `0x14` for SHA2-128s and `0x15` for SHA2-192s. The adapter takes a configurable target for local simulation. [Arc precompile source](https://github.com/circlefin/arc-node/blob/69280c041718ae59a638fb4dd5744e70a12cf5b0/crates/pq-precompile/src/lib.rs) · [EIP-8538 proposal](https://github.com/ethereum/EIPs/pull/12812/files)

`GlauxPure` uses the standalone Solidity `GlauxSlhVerifier` as its baseline. Its `2,058 B` runtime has no storage and calls only the SHA-256 precompile, giving it a focused audit scope covering Pure SLH-DSA-SHA2-128s verification. [glaux-eth/slh-dsa-verifier](https://github.com/glaux-eth/slh-dsa-verifier)

The Glaux reference smart account (`v0.6.0`) uses the same byte-identical verifier for dormant post-quantum reserves, migration through `MIGRA`, and native `n = 0` PQ-only accounts. [glaux-eth/glaux](https://github.com/glaux-eth/glaux)

## Circle Arc adapter and module

The earlier proof of concept called Arc with the four-argument Solidity ABI and required a nonempty context. Arc's precompile at `0x1800000000000000000000000000000000000004` accepts three arguments and verifies Pure signatures with an empty context. `ArcDualPathSlhVerifier` keeps the four-argument interface for callers. It forwards empty-context verification to Arc after checking that the native target accepts a known signature and rejects the same signature with a flipped message bit. Nonempty contexts and native calls without a usable answer go to the Solidity fallback with the original inputs. The probe checks those two verdicts and the response format. [Arc precompile source](https://github.com/circlefin/arc-node/blob/69280c041718ae59a638fb4dd5744e70a12cf5b0/crates/pq-precompile/src/lib.rs)

`ArcSlhPqModule` v2 binds approvals to the chain ID, account, module deployment, and action fields in a 32-byte digest. Signers use an empty FIPS 205 context for transfers and ERC-1271 approvals, so both verifier paths receive the same signed digest. `SIGNER_SET_HASH` is immutable and independent of `GlauxAccount`'s `PQ_ROOT_SLOT`. Reserve rotation through `pqCert` requires a separate `pqSetModule` update to change the module's signers.

## Reproduce

Use Python 3.10 or later, Foundry 1.7.1, and Solidity 0.8.28. Run `forge build --use 0.8.28` once if the compiler is missing locally. OpenSSL 3.5 or later is required to regenerate the signed fixtures. The checked-in corpus and Python verifier support running against the existing signatures on systems with older OpenSSL. [OpenSSL SLH-DSA support](https://docs.openssl.org/master/man7/EVP_SIGNATURE-SLH-DSA/)

```sh
make reproduce
```

The entry point verifies the corpus inventory, runs the Foundry and Python checks, and writes these reports. By default it re-signs and compares fixtures only when OpenSSL supports SLH-DSA, and prints `SKIPPED` otherwise. Use `make reproduce REGENERATE=1` to require regeneration, or `make reproduce REGENERATE=0` to check the checked-in corpus without re-signing fixtures. `ForkProbeTest` detects the executed hardfork at runtime from CLZ (EIP-7939) and the MODEXP length bound (EIP-7823). The runners reject a Prague or Osaka log whose detected fork differs from its profile.

| Report | Contents |
| --- | --- |
| `reports/conformance.jsonl` | Vector verdicts and transport support, with zero unexplained disagreements required |
| `reports/gas.csv` | Calldata size and composition, execution gas where available, and EIP-7623 costs |
| `reports/reproduction.md` | Reproduction details and the sources of the gas results |

The corpus combines NIST ACVP verification samples, deterministic OpenSSL signatures, and malformed inputs. The empty-context corpus includes empty-context projections of the NIST Pure group. The context corpus retains each original nonempty-context case. It covers Pure signing with empty and nonempty contexts, internal and prehash domain mismatches, and the module's v2 action digests. The `ctxneg-*` rows in the context corpus sign under fixed-seed keys with contexts of 0, 1, 32 and 255 bytes, then move only the context and message boundary: stripped, first or last bit flipped, truncated, extended by `0x00`, moved into the message, shifted by one byte in either direction, or carried into the message with its length byte. The empty-context key adds one-byte injected contexts and the Pure prefix moved into the message. They match the 34-vector Noble-signed [`pq-measure` corpus artifact](https://github.com/siriusthemaster/pq-measure/blob/23769305ac8707866a084b3a59a48a2cf0d2224e/slh/corpus/context-negatives.json) byte for byte (the accompanying [forum summary](https://ethresear.ch/t/26423/2) lists different context lengths). The signing material published with the sample vectors is for testing only. The module fixture uses a deterministic account and deployment address so both action digests can be reproduced off-chain. [Corpus inventory](corpus/SHA256SUMS) · [Upstream pins](pins.lock.json)

## EIP-8538 test vectors

[Download the JSON vectors](reports/eip8538_test_vectors.json) · [JSON Schema](schemas/eip8538_test_vectors.schema.json) · [Replay instructions](docs/live-client-benchmarking.md#raw-eip-8538-vectors)

For client tests and `execution-spec-tests` parametrization, pass each `input` directly to the draft precompile and compare the full 32-byte return value with `expected_output`. The first 66 calls follow the 140-row corpus in runner order. Two `supplemental` controls cover a 7,887-byte short call and a positive NIST ACVP signing sample. The file contains raw calls and expected results. A state test supplies its own fork, transaction and gas budget.

Regenerate with `make export-eip8538` using Python 3.10+ and the pinned files. Run `python3 python/export_eip8538_vectors.py --check` to check for drift without rewriting the report. CI runs this check during `make reproduce`.

## Interpreting the results

Foundry executes the Solidity verifier and the local Arc and draft simulations. The Arc simulation uses Solidity-verified fixtures and charges a local approximation of the published Zero6 tariff. The Python model calculates that tariff exactly. The draft simulation uses Solidity verification behind a raw ABI. These results cover the pinned source, local simulation, and accounting model. Live execution on an `arc-node` binary and a native Ethereum draft implementation remain outside the benchmark.

For standalone transaction estimates, the EIP-7623 floor uses `T = zero_bytes + 4 × nonzero_bytes` and takes `max(21,000 + 4 × T + net_execution_gas, 21,000 + 10 × T)`. A verifier called from another contract contributes execution gas to that transaction. The floor applies to the transaction's full calldata. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)

### EIP-8538 / EIP-8800 edge cases

Each vector's `expected` field gives the Pure verdict. The [conformance report](reports/conformance.jsonl) also checks whether each transport can answer. A supported rejection is `(true, false)`. An unsupported request is `(false, false)`.

| Inputs | Checks |
| --- | --- |
| Contexts of 1, 21 and 255 bytes | `GlauxPure` accepts the bound signature and rejects a changed context or a context added to an empty-context signature. Both empty-context adapters decline all three requests. Stripping the bound context gives a supported rejection on all three transports. |
| Context of 256 bytes | Extending the valid 255-byte context by one byte tests accidental truncation. `GlauxPure` rejects it and both empty-context adapters decline it. |
| Internal and prehash signatures | Algorithm 20 verifies the original signed bytes. Pure verification (Algorithm 24) rejects signatures made over the raw message or with the context length omitted. The SHA-256 pair holds the OID and digest fixed and changes only the domain byte between Pure and HashSLH-DSA (Algorithm 25). |
| 31/33-byte keys and 7,855/7,857-byte signatures | `GlauxPure` returns false. The Arc simulation reverts on malformed ABI fields and the draft adapter declines them before packing. Two cases shift the field boundary while preserving a valid raw byte string. |
| Empty, 65-byte and 1,024-byte messages | All transports accept the signed messages and reject a flipped bit in the empty message's signature or the final byte of either longer message. |

The [live client benchmarking guide](docs/live-client-benchmarking.md) exports the same inputs for a native client and explains how to report its verdicts and gas separately.

[License](LICENSE) · [Notices](NOTICE) · [Security reporting](SECURITY.md)

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))
