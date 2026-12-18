# Optional comparison with E0Compact

[EVMHASH v0.1.0](https://github.com/mickeyjoes/evmhash/releases/tag/v0.1.0) is Mickey Joe’s unaudited Pure SLH-DSA-SHA2-128s research verifier. It shares one 15-step WOTS+ suffix across 245 chains. This test reuses Samuele Martinalli’s Glaux fixture, four-argument ABI and `WireMeter`. It measures a second implementation of the same transport and leaves the three-transport reports unchanged.

Use the kit’s Foundry 1.7.1 and cached solc 0.8.28. From the kit root, set `release` to a local checkout or extracted copy of v0.1.0. The runtime is the 0x-prefixed hex file, without the initialization prefix.

```sh
(
  set -eu
  release=../evmhash
  runtime=$(cat "$release/implementation/build/E0Compact.runtime.hex")
  export EVMHASH_COMPACT_RUNTIME="$runtime"
  forge test --offline --match-contract '^(EvmhashCompactTest|ForkProbeTest)$' -vv
  FOUNDRY_CONFIG="$PWD/foundry.osaka.toml" forge test --offline --match-contract '^(EvmhashCompactTest|ForkProbeTest)$' -vv
)
```

Expect `FORK prague` and `FORK osaka` respectively, both with `E0Compact openssl-message-32 verifier gas 560745`. On this fixture, `E0Compact` uses **560,745 gas** and `GlauxSlhVerifier` (`GlauxPure`) uses **826,860 gas**. Both measurements exclude the outer call and transaction charges. The [reproduction report](../reports/reproduction.md) gives a median of **831,665 gas** for `GlauxSlhVerifier` across 32 accepted vector entries per fork.

The comparison checks the SHA-256 of the 3,905-byte runtime and the 8,196-byte ABI payload, then requires a canonical true and a canonical false after flipping the low bit of the first message byte. It installs bytes only in Foundry test memory. With the variable unset the optional test skips. No runtime download or new filesystem permission is needed by Forge.

See the [deterministic generator](https://github.com/mickeyjoes/evmhash/blob/v0.1.0/implementation/assemble.py) and [benchmark evidence](https://github.com/mickeyjoes/evmhash/blob/v0.1.0/analysis/BENCHMARK.md) for source, scope and prior work. These two checks cover a single fixture and its mutation.
