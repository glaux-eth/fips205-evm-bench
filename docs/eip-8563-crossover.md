# EIP-8563 gas crossover for `KECCAKF1600`

**60 gas per permutation is the ceiling for independent Keccak-256 hashes.** For any input of `b >= 0` bytes, the native hash tariff divided by the number of permutations satisfies

```text
(30 + 6*ceil(b/32)) / (floor(b/136) + 1) <= 60
```

Let `q = floor(b/136) + 1`. Since `b < 136q <= 160q`, the EVM charges at most `5q` words. The ratio is at most `30/q + 30`, strictly below 60 for `q > 1`. With one permutation, only **129–135 B** reach five words. For long inputs the ratio tends to `6 × 136/32 = 25.5` gas per permutation.

Summing the bound over independent hashes gives the same ceiling. At **`p >= 60`**, replacing `KECCAK256` with `KECCAKF1600` while preserving each digest cannot save hash gas, even with free sponge framing. Every same-digest workload below costs strictly more at 60 and throughout 150–300. A shared prefix of **at least 136 B** can change the calculation if a verifier reuses the state after absorbing complete blocks. I assume no such reuse.

For SLH-DSA, the main benefit is access to **SHAKE256** on the EVM. The raw permutation lets a contract implement the SHAKE sponge. The fixed `KECCAK256` opcode cannot supply its domain separation or variable-length output.

## Reproduce

I use the provisional 60 gas in [ethereum/EIPs#12961](https://github.com/ethereum/EIPs/pull/12961), sweep 150–300 in steps of 25 and stress test 500. Run from the repository root with Python 3.9+ and the standard library.

```sh
python3 scripts/bench_eip8563_sweep.py
python3 scripts/bench_eip8563_sweep.py --check
python3 scripts/bench_eip8563_sweep.py --json --prices 42 43 44 54 60 150 300
python3 -m unittest tests.test_eip8563_sweep
```

The [script](../scripts/bench_eip8563_sweep.py) prints the [tables](#hash-gas-per-signature-parent-or-opening). `--check` compares them byte for byte without writing. `--write` refreshes them. `--json` includes the count and byte lengths of every step. Omit `--prices` for the default sweep.

## What the crossover measures

I assume pre-expanded memory and count hash gas only. With `w = ceil(b/32)`, the [Yellow Paper, appendices E and G](https://ethereum.github.io/yellowpaper/paper.pdf) and [EIP-2929](https://eips.ethereum.org/EIPS/eip-2929) give the following baselines.

| Symbol | Operation | Gas per call |
| --- | --- | ---: |
| K | `KECCAK256` | `30 + 6w` |
| S | SHA-256 precompile tariff | `60 + 12w` |
| W | SHA-256 with warm `STATICCALL` | `100 + 60 + 12w` |

For `o > 0` bytes of output, both sponges take `floor(b/136) + 1 + floor((o - 1)/136)` permutations. The final padded block supplies the first output block. For baseline gas `B` and total permutations `P`, signed savings are `B - p × P`. The tie price is `B/P`. The last integer price with a strict win is `floor((B - 1)/P)`.

**W is asymmetric.** `sha256_warm` includes +100 gas per warm `STATICCALL`. The permutation total excludes mandatory EVM sponge framing, including initializing the 200 B state, applying the suffix (`0x01` or `0x1f`) and final `0x80` bit, XORing blocks and extracting the digest. Positive savings against W at 150–200 are optimistic upper bounds. At 175, `lean-eip8141` has only `152528 - 175 × 829 = 7453` gas of headroom against W. Just 10 gas of framing per hash would consume 8,120 gas. I exclude calldata, copies, stack setup and verifier control flow.

## Hash schedules

### leanSPHINCS

I count a full successful verification, excluding any separate public-key hash. [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141#protocol-verifiers) appends four zero bytes to the 32-byte message. The two specifications give these parameters.

| Profile | Specification | N | Public key | Signature | FORS trees k | Layer heights | WOTS+C chains V | Digit sum T | Context |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| lean-eip8141 | [e03316df](https://github.com/ethereum/lean-sphincs/blob/e03316dff00781c6e11a9ddaba15d3f6b63a87d5/formal/Scheme/Spec.lean) | 18 | 36 B | 5,646 B | 16 | 5, 5, 18 | 36 | 340 | 40 B |
| lean-160 | [5e06f773](https://github.com/ethereum/lean-sphincs/blob/5e06f773/formal/Scheme/Spec.lean) / [d06a1ad1](https://github.com/ethereum/lean-sphincs/blob/d06a1ad1e1173ff2a8fcdcfd7233e633ab85423f/formal/Scheme/Spec.lean) | 20 | 40 B | 6,772 B | 17 | 5, 5, 20 | 40 | 375 | 18 B |

Let `h` be the sum of the layer heights. Both profiles have FORS height 10, a `2N` byte key and a `2N` byte message. The signature occupies `N × (1 + 11k + 3V + h) + 12` bytes, including three 4-byte counters. Each layer verifies exactly `15V - T` chain steps. The seed and compressed address contribute `L = N + 22` bytes.

| Hash | Calls | Input bytes | lean-eip8141 (calls × bytes) | lean-160 (calls × bytes) |
| --- | --- | --- | ---: | ---: |
| Message | 1 | `3N + 2 + context + 2N` | 1 × 132 | 1 × 120 |
| FORS leaves and chains | `k + 3(15V - T)` | `L + N` | 616 × 58 | 692 × 62 |
| FORS and hypertree parents | `10k + h` | `L + 2N` | 188 × 76 | 200 × 82 |
| FORS roots | 1 | `L + kN` | 1 × 328 | 1 × 382 |
| Digit encoding | 3 | `L + N + 4` | 3 × 62 | 3 × 66 |
| WOTS+C public keys | 3 | `L + VN` | 3 × 688 | 3 × 842 |

Only the FORS roots and WOTS+C public keys cross the rate boundary. That gives `812 + 2 + 3 × 5 = 829` permutations for `lean-eip8141` and `900 + 2 + 3 × 6 = 920` for `lean-160`. Against K, the last strict wins are **43** and **42** gas per permutation. At 43, the EIP-8141 profile saves just `35664 - 43 × 829 = 17` gas before framing.

### Merkle openings

[K384](https://github.com/glaux-eth/pq-stark-prover/blob/v0.3.1/contracts/src/lib/K384.sol) takes 32 bytes from one Keccak-256 digest and 16 from a second. Each input starts with a distinct domain byte (`0x80` or `0x81`) and a tag. Two 48 B children give a 98 B input. A parent costs 108 gas today and ties at 54 gas per permutation. The XOF alternative squeezes 48 B from one SHAKE256 call with a two-byte prefix. **It changes the Merkle root** and requires a protocol change.

I model one independent first-round FRI opening before multiproof sharing. [v0.3.1](https://github.com/glaux-eth/pq-stark-prover/blob/v0.3.1/contracts/src/lib/OuterFri.sol) uses a 192 B leaf payload and 21 binary parents (`2^24 / 8` leaves). **K384-fp4 and XOF-fp4 are projections** assuming a 256 B leaf payload and `depth = 21`.

### SLH-DSA

I use [FIPS 205, Table 2 and §11.1](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf) with a 32 B message, pure mode and empty context. I count one `H_msg`, `k` FORS leaves, `ka + 63` parents, one `T_k`, seven `T_len` and the WOTS+ chains. To fix the signature-dependent chain lengths, I set each layer's WOTS+ input to `n` bytes of `0x78`. Including the three checksum digits gives 270 steps per layer for 128s and 390 for 192s. These are synthetic fixtures.

All SHA-256 columns and both SLH rows' K columns are **size proxies**. I charge `ceil(o/32)` fixed hashes of the same input length, including two for the 39 B output of `H_msg` in 192s. FIPS 205 §11.2 uses different inputs for SHA2-128s. It pads `PK.seed` to 64 B and appends a 22 B `ADRS^c`, so `F` hashes 102 B instead of 64 B. SHA2-192s uses SHA-512 for `H_msg`, `H` and `T_l`. Ethereum has [no SHA-512 precompile](https://github.com/ethereum/go-ethereum/blob/master/core/vm/contracts.go).

<!-- Generated by scripts/bench_eip8563_sweep.py -->
## Hash gas per signature, parent or opening

K = `KECCAK256`, S = SHA-256 tariff, W = SHA-256 with warm dispatch. All SHA-256 costs are size proxies.

| Workload | K comparison | Fixed calls | Permutations | K | S | W |
| --- | --- | --- | --- | --- | --- | --- |
| lean-eip8141 | same digest | 812 | 829 | 35664 | 71328 | 152528 |
| lean-160 | same digest | 900 | 920 | 39540 | 79080 | 169080 |
| K384-parent | same digest | 2 | 2 | 108 | 216 | 416 |
| XOF-parent | changed root | 2 | 1 | 108 | 216 | 416 |
| K384-v031 | same digest | 44 | 46 | 2412 | 4824 | 9224 |
| XOF-v031 | changed root | 44 | 23 | 2412 | 4824 | 9224 |
| K384-fp4 | same digest (projected) | 44 | 46 | 2436 | 4872 | 9272 |
| XOF-fp4 | changed root (projected) | 44 | 23 | 2436 | 4872 | 9272 |
| SLH-SHAKE-128s | fixed-hash proxies | 2144 | 2174 | 92196 | 184392 | 398792 |
| SLH-SHAKE-192s | fixed-hash proxies | 3058 | 3123 | 150228 | 300456 | 606256 |

## Crossover in gas per permutation

Each cell gives the exact tie price and the **last integer price with a strict win**.

| Workload | K tie (last win) | S tie (last win) | W tie (last win) |
| --- | --- | --- | --- |
| lean-eip8141 | 35664/829 (**43**) | 71328/829 (**86**) | 152528/829 (**183**) |
| lean-160 | 1977/46 (**42**) | 1977/23 (**85**) | 4227/23 (**183**) |
| K384-parent | 54 (**53**) | 108 (**107**) | 208 (**207**) |
| XOF-parent | 108 (**107**) | 216 (**215**) | 416 (**415**) |
| K384-v031 | 1206/23 (**52**) | 2412/23 (**104**) | 4612/23 (**200**) |
| XOF-v031 | 2412/23 (**104**) | 4824/23 (**209**) | 9224/23 (**401**) |
| K384-fp4 (projected) | 1218/23 (**52**) | 2436/23 (**105**) | 4636/23 (**201**) |
| XOF-fp4 (projected) | 2436/23 (**105**) | 4872/23 (**211**) | 9272/23 (**403**) |
| SLH-SHAKE-128s | 46098/1087 (**42**) | 92196/1087 (**84**) | 199396/1087 (**183**) |
| SLH-SHAKE-192s | 16692/347 (**48**) | 33384/347 (**96**) | 606256/3123 (**194**) |

## Permutation gas and signed savings

Columns show gas per permutation. Negative savings mean extra cost. W includes 100 gas per warm SHA-256 STATICCALL. KECCAKF1600 excludes sponge framing, so positive savings against W are optimistic upper bounds.

### KECCAKF1600 total

| Workload | 60 | 150 | 175 | 200 | 225 | 250 | 275 | 300 | 500 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| lean-eip8141 | 49740 | 124350 | 145075 | 165800 | 186525 | 207250 | 227975 | 248700 | 414500 |
| lean-160 | 55200 | 138000 | 161000 | 184000 | 207000 | 230000 | 253000 | 276000 | 460000 |
| K384-parent | 120 | 300 | 350 | 400 | 450 | 500 | 550 | 600 | 1000 |
| XOF-parent | 60 | 150 | 175 | 200 | 225 | 250 | 275 | 300 | 500 |
| K384-v031 | 2760 | 6900 | 8050 | 9200 | 10350 | 11500 | 12650 | 13800 | 23000 |
| XOF-v031 | 1380 | 3450 | 4025 | 4600 | 5175 | 5750 | 6325 | 6900 | 11500 |
| K384-fp4 (projected) | 2760 | 6900 | 8050 | 9200 | 10350 | 11500 | 12650 | 13800 | 23000 |
| XOF-fp4 (projected) | 1380 | 3450 | 4025 | 4600 | 5175 | 5750 | 6325 | 6900 | 11500 |
| SLH-SHAKE-128s | 130440 | 326100 | 380450 | 434800 | 489150 | 543500 | 597850 | 652200 | 1087000 |
| SLH-SHAKE-192s | 187380 | 468450 | 546525 | 624600 | 702675 | 780750 | 858825 | 936900 | 1561500 |

### Savings vs keccak256

| Workload | 60 | 150 | 175 | 200 | 225 | 250 | 275 | 300 | 500 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| lean-eip8141 | -14076 | -88686 | -109411 | -130136 | -150861 | -171586 | -192311 | -213036 | -378836 |
| lean-160 | -15660 | -98460 | -121460 | -144460 | -167460 | -190460 | -213460 | -236460 | -420460 |
| K384-parent | -12 | -192 | -242 | -292 | -342 | -392 | -442 | -492 | -892 |
| XOF-parent | 48 | -42 | -67 | -92 | -117 | -142 | -167 | -192 | -392 |
| K384-v031 | -348 | -4488 | -5638 | -6788 | -7938 | -9088 | -10238 | -11388 | -20588 |
| XOF-v031 | 1032 | -1038 | -1613 | -2188 | -2763 | -3338 | -3913 | -4488 | -9088 |
| K384-fp4 (projected) | -324 | -4464 | -5614 | -6764 | -7914 | -9064 | -10214 | -11364 | -20564 |
| XOF-fp4 (projected) | 1056 | -1014 | -1589 | -2164 | -2739 | -3314 | -3889 | -4464 | -9064 |
| SLH-SHAKE-128s | -38244 | -233904 | -288254 | -342604 | -396954 | -451304 | -505654 | -560004 | -994804 |
| SLH-SHAKE-192s | -37152 | -318222 | -396297 | -474372 | -552447 | -630522 | -708597 | -786672 | -1411272 |

### Savings vs sha256

| Workload | 60 | 150 | 175 | 200 | 225 | 250 | 275 | 300 | 500 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| lean-eip8141 | 21588 | -53022 | -73747 | -94472 | -115197 | -135922 | -156647 | -177372 | -343172 |
| lean-160 | 23880 | -58920 | -81920 | -104920 | -127920 | -150920 | -173920 | -196920 | -380920 |
| K384-parent | 96 | -84 | -134 | -184 | -234 | -284 | -334 | -384 | -784 |
| XOF-parent | 156 | 66 | 41 | 16 | -9 | -34 | -59 | -84 | -284 |
| K384-v031 | 2064 | -2076 | -3226 | -4376 | -5526 | -6676 | -7826 | -8976 | -18176 |
| XOF-v031 | 3444 | 1374 | 799 | 224 | -351 | -926 | -1501 | -2076 | -6676 |
| K384-fp4 (projected) | 2112 | -2028 | -3178 | -4328 | -5478 | -6628 | -7778 | -8928 | -18128 |
| XOF-fp4 (projected) | 3492 | 1422 | 847 | 272 | -303 | -878 | -1453 | -2028 | -6628 |
| SLH-SHAKE-128s | 53952 | -141708 | -196058 | -250408 | -304758 | -359108 | -413458 | -467808 | -902608 |
| SLH-SHAKE-192s | 113076 | -167994 | -246069 | -324144 | -402219 | -480294 | -558369 | -636444 | -1261044 |

### Savings vs sha256_warm

| Workload | 60 | 150 | 175 | 200 | 225 | 250 | 275 | 300 | 500 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| lean-eip8141 | 102788 | 28178 | 7453 | -13272 | -33997 | -54722 | -75447 | -96172 | -261972 |
| lean-160 | 113880 | 31080 | 8080 | -14920 | -37920 | -60920 | -83920 | -106920 | -290920 |
| K384-parent | 296 | 116 | 66 | 16 | -34 | -84 | -134 | -184 | -584 |
| XOF-parent | 356 | 266 | 241 | 216 | 191 | 166 | 141 | 116 | -84 |
| K384-v031 | 6464 | 2324 | 1174 | 24 | -1126 | -2276 | -3426 | -4576 | -13776 |
| XOF-v031 | 7844 | 5774 | 5199 | 4624 | 4049 | 3474 | 2899 | 2324 | -2276 |
| K384-fp4 (projected) | 6512 | 2372 | 1222 | 72 | -1078 | -2228 | -3378 | -4528 | -13728 |
| XOF-fp4 (projected) | 7892 | 5822 | 5247 | 4672 | 4097 | 3522 | 2947 | 2372 | -2228 |
| SLH-SHAKE-128s | 268352 | 72692 | 18342 | -36008 | -90358 | -144708 | -199058 | -253408 | -688208 |
| SLH-SHAKE-192s | 418876 | 137806 | 59731 | -18344 | -96419 | -174494 | -252569 | -330644 | -955244 |
