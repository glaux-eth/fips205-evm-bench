# Live client benchmarking

Use the same inputs and expected verdicts for a native `arc-node` build or an Ethereum execution client implementing the pinned EIP-8538 draft (formerly EIP-8800). Keep the native run in a separate directory. The checked-in reports cover Python and local Foundry runs only.

## Pin the run

1. Run `make reproduce REGENERATE=0` from the repository root. Require zero disagreements. Save the kit commit, [inventory](../corpus/SHA256SUMS) and [pins](../pins.lock.json) with the run.
2. Record the client repository, commit, binary digest, build flags, launch command, chain ID, genesis hash, fork rules, precompile activation and gas schedule. Use a fixed post-activation block number and record its hash. For a binary harness, pin the equivalent state and fork configuration.
3. Confirm the native handler is registered at the selected address. Disable any Solidity substitutes, fallback verifiers and state overrides. Record deviations from the pins, including an alternate draft address or revision.

## Pinned wire and gas assumptions

- **Arc bad lengths.** For the pinned Zero6 profile, a well-formed ABI request with a key length other than 32 bytes reverts with `Error("Invalid verifying key length")`. With a 32-byte key and a signature length other than 7,856 bytes it reverts with `Error("Invalid signature length")`. The client charges the base plus the rounded-up message-word tariff before the length checks. The local fixture uses its own `InvalidLength()` error and approximates the charge. From Zero9, the same native length reverts charge a 200-gas penalty. Record that fork separately. [Pinned Arc source](https://github.com/circlefin/arc-node/blob/69280c041718ae59a638fb4dd5744e70a12cf5b0/crates/pq-precompile/src/lib.rs)
- **EIP-8538 failure output.** The export pins `c35f0ff6f5df37c5dbed8133adcd934f1d025ea6` from PR #12812. At this revision, the SHA2-128s handler at `0x14` expects `pk[32] || sig[7856] || message` and verifies Pure with an empty context. With sufficient gas, a raw input shorter than 7,888 bytes or a signature that fails verification returns successfully with a 32-byte big-endian zero word. A valid signature returns the word one. At exactly 7,888 bytes the message is empty. The pinned revision leaves the native base price open. [Pinned EIP-8538 draft](https://github.com/ethereum/EIPs/blob/c35f0ff6f5df37c5dbed8133adcd934f1d025ea6/EIPS/eip-8538.md)
- **EIP-7623 envelope.** The export's floor assumes a standalone Ethereum transaction with the verifier payload as its entire calldata, no contract creation, and no access-list or authorization charges. With `T = zero_bytes + 4 × nonzero_bytes`, that floor is `21,000 + 10 × T`. Where net execution gas is known, the benchmark estimates the maximum of the floor and `21,000 + 4 × T + net_execution_gas`. A nested verifier call contributes to the outer transaction's execution gas and the floor uses the outer transaction's calldata. Applying this envelope to Arc is an Ethereum-format comparison. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)

## Raw EIP-8538 vectors

Use the [JSON export](../reports/eip8538_test_vectors.json) directly for a draft client harness or as parameters for `execution-spec-tests`. Run `python3 python/export_eip8538_vectors.py --check` to verify the pinned inputs, raw verdicts and file bytes. `make export-eip8538` rebuilds it with Python alone.

```python
import json
from pathlib import Path

vectors = json.loads(Path("reports/eip8538_test_vectors.json").read_bytes())["vectors"]
for case in vectors:
    data = bytes.fromhex(case["input"][2:])
    expected = bytes.fromhex(case["expected_output"][2:])
    assert call_precompile(0x14, data) == expected, case["id"]
```

Supply `call_precompile` from your harness and require a successful call. For RPC, use `input` unchanged as `data` at `0x0000000000000000000000000000000000000014`. Arc uses the separate ABI export below.

For a 106-call benchmark pass, skip `category == "supplemental"`. Keep distinct IDs even when inputs match. The full export contains 102 distinct raw inputs across 108 calls. The two extra controls are the valid 7,888-byte empty-message call shortened by one byte and NIST ACVP `siggen-tg19-tc162`. The signing sample supplies a positive control. Locally context-stripped cases use `acvp-derived` provenance and carry the original ACVP ID in `derived_from`.

For each `i` from 0 to 4, replay `andreolf-valid-{i}` and `andreolf-worst-{i}` together. Both calls have the same key and 32-byte message. Expect a 32-byte word encoding 1 for the baseline and 0 for the worst-case signature. Report the native gas difference and ratio separately from the [Solidity measurements](../reports/reproduction.md#paired-worst-case-verification). A fixed native tariff can charge the same gas for different numbers of SHA-256 calls.

## Export the requests with adapter skips

Run this example once per target. Set `TARGET` to `ArcIPQ` or `Draft8538Raw`. The exporter uses the runner's wire encoder and reads the Python expectations from the freshly generated report.

```sh
mkdir -p out/live
TARGET=ArcIPQ
PYTHONPATH=runner python3 - "$TARGET" > "out/live/$TARGET.jsonl" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

from corpus_io import corpus_vectors, verify_inventory
from measure import payloads

verify_inventory()
target = sys.argv[1]
pins = json.loads(Path("pins.lock.json").read_text())
address = {
    "ArcIPQ": pins["arc"]["address"],
    "Draft8538Raw": pins["draft_8538"]["sha2_128s_address"],
}[target]
with open("reports/conformance.jsonl") as stream:
    expected = {r["id"]: r for r in map(json.loads, stream)
                if r["profile"] == "python" and r["transport"] == target}
for group, row in corpus_vectors():
    ref = expected.pop(row["id"])
    assert ref["match"] and ref["group"] == group
    data = payloads(row)[target]
    print(json.dumps({
        "id": row["id"], "group": group, "transport": target,
        "to": "0x" + address[2:].zfill(40),
        "data": "0x" + data.hex() if data else None,
        "sha256": hashlib.sha256(data).hexdigest() if data else None,
        "expected_supported": ref["expected_supported"],
        "expected_valid": ref["expected_valid"],
    }))
assert not expected
PY
```

| Target | Wire input | Rows with `data: null` |
| --- | --- | --- |
| `ArcIPQ` | Selector `0xbf4db8ba` and ABI-encoded `(pk, message, sig)` at `0x1800000000000000000000000000000000000004` | Nonempty context |
| `Draft8538Raw` | `pk[32] || sig[7856] || message` at the pinned SHA2-128s address `0x14` | Nonempty context or wrong key/signature size |

Keep null rows as adapter skips with no native observation or gas. Never strip a context, repair a field or send an empty call in its place. An empty **message** still has a nonempty payload. Send every non-null input, including malformed Arc lengths with `expected_supported=false`. The current inventory yields 123 Arc calls and 106 draft calls per pass.

## Replay and compare

First probe `openssl-message-65` and `message-65-last-bit`. Require a canonical true and false respectively and confirm native dispatch in the client trace or instrumentation. Stop if either probe fails.

- **RPC endpoint.** For each non-null row, issue [`eth_call`](https://ethereum.org/developers/docs/apis/json-rpc/#eth_call) with the exported `to` and `data`, zero value, a fixed caller, a recorded sufficient gas limit and the pinned block number. For example, with `RPC_URL`, `CALLER` and hexadecimal `BLOCK` set, this sends the positive Arc probe using `jq` and `curl`.

  ```sh
  jq -c --arg block "$BLOCK" --arg caller "$CALLER" '
    select(.id == "openssl-message-65" and .data != null) |
    {jsonrpc:"2.0", id:.id, method:"eth_call",
     params:[{to:.to, data:.data, from:$caller, value:"0x0", gas:"0x4c4b40"}, $block]}
  ' out/live/ArcIPQ.jsonl | curl -sS -H 'Content-Type: application/json' --data-binary @- "$RPC_URL"
  ```

- **Binary harness.** Read one JSON line at a time, hex-decode `data` and dispatch through the client's precompile registry with the selected fork, address and gas budget. Capture the native status, output bytes and gas meter before and after the call. Calling a signature library directly bypasses wire decoding and charging.

Compare by `(id, transport)`. A successful call must return exactly 32 bytes encoding unsigned 0 or 1. Compare `(true, word == 1)` with the two expected fields. For a malformed Arc request, require the pinned ABI error and map it to `(false, false)`. Retain its status and revert data. A returned zero on that request is a support mismatch. Record missing handlers, empty or noncanonical returns, out-of-gas, unexpected reverts and RPC failures as errors. Report calls, skips, matches, mismatches and errors with the affected IDs.

## Measure and publish native gas

Use client instrumentation or a trace that exposes **only the native frame**. For example, where supported, use [`debug_traceCall`](https://geth.ethereum.org/docs/interacting-with-geth/rpc/ns-debug#debug_tracecall) on a minimal forwarding contract and inspect the child `STATICCALL` to the target. Verify its input digest and return bytes against the direct call. Record the frame gas charged, excluding caller memory, copy and call overhead, intrinsic gas and calldata floors. If the tracer omits precompiles or only reports transaction totals, leave native gas null. An RPC gas estimate, a receipt total and elapsed time cannot establish the native frame charge.

Run one warm-up pass followed by five measured passes against the same snapshot with fresh transaction state per input. Save each sample under `out/live/` with the run metadata, pass, ID, transport, block hash, input digest, status, raw output, observed verdict, native gas and measurement source. Report any variance and retain traces for disagreements. Keep timing statistics separate from gas.

Publish native results alongside the local reports in a separate file. Label the Zero6 formula as a published tariff, the Foundry Arc and draft values as local simulations, and EIP-7623 values as transaction estimates. Leave missing measurements blank. The pinned draft supplies no native base price.
