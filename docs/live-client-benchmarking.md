# Live client benchmarking

Use the same inputs and expected verdicts for a native `arc-node` build or an Ethereum execution client implementing the pinned EIP-8538 draft (formerly EIP-8800). Keep the native run in a separate directory. The checked-in reports cover Python and local Foundry runs only.

## Pin the run

1. Run `make reproduce REGENERATE=0` from the repository root. Require zero disagreements. Save the kit commit, [inventory](../corpus/SHA256SUMS) and [pins](../pins.lock.json) with the run.
2. Record the client repository, commit, binary digest, build flags, launch command, chain ID, genesis hash, fork rules, precompile activation and gas schedule. Use a fixed post-activation block number and record its hash. For a binary harness, pin the equivalent state and fork configuration.
3. Confirm the native handler is registered at the selected address. Disable any Solidity substitutes, fallback verifiers and state overrides. Record deviations from the pins, including an alternate draft address or revision.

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

Supply `call_precompile` from your harness and require a successful call. The wire bytes already contain `pk || sig || message`. For RPC, use `input` unchanged as `data` at `0x0000000000000000000000000000000000000014`. Arc uses the separate ABI export below. The `eip7623_floor_gas` field covers the standalone transaction calldata floor only. Native pricing remains open.

For a 66-call benchmark pass, skip `category == "supplemental"`. Keep distinct IDs even when inputs match. The two extra controls are the valid 7,888-byte empty-message call shortened by one byte and NIST ACVP `siggen-tg19-tc162`. All supported ACVP verification cases in the corpus reject under empty-context Pure verification. The signing sample supplies a positive control.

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

Keep null rows as adapter skips with no native observation or gas. Never strip a context, repair a field or send an empty call in its place. An empty **message** still has a nonempty payload. Send every non-null input, including malformed Arc lengths with `expected_supported=false`. The current inventory yields 83 Arc calls and 66 draft calls per pass.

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

Compare by `(id, transport)`. A successful call must return exactly 32 bytes encoding unsigned 0 or 1. Compare `(true, word == 1)` with the two expected fields. A documented native length error for a malformed Arc request maps to `(false, false)`. Retain its status and revert data. A returned zero on that request is a support mismatch. Report missing handlers, empty or noncanonical returns, out-of-gas, unexpected reverts and RPC failures separately as errors. Never count them as matching invalid signatures. Report calls, skips, matches, mismatches and errors with the affected IDs.

## Measure and publish native gas

Use client instrumentation or a trace that exposes **only the native frame**. For example, where supported, use [`debug_traceCall`](https://geth.ethereum.org/docs/interacting-with-geth/rpc/ns-debug#debug_tracecall) on a minimal forwarding contract and inspect the child `STATICCALL` to the target. Verify its input digest and return bytes against the direct call. Record the frame gas charged, excluding caller memory, copy and call overhead, intrinsic gas and calldata floors. If the tracer omits precompiles or only reports transaction totals, leave native gas null. An RPC gas estimate, a receipt total and elapsed time cannot establish the native frame charge.

Run one warm-up pass followed by five measured passes against the same snapshot with fresh transaction state per input. Save each sample under `out/live/` with the run metadata, pass, ID, transport, block hash, input digest, status, raw output, observed verdict, native gas and measurement source. Report any variance and retain traces for disagreements. Keep timing statistics separate from gas.

Publish native results alongside the local reports in a separate file. Label the Zero6 formula as a published tariff, the Foundry Arc and draft values as local simulations, and EIP-7623 values as transaction estimates. Leave missing measurements blank. The pinned draft supplies no native base price.
