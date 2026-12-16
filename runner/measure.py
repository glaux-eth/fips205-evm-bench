"""Measure verifier calldata, and apply EIP-7623 to a standalone transaction envelope."""

import argparse
import csv
import json
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from statistics import mean, median

from corpus_io import (
    REPORTS, VALID_RSP, WORST_RSP, corpus_vectors, decode, input_counts, load_pins, read_rsp, verify_inventory,
)
from model_8538 import arc_tariff
from oracle import PK_BYTES, SIG_BYTES, verify_pure

TRANSPORTS = ("GlauxPure", "ArcIPQ", "Draft8538Raw")
PURE_SELECTOR = bytes.fromhex("3187b2d4")
ARC_SELECTOR = bytes.fromhex("bf4db8ba")
BASIS = ("executed", "replayed", "adapter-declined")


def word(value):
    return value.to_bytes(32, "big")


def encode_abi(selector, parts):
    """Encode an all-dynamic Solidity tuple of bytes arguments."""
    head, tail = [], bytearray()
    for part in parts:
        head.append(word(32 * len(parts) + len(tail)))
        tail.extend(word(len(part)) + part + bytes(-len(part) % 32))
    return selector + b"".join(head) + tail


def payloads(row):
    pk, ctx, m, sig = decode(row)
    return {
        "GlauxPure": encode_abi(PURE_SELECTOR, (pk, ctx, m, sig)),
        "ArcIPQ": b"" if ctx else encode_abi(ARC_SELECTOR, (pk, m, sig)),
        "Draft8538Raw": pk + sig + m if not ctx and len(pk) == PK_BYTES and len(sig) == SIG_BYTES else b"",
    }


def comparison_basis(transport, payload):
    if not payload:
        return "adapter-declined"
    return "executed" if transport == "GlauxPure" else "replayed"


def comparison_counts(results):
    counts = Counter(row["basis"] for row in results)
    return ", ".join(f"{counts[basis]:,} {basis}" for basis in BASIS)


def transaction_gas(data, exec_net):
    """Return calldata tokens, standard cost, floor, and effective cost."""
    zeros = data.count(0)
    tokens = zeros + 4 * (len(data) - zeros)
    standard = 21_000 + 4 * tokens + exec_net
    floor = 21_000 + 10 * tokens
    return tokens, standard, floor, max(standard, floor)


@dataclass(frozen=True)
class Sample:
    supported: bool
    valid: bool
    size: int
    execution: int
    digest: str


def load_measurements(path, vectors):
    expected = {(row["id"], kind): data for _, row in vectors for kind, data in payloads(row).items()}
    measured = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        fields = line.strip().split()
        if not fields or fields[0] != "BENCH":
            continue
        _, name, kind, supported, valid, size, gas, digest = fields
        key = (name, kind)
        if key in measured or key not in expected or supported not in ("0", "1") or valid not in ("0", "1"):
            raise ValueError(f"{path}: invalid or duplicate measurement {key}")
        sample = Sample(supported == "1", valid == "1", int(size), int(gas), digest)
        data = expected[key]
        if (sample.size != len(data) or sample.digest != "0x" + sha256(data).hexdigest()
                or sample.execution < 0 or bool(sample.execution) != bool(data)):
            raise ValueError(f"{path}: measurement disagrees with encoded calldata for {key}")
        measured[key] = sample
    if missing := expected.keys() - measured.keys():
        raise ValueError(f"{path}: missing {len(missing)} samples, including {min(missing)}")
    return measured


def log_arguments(parser):
    parser.add_argument("--prague-log", type=Path, required=True, help="forge test -vv output for Prague")
    parser.add_argument("--osaka-log", type=Path, required=True, help="forge test -vv output for Osaka")


def executed_fork(path):
    """Return the single hardfork reported by `ForkProbeTest`, which detects it at runtime."""
    forks = {
        fields[1] for fields in (line.split() for line in path.read_text(encoding="utf-8").splitlines())
        if len(fields) == 2 and fields[0] == "FORK"
    }
    if len(forks) != 1:
        raise ValueError(f"{path}: expected one executed-fork report, found {sorted(forks)}")
    return forks.pop()


def profiles(args, vectors):
    logs = {}
    for profile, path in (("prague", args.prague_log), ("osaka", args.osaka_log)):
        if not path.is_file():
            raise ValueError(f"{profile}: required Foundry log is missing: {path}")
        if (fork := executed_fork(path)) != profile:
            raise ValueError(f"{path}: Foundry executed {fork}, not {profile}")
        logs[profile] = load_measurements(path, vectors)
    return logs


def gas_rows(vectors, logs):
    for profile, samples in (("python", {}), *logs.items()):
        for group, row in vectors:
            for transport, data in payloads(row).items():
                sample = samples.get((row["id"], transport))
                observed_execution = sample.execution if sample and data else None
                if transport == "ArcIPQ" and data:
                    exec_net = arc_tariff(len(decode(row)[2]))
                    basis = "zero6-tariff"
                    if observed_execution is not None and not exec_net <= observed_execution < exec_net + 12_000:
                        raise ValueError(f"Arc simulator outside calibrated range for {row['id']}")
                elif transport == "GlauxPure" and observed_execution is not None:
                    exec_net, basis = observed_execution, "solidity-execution"
                else:
                    exec_net, basis = None, ""
                if data:
                    tokens, standard, floor, total = transaction_gas(data, exec_net or 0)
                    if exec_net is None:
                        standard = total = None
                else:
                    tokens = standard = floor = total = None
                zero = data.count(0)
                yield {
                    "id": row["id"], "group": group, "profile": profile, "transport": transport,
                    "calldata_bytes": len(data), "zero_bytes": zero, "nonzero_bytes": len(data) - zero,
                    "calldata_tokens": tokens, "observed_execution_gas": observed_execution,
                    "exec_net": exec_net, "execution_basis": basis,
                    "standard_gas": standard, "floor_gas": floor, "transaction_gas": total,
                }


def hash_calls(row):
    """Count complete SHA-256 invocations, including both calls in H_msg."""
    calls = 0

    def counted(data):
        nonlocal calls
        calls += 1
        return sha256(data)

    if verify_pure(*decode(row), hash_fn=counted) != row["expected"]:
        raise ValueError(f'{row["id"]}: incorrect Pure verdict')
    return calls


def paired_hash_calls(vectors):
    by_id = {row["id"]: row for _, row in vectors}
    baseline = read_rsp(VALID_RSP)
    for i, worst in enumerate(read_rsp(WORST_RSP)):
        names = (f"andreolf-valid-{i}", f"andreolf-worst-{i}")
        for name, record in zip(names, (baseline[i], worst), strict=True):
            if decode(by_id[name]) != (record.pk, b"", record.message, record.sig):
                raise ValueError(f"{name}: corpus differs from the paired response files")
        valid_calls, worst_calls = (hash_calls(by_id[name]) for name in names)
        if worst_calls != worst.hash_calls:
            raise ValueError(f"{names[1]}: SHA-256 count differs from upstream hash_calls")
        yield names, valid_calls, worst_calls


def paired_scaling(vectors, logs, accepted_medians):
    pairs = list(paired_hash_calls(vectors))
    yield "## Paired worst-case verification"
    yield ""
    yield ("Each pair uses the same key, 32-byte message and empty context. "
           "The valid signature passes and the worst-case signature fails at the root comparison. "
           "[Upstream files](../corpus/mldsa-gas-bench/MANIFEST.json) use the pair number as `count`.")
    yield ""
    yield ("The Python oracle counts one SHA-256 invocation per verifier precompile call, including both "
           "hashes in H_msg, and checks each worst-case count against `hash_calls` in the response file. "
           "These are whole hashes, independent of the number of compression blocks. "
           "Ratios divide worst by valid and are rounded to six decimal places.")
    yield ""
    yield "| Fork | Pair | Valid calls | Worst calls | Calls ratio | Valid gas | Worst gas | Gas delta | Gas ratio |"
    yield "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    summaries = [("SHA-256 calls", [v for _, v, _ in pairs], [w for _, _, w in pairs], None)]
    for profile, samples in logs.items():
        gas = []
        for i, (names, valid_calls, worst_calls) in enumerate(pairs):
            valid, worst = (samples[name, "GlauxPure"].execution for name in names)
            gas.append((valid, worst))
            yield (f"| {profile} | {i} | {valid_calls:,} | {worst_calls:,} | {worst_calls / valid_calls:.6f}x "
                   f"| {valid:,} | {worst:,} | {worst - valid:+,} | {worst / valid:.6f}x |")
        valid_gas, worst_gas = zip(*gas)
        summaries.append((f"{profile} gas", valid_gas, worst_gas, accepted_medians[profile]))

    yield ""
    yield "| Metric | Set | Min | Median | Mean | Max |"
    yield "| --- | --- | ---: | ---: | ---: | ---: |"
    for metric, valid, worst, _ in summaries:
        for label, values in (("Valid", valid), ("Worst", worst)):
            yield (f"| {metric} | {label} | {min(values):,} | {median(values):,} "
                   f"| {mean(values):,.1f} | {max(values):,} |")
        ratios = [w / v for v, w in zip(valid, worst, strict=True)]
        yield (f"| {metric} | Pair ratios | {min(ratios):.6f}x | {median(ratios):.6f}x "
               f"| {mean(ratios):.6f}x | {max(ratios):.6f}x |")
    yield ""
    yield "| Metric | Worst mean / valid mean | Worst median / valid median | Worst max / median of all accepted |"
    yield "| --- | ---: | ---: | ---: |"
    for metric, valid, worst, accepted_median in summaries:
        relative = f"{max(worst) / accepted_median:.6f}x" if accepted_median is not None else "—"
        yield (f"| {metric} | {mean(worst) / mean(valid):.6f}x | {median(worst) / median(valid):.6f}x "
               f"| {relative} |")


def write_summary(rows, vectors, logs):
    conformance = REPORTS / "conformance.jsonl"
    results = [json.loads(line) for line in conformance.read_text().splitlines()]
    entries, distinct, concatenations = input_counts([row for _, row in vectors])
    boundary = [row for _, row in vectors if row["id"].startswith("ctxneg-")]
    boundary_entries, boundary_distinct, boundary_concatenations = input_counts(boundary)
    disagreements = sum(not row["match"] for row in results)
    if disagreements:
        raise ValueError("conformance report contains disagreements")
    arc = load_pins()["arc"]
    output = [
        "# Benchmark reproduction",
        "",
        f"The Python oracle and Solidity verifier agree across {entries} vector entries "
        f"representing {distinct} content-distinct inputs. "
        f"The context-boundary subset contains {boundary_distinct}/{boundary_entries} distinct inputs.",
        "Tuple hashes length-prefix each field in `pk, ctx, m, sig` order. "
        f"Unframed `sha256(pk || ctx || m || sig)` yields {concatenations} digests overall and "
        f"{boundary_concatenations} for the context-boundary subset.",
        "",
        f"The report contains {comparison_counts(results)} rows and {disagreements} unexplained disagreements.",
        "Executed rows cover the Python oracle and the sampled Solidity verifier on Prague and Osaka. "
        "Replayed rows cover the Arc fixture/model and draft simulation/model. "
        "Adapter-declined rows have no wire payload.",
        "",
        "Solidity execution gas across accepted signatures and across all full verifications, including rejections.",
        "Each vector ID contributes one sample per fork. Full verifications have correctly sized keys and "
        "signatures and contexts of at most 255 bytes.",
        "",
        "| Fork | Verdicts | Samples | Min | Median | Mean | Max |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    accepted_medians = {}
    for profile, samples in logs.items():
        accepted, full = [], []
        for _, vector in vectors:
            pk, ctx, _, sig = decode(vector)
            if len(pk) != PK_BYTES or len(ctx) > 255 or len(sig) != SIG_BYTES:
                continue
            sample = samples[(vector["id"], "GlauxPure")]
            full.append(sample.execution)
            if sample.valid:
                accepted.append(sample.execution)
        accepted_medians[profile] = median(accepted)
        for label, gas in (("Accepted", accepted), ("All full verifications", full)):
            output.append(
                f"| {profile} | {label} | {len(gas):,} | {min(gas):,} | {median(gas):,.1f} "
                f"| {mean(gas):,.1f} | {max(gas):,} |"
            )

    output.extend((
        "",
        *paired_scaling(vectors, logs, accepted_medians),
        "",
        "## Standalone transaction estimates",
        "",
        "Representative calldata and gas for the `openssl-message-32` fixture.",
        "",
        "| Profile | Transport | Bytes | Local execution gas | Gas used for estimate | EIP-7623 floor | Estimated transaction gas |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ))

    def display(value):
        return "—" if value is None else f"{value:,}"

    for row in rows:
        if row["id"] == "openssl-message-32":
            cells = map(display, (row["calldata_bytes"], row["observed_execution_gas"], row["exec_net"],
                                  row["floor_gas"], row["transaction_gas"]))
            output.append(f"| {row['profile']} | {row['transport']} | " + " | ".join(cells) + " |")

    output.extend((
        "",
        (
            "Local execution gas is measured inside the verifier's STATICCALL frame. "
            "The outer call, its calldata construction, and transaction intrinsic gas are excluded. "
            "The static calls accrue no storage refunds."
        ),
        "",
        (
            f"Arc estimates use the published Zero6 tariff of {arc['base_gas']:,} plus "
            f"{arc['gas_per_message_word']} gas per rounded-up 32-byte message word. The local Arc fixture simulation "
            "includes fixture lookup and approximates the tariff with a gas-burning loop. No live Arc node was run."
        ),
        "",
        (
            "The draft column shows local Solidity simulation gas. Native draft execution pricing is open, "
            "so only the standalone calldata floor is available for that transaction."
        ),
        "",
        (
            "The EIP-7623 estimate takes the greater of standard gas and the calldata floor. "
            "This applies to a standalone Ethereum-format transaction with the transport payload as calldata."
        ),
        "",
        "See [Live client benchmarking](../docs/live-client-benchmarking.md) for a separate native run.",
        "",
        "Run `make reproduce` to recreate these reports.",
    ))
    (REPORTS / "reproduction.md").write_text("\n".join(output) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    log_arguments(parser)
    args = parser.parse_args()
    verify_inventory()
    vectors = list(corpus_vectors())
    try:
        logs = profiles(args, vectors)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    rows = list(gas_rows(vectors, logs))
    REPORTS.mkdir(exist_ok=True)
    with (REPORTS / "gas.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=rows[0].keys(), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    write_summary(rows, vectors, logs)
    print(f"Wrote {len(rows)} gas rows")


if __name__ == "__main__":
    main()
