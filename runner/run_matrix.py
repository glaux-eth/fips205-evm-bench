"""Compare corpus expectations with Python and the two Foundry profiles."""

import argparse

from corpus_io import (
    REPORTS,
    corpus_vectors,
    decode,
    input_counts,
    json_line,
    validate,
    verify_inventory,
)
from measure import TRANSPORTS, comparison_basis, comparison_counts, log_arguments, payloads, profiles
from model_8538 import verify_arc, verify_draft
from oracle import verify_pure


def matrix(vectors, logs):
    for group, row in vectors:
        pk, ctx, message, sig = decode(row)
        name = row["id"]
        wire = payloads(row)
        modeled = {
            "GlauxPure": (True, verify_pure(pk, ctx, message, sig)),
            "ArcIPQ": verify_arc(pk, ctx, message, sig),
            "Draft8538Raw": verify_draft(pk, ctx, message, sig),
        }
        for transport in TRANSPORTS:
            expected_supported = transport == "GlauxPure" or (len(ctx), len(pk), len(sig)) == (0, 32, 7856)
            expected_valid = expected_supported and row["expected"]
            observations = {"python": modeled[transport]}
            for profile, samples in logs.items():
                sample = samples[(name, transport)]
                observations[profile] = (sample.supported, sample.valid)
            for profile, (supported, valid) in observations.items():
                result = {
                    "id": name, "group": group, "profile": profile, "transport": transport,
                    "basis": comparison_basis(transport, wire[transport]),
                    "supported": supported, "valid": valid,
                    "expected_supported": expected_supported, "expected_valid": expected_valid,
                    "match": (supported, valid) == (expected_supported, expected_valid),
                }
                validate("result", result)
                yield result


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
    results = list(matrix(vectors, logs))
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "conformance.jsonl").write_text("".join(map(json_line, results)), encoding="utf-8")
    failures = [row for row in results if not row["match"]]
    entries, distinct, concatenations = input_counts([row for _, row in vectors])
    print(f"{entries} vector entries, {distinct} content-distinct inputs, {concatenations} unframed digests")
    print(f"{comparison_counts(results)}. {len(failures)} unexplained disagreements.")
    for result in failures:
        print(result)
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
