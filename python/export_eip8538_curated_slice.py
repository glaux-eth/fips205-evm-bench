"""Export the curated EIP-8538 upstream test vectors from the published bundle."""

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "reports" / "eip8538_test_vectors.json"
SCHEMA = "eip8538_curated_slice/v1"

CURATED_IDS = frozenset((
    # Five valid and worst-case WOTS+ signature pairs.
    *(f"andreolf-{kind}-{i}" for i in range(5) for kind in ("valid", "worst")),
    # The unmodified control, R, both FORS endpoints, and every hypertree layer.
    "openssl-message-32",
    "flip-sig-r",
    "flip-sig-fors-0-sk",
    "flip-sig-fors-0-auth-11",
    "flip-sig-fors-13-sk",
    "flip-sig-fors-13-auth-11",
    "flip-sig-ht-0-wots-0",
    *(f"flip-sig-ht-{layer}-auth-8" for layer in range(1, 7)),
    "flip-sig-ht-6-wots-34",
    "flip-pk-seed-first",
    "flip-pk-seed-last",
    "flip-pk-root-first",
    "flip-pk-root-last",
    # Pure versus internal signing and HashSLH-DSA encodings.
    "internal-raw-as-pure",
    "internal-encoded-as-pure",
    "internal-double-encoded",
    "internal-missing-length",
    "prehash-sha256-as-pure",
    "prehash-payload-as-pure",
    "prehash-double-encoded",
    "pure-prehash-payload",
    # Context boundary cases with distinct raw inputs.
    "ctxneg-0-bound",
    "ctxneg-0-prefix-as-message",
    "ctxneg-1-boundary-left",
    "ctxneg-1-length-byte-in-message",
    "ctxneg-32-ctx-into-message",
    "ctxneg-255-stripped",
    "ctxneg-255-length-byte-in-message",
    # Missing message byte and the calls immediately around the fixed-size bound.
    "message-truncated",
    "openssl-message-0",
    "raw-short-7887",
))


def render():
    source = json.loads(SOURCE.read_bytes())
    if source["schema"] != "eip8538_test_vectors/v1":
        raise ValueError(f"Unsupported published schema {source['schema']!r}")

    vectors = [vector for vector in source["vectors"] if vector["id"] in CURATED_IDS]
    missing = CURATED_IDS.difference(vector["id"] for vector in vectors)
    if missing:
        raise ValueError(f"Missing curated vector IDs: {', '.join(sorted(missing))}")
    if len(vectors) != len(CURATED_IDS):
        raise ValueError("Duplicate curated vector IDs in the published bundle")

    document = {
        **source,
        "schema": SCHEMA,
        "exported_vector_count": len(vectors),
        "exported_distinct_call_count": len({vector["input"] for vector in vectors}),
        "vectors": vectors,
    }
    return (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slice", choices=("curated",), default="curated", help="export slice (default: curated)")
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--out", type=Path, help="write the curated JSON to this path")
    output.add_argument("--check", type=Path, help="compare this file to the curated JSON without writing")
    args = parser.parse_args()

    try:
        data = render()
        if args.check is not None:
            if not args.check.is_file() or args.check.read_bytes() != data:
                parser.exit(1, f"{args.check} is missing or differs from the curated export.\n")
            print(f"Verified {args.check}")
        else:
            if args.out.exists() and args.out.samefile(SOURCE):
                parser.exit(1, "The output path points to the published source bundle.\n")
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(data)
            print(f"Wrote {args.out}")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
