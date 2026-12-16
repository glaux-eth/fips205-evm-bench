"""Export pinned SLH-DSA-SHA2-128s fixtures as raw EIP-8538 calls."""

import argparse
import json
import re
import sys
from pathlib import Path

# The runner scripts import one another as top-level modules.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from corpus_io import (
    BENCH_ID, BENCH_SOURCE, GROUPS, REPORTS, corpus_vectors, input_counts, load_pins, read_acvp, sha256,
    verify_inventory,
)
from measure import payloads, transaction_gas, word
from model_8538 import verify_raw

OUTPUT = REPORTS / "eip8538_test_vectors.json"
CORPUS_CALLS = 106
CONTROLS = ("raw-short-7887", "siggen-tg19-tc162")
METADATA = {
    "schema": "eip8538_test_vectors/v1",
    "eip": "EIP-8538",
    "draft_commit": load_pins()["draft_8538"]["commit"],
    "parameter_set": "SLH-DSA-SHA2-128s",
    "source_corpus_count": 180,
    "caveat": "local differential corpus; native client gas pricing remains open",
}

DESCRIPTIONS = {
    "openssl-leading-zero": "Pure signature over a message starting with a zero byte.",
    "message-0-bad-signature": "Empty message with the last signature bit flipped.",
    "message-truncated": "The last byte of the signed message is missing.",
    "internal-raw-as-pure": "Algorithm 19 signed the raw message without the Pure prefix.",
    "internal-encoded-as-pure": "Algorithm 19 signed the correctly prefixed Pure message.",
    "internal-double-encoded": "The message already includes the Pure prefix.",
    "internal-missing-length": "The signed encoding omits the context length byte.",
    "prehash-sha256-as-pure": "HashSLH-DSA with SHA-256 checked as Pure over the original message.",
    "prehash-payload-as-pure": "HashSLH-DSA signature checked as Pure over the SHA-256 OID and digest.",
    "prehash-double-encoded": "The Pure message contains the full HashSLH-DSA encoding.",
    "pure-prehash-payload": "Pure positive control over the same SHA-256 OID and digest.",
}

CONTEXT_NEGATIVES = {
    "bound": "Empty-context positive control signed with a separate fixed-seed key.",
    "prefix-as-message": "The Pure prefix 0x0000 is moved into the message of an empty-context signature.",
    "stripped": "The signature binds a {}-byte context omitted from the call.",
    "truncated": "The signature binds a {}-byte context and the call passes it with the last byte removed.",
    "boundary-left": "The last byte of the {}-byte signed context is moved to the start of the message.",
    "ctx-into-message": "The {}-byte signed context is moved into the message.",
    "length-byte-in-message": "The context length byte and the {}-byte signed context are moved into the message.",
}


def describe(name):
    if name.startswith("andreolf-valid-"):
        return "Valid Pure baseline for the paired worst-case signature over the same 32-byte message."
    if name.startswith("andreolf-worst-"):
        return "Invalid Pure signature with long WOTS+ chains for the paired baseline key and message."
    if name.startswith("sigver-"):
        interface = {"tg19": "Pure", "tg20": "HashSLH-DSA", "tg31": "internal"}[name.split("-")[1]]
        if name.endswith("-empty"):
            return f"Locally stripped context from a NIST ACVP {interface} case, checked as Pure."
        return f"NIST ACVP {interface} case checked as Pure with empty context."
    if name.startswith("openssl-message-"):
        return f"Pure signature over a {name.split('-')[-1]}-byte message."
    if name.startswith("message-") and name.endswith("-last-bit"):
        return f"Last bit flipped in the {name.split('-')[1]}-byte message."
    if name.startswith("module-"):
        _, action, signer = name.split("-")
        return f"Pure signature over the module {action} digest by signer {signer}."
    if name.startswith("flip-pk-"):
        half, end = name.removeprefix("flip-pk-").split("-")
        return f"Valid signature, last bit flipped in the {end} byte of PK.{half}."
    if name.startswith("flip-sig-"):
        return f"One bit flipped in the last byte of signature element {name.removeprefix('flip-sig-')}."
    if name.startswith("ctxneg-"):
        _, size, case = name.split("-", 2)
        return CONTEXT_NEGATIVES[case].format(size)
    if name.startswith("context-"):
        _, size, case = name.split("-")
        if case == "stripped":
            return f"The signature binds a {size}-byte context omitted from the call."
        return f"Empty-context positive control for the {size}-byte context case."
    return DESCRIPTIONS[name]


def provenance(name, source, derived_from=None):
    if source == "acvp-derived":
        if (type(derived_from) is str and re.fullmatch(r"sigver-tg[0-9]+-tc[0-9]+", derived_from)
                and name == derived_from + "-empty"):
            return {"source": source, "derived_from": derived_from}
    elif derived_from is None:
        if source == BENCH_SOURCE and BENCH_ID.fullmatch(name):
            return {"source": source}
        if source == "acvp" and re.fullmatch(r"sig(gen|ver)-tg[0-9]+-tc[0-9]+", name):
            return {"source": source, "acvp_ref": name}
        if source in ("openssl", "derived") and not name.startswith(("sigver-", "siggen-", "andreolf-")):
            return {"source": source}
    raise ValueError(f"{name}: invalid provenance")


def make_vector(name, category, description, data, valid, origin):
    return {
        "id": name,
        "category": category,
        "description": description,
        "input": "0x" + data.hex(),
        "input_length": len(data),
        "expected_output": "0x" + word(valid).hex(),
        "expected_valid": valid,
        "eip7623_floor_gas": transaction_gas(data, 0)[2],
        "provenance": origin,
    }


def build_export():
    verify_inventory()
    rows = list(corpus_vectors())
    entries, distinct_inputs, _ = input_counts([row for _, row in rows])
    if entries != METADATA["source_corpus_count"]:
        raise ValueError("unexpected source corpus count")
    vectors = []
    for group, row in rows:
        data = payloads(row)["Draft8538Raw"]
        if data:
            name = row["id"]
            origin = provenance(name, row["source"], row.get("derived_from"))
            vectors.append(make_vector(name, group, describe(name), data, row["expected"], origin))
    if len(vectors) != CORPUS_CALLS:
        raise ValueError(f"expected {CORPUS_CALLS} supported draft calls")

    # The tuple adapter skips short signatures. Exercise the raw boundary directly.
    empty = next(row for _, row in rows if row["id"] == "openssl-message-0")
    vectors.append(make_vector(
        "raw-short-7887", "supplemental", "Empty-message call with the final signature byte removed.",
        payloads(empty)["Draft8538Raw"][:-1], False, provenance("raw-short-7887", "derived"),
    ))
    # The corpus uses sigVer samples, whose empty-context projections all reject.
    sample = next(r for r in read_acvp("siggen-tg19") if r["id"] == "siggen-tg19-tc162")
    if sample["context"] != "0x" or sample["expectedPure"] is not True:
        raise ValueError("expected an empty-context ACVP Pure positive control")
    data = b"".join(bytes.fromhex(sample[k][2:]) for k in ("pk", "signature", "message"))
    vectors.append(make_vector(
        sample["id"], "supplemental", "NIST ACVP deterministic Pure signing case with empty context.",
        data, True, provenance(sample["id"], "acvp"),
    ))
    return {
        **METADATA,
        "source_corpus_distinct_input_count": distinct_inputs,
        "exported_vector_count": len(vectors),
        "exported_distinct_call_count": len({sha256(bytes.fromhex(v["input"][2:])) for v in vectors}),
        "vectors": vectors,
    }


def validate_call(vector):
    name = vector["id"]
    encoded = vector["input"]
    if type(encoded) is not str or not re.fullmatch(r"0x(?:[0-9a-f]{2})+", encoded):
        raise ValueError(f"{name}: invalid input hex")
    data = bytes.fromhex(encoded[2:])
    if type(vector["input_length"]) is not int or vector["input_length"] != len(data):
        raise ValueError(f"{name}: input length mismatch")
    if name == "raw-short-7887":
        if len(data) != 7887:
            raise ValueError(f"{name}: expected exactly 7887 bytes")
    elif len(data) < 7888:
        raise ValueError(f"{name}: incomplete public key or signature")
    floor = vector["eip7623_floor_gas"]
    if type(floor) is not int or floor != transaction_gas(data, 0)[2]:
        raise ValueError(f"{name}: incorrect calldata floor")
    valid = vector["expected_valid"]
    if type(valid) is not bool or vector["expected_output"] != "0x" + word(valid).hex():
        raise ValueError(f"{name}: invalid expected output word")
    if verify_raw(data) != valid:
        raise ValueError(f"{name}: raw verification disagrees with expected verdict")


def validate_export(document):
    if type(document) is not dict or set(document) != METADATA.keys() | {
        "vectors", "source_corpus_distinct_input_count", "exported_vector_count", "exported_distinct_call_count",
    }:
        raise ValueError("wrong export fields")
    if any(document[k] != v or type(document[k]) is not type(v) for k, v in METADATA.items()):
        raise ValueError("invalid export metadata")
    distinct_inputs = document["source_corpus_distinct_input_count"]
    if type(distinct_inputs) is not int or distinct_inputs != 173:
        raise ValueError("invalid distinct corpus input count")
    vectors = document["vectors"]
    count = document["exported_vector_count"]
    if (type(vectors) is not list or type(count) is not int or count != len(vectors)
            or count != CORPUS_CALLS + len(CONTROLS)):
        raise ValueError("invalid exported vector count")
    seen, verdicts, inputs = set(), set(), set()
    for index, vector in enumerate(vectors):
        if type(vector) is not dict or set(vector) != {
            "id", "category", "description", "input", "input_length", "expected_output",
            "expected_valid", "eip7623_floor_gas", "provenance",
        }:
            raise ValueError("wrong vector fields")
        name = vector["id"]
        if type(name) is not str or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
            raise ValueError("invalid vector ID")
        if name in seen:
            raise ValueError(f"{name}: duplicate vector ID")
        seen.add(name)
        if vector["category"] not in (GROUPS if index < CORPUS_CALLS else ("supplemental",)):
            raise ValueError(f"{name}: invalid category")
        if type(vector["description"]) is not str or not vector["description"].strip():
            raise ValueError(f"{name}: missing description")
        origin = vector["provenance"]
        if type(origin) is not dict or origin != provenance(name, origin.get("source"), origin.get("derived_from")):
            raise ValueError(f"{name}: invalid provenance")
        validate_call(vector)
        inputs.add(vector["input"])
        verdicts.add(vector["expected_valid"])
    if tuple(v["id"] for v in vectors[CORPUS_CALLS:]) != CONTROLS:
        raise ValueError("unexpected supplemental controls")
    if verdicts != {True, False}:
        raise ValueError("expected both positive and negative vectors")
    distinct_calls = document["exported_distinct_call_count"]
    if type(distinct_calls) is not int or distinct_calls != len(inputs) or distinct_calls != 102:
        raise ValueError("invalid distinct exported call count")


def render():
    document = build_export()
    validate_export(document)
    return (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare the checked-in export without writing")
    args = parser.parse_args()
    data = render()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != data:
            parser.exit(1, f"{OUTPUT.name} is missing or differs. Run make export-eip8538.\n")
    else:
        OUTPUT.parent.mkdir(exist_ok=True)
        OUTPUT.write_bytes(data)
    print(f"{'Verified' if args.check else 'Wrote'} {OUTPUT.name}")


if __name__ == "__main__":
    main()
