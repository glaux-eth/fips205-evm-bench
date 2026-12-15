"""Corpus paths, strict JSONL validation, and SHA-256 inventory checks."""

import hashlib
import json
import re
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus"
REPORTS = ROOT / "reports"
GROUPS = ("pure-empty", "pure-context", "domain-negatives", "malformed")


@cache
def load_pins():
    return json.loads((ROOT / "pins.lock.json").read_bytes())


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_line(row):
    return json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"


def read_acvp(name):
    return json.loads((CORPUS / "acvp" / f"{name}.json").read_bytes())["vectors"]


@cache
def schema(name):
    return json.loads((ROOT / "schema" / f"{name}.schema.json").read_bytes())


def validate(name, row):
    """Validate the flat object, enum, type and pattern constraints used by these schemas."""
    rules = schema(name)
    if type(row) is not dict or not set(rules["required"]) <= row.keys() <= rules["properties"].keys():
        raise ValueError(f"{name}: wrong object fields")
    for key, value in row.items():
        spec = rules["properties"][key]
        if "enum" in spec and value not in spec["enum"]:
            raise ValueError(f"{name}: invalid value for {key}")
        if spec.get("type") == "boolean" and type(value) is not bool:
            raise ValueError(f"{name}: expected boolean for {key}")
        if spec.get("type") == "string" and (type(value) is not str or not re.fullmatch(spec["pattern"], value)):
            raise ValueError(f"{name}: invalid string for {key}")
    if name == "vector":
        derived = row["source"] == "acvp-derived"
        projection = re.fullmatch(r"sigver-tg[0-9]+-tc[0-9]+-empty", row["id"]) is not None
        if derived != projection or derived != ("derived_from" in row):
            raise ValueError("vector: invalid ACVP derivation")
        if derived and (row["ctx"] != "0x" or row["id"] != row["derived_from"] + "-empty"):
            raise ValueError("vector: invalid ACVP derivation")


def decode(row):
    return tuple(bytes.fromhex(row[field][2:]) for field in ("pk", "ctx", "message", "sig"))


def input_counts(rows):
    """Count entries, distinct tuples, and distinct unframed concatenations."""
    tuples, concatenations = set(), set()
    for row in rows:
        fields = decode(row)
        tuples.add(sha256(b"".join(len(field).to_bytes(4, "big") + field for field in fields)))
        concatenations.add(sha256(b"".join(fields)))
    return len(rows), len(tuples), len(concatenations)


def corpus_vectors():
    seen = set()
    for group in GROUPS:
        path = CORPUS / f"{group}.jsonl"
        with path.open(encoding="utf-8") as file:
            for number, line in enumerate(file, 1):
                try:
                    row = json.loads(line)
                    validate("vector", row)
                    if line != json_line(row):
                        raise ValueError("noncanonical JSONL")
                    if row["id"] in seen:
                        raise ValueError("duplicate vector ID")
                    seen.add(row["id"])
                    if group == "pure-empty" and row["ctx"] != "0x":
                        raise ValueError("expected empty context")
                except ValueError as exc:
                    raise ValueError(f"{path.name}:{number}: {exc}") from exc
                yield group, row


def checksums(files):
    return "".join(f"{sha256(files[name])}  {name}\n" for name in sorted(files))


def verify_inventory():
    files = {f"{group}.jsonl": (CORPUS / f"{group}.jsonl").read_bytes() for group in GROUPS}
    if set(files) != {p.name for p in CORPUS.glob("*.jsonl")}:
        raise ValueError("unexpected corpus JSONL files")
    if (CORPUS / "SHA256SUMS").read_text(encoding="utf-8") != checksums(files):
        raise ValueError("corpus SHA256SUMS mismatch")
    acvp = CORPUS / "acvp"
    manifest = json.loads((acvp / "MANIFEST.json").read_bytes())
    pins = load_pins()
    if manifest["source"]["commit"] != pins["acvp"]["commit"]:
        raise ValueError("ACVP manifest commit differs from the upstream pin")
    for item in manifest["files"]:
        if sha256((acvp / item["path"]).read_bytes()) != item["sha256"].removeprefix("0x"):
            raise ValueError(f'ACVP hash mismatch for {item["path"]}')
    vendor = ROOT / pins["verifier"]["vendored_path"]
    if sha256(vendor.read_bytes()) != pins["verifier"]["sha256"]:
        raise ValueError("vendored verifier hash mismatch")
