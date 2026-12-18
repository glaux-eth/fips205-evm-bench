"""Corpus paths, strict JSONL validation, and SHA-256 inventory checks."""

import hashlib
import json
import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus"
REPORTS = ROOT / "reports"
GROUPS = ("pure-empty", "pure-context", "domain-negatives", "malformed")
BENCH_SOURCE = "mldsa-gas-bench"
BENCH_ID = re.compile(r"andreolf-(valid|worst)-[0-4]")
VALID_RSP = "slhdsa_sha2_128s_32.rsp"
WORST_RSP = "slhdsa_sha2_128s_32_worst.rsp"


@cache
def load_pins():
    return json.loads((ROOT / "pins.lock.json").read_bytes())


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_line(row):
    return json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"


def read_acvp(name):
    return json.loads((CORPUS / "acvp" / f"{name}.json").read_bytes())["vectors"]


@dataclass(frozen=True)
class Response:
    pk: bytes
    message: bytes
    sig: bytes
    hash_calls: int | None


def read_rsp(name):
    """Read the pinned 32-byte-message response file in contiguous count order."""
    records = []
    text = (CORPUS / BENCH_SOURCE / name).read_text(encoding="ascii")
    for block in text.strip().split("\n\n"):
        lines = [line for line in block.splitlines() if not line.startswith("#")]
        if not lines:
            continue
        fields = dict(line.split(" = ", 1) for line in lines)
        if len(fields) != len(lines) or int(fields["count"]) != len(records):
            raise ValueError(f"{name}: duplicate field or unexpected count")
        pk, msg, sm = (bytes.fromhex(fields[key]) for key in ("pk", "msg", "sm"))
        if (len(pk) != 32 or len(msg) != 32 or int(fields["mlen"]) != len(msg)
                or len(sm) != 7856 + len(msg) or not sm.endswith(msg)):
            raise ValueError(f"{name}: invalid key, message or signed message at count {len(records)}")
        calls = int(fields["hash_calls"]) if name == WORST_RSP else None
        records.append(Response(pk, msg, sm[:-len(msg)], calls))
    if len(records) != {VALID_RSP: 20, WORST_RSP: 5}[name]:
        raise ValueError(f"{name}: unexpected record count")
    return records


@cache
def schema(name):
    return json.loads((ROOT / "schemas" / f"{name}.schema.json").read_bytes())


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
        if row["source"] == BENCH_SOURCE or row["id"].startswith("andreolf-"):
            match = BENCH_ID.fullmatch(row["id"])
            if (not match or row["source"] != BENCH_SOURCE or row["ctx"] != "0x"
                    or row["expected"] != (match[1] == "valid")):
                raise ValueError("vector: invalid mldsa-gas-bench provenance or verdict")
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


def verify_bench_inventory():
    pin = load_pins()["mldsa_gas_bench"]
    directory = CORPUS / BENCH_SOURCE
    path = directory / "MANIFEST.json"
    manifest = json.loads(path.read_bytes())
    if path != ROOT / pin["manifest"] or any(
        manifest["source"][field] != pin[field] for field in ("repository", "commit", "license")
    ):
        raise ValueError("mldsa-gas-bench manifest differs from the upstream pin")
    if sorted(item["path"] for item in manifest["files"]) != [VALID_RSP, WORST_RSP]:
        raise ValueError("unexpected mldsa-gas-bench inventory")
    for item in manifest["files"]:
        if "0x" + sha256((directory / item["path"]).read_bytes()) != item["sha256"]:
            raise ValueError(f'mldsa-gas-bench hash mismatch for {item["path"]}')


def verify_inventory():
    verify_bench_inventory()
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
