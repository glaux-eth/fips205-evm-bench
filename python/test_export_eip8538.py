"""Check the published draft calls against the corpus, reports and raw verifier."""

import csv
import io
import json
import re
import subprocess
import sys
import unittest
from contextlib import redirect_stderr
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

if __package__:
    from . import export_eip8538_vectors as exporter
else:
    import export_eip8538_vectors as exporter
from corpus_io import REPORTS, ROOT, corpus_vectors, decode, load_pins, read_acvp


def wire(vector):
    return bytes.fromhex(vector["input"][2:])


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.published = exporter.OUTPUT.read_bytes()
        cls.document = json.loads(cls.published)
        cls.vectors = cls.document["vectors"]
        cls.by_id = {v["id"]: v for v in cls.vectors}

    def test_canonical_bytes_and_check(self):
        canonical = (json.dumps(self.document, sort_keys=True, indent=2) + "\n").encode()
        self.assertEqual(self.published, canonical)
        self.assertEqual(exporter.render(), self.published)
        subprocess.run([sys.executable, exporter.__file__, "--check"], capture_output=True, check=True)

    def test_check_detects_drift_without_rewriting(self):
        with TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / exporter.OUTPUT.name
            path.write_bytes(self.published.rstrip())
            with patch.object(exporter, "OUTPUT", path), patch.object(sys, "argv", ["export", "--check"]):
                with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as failure:
                    exporter.main()
            self.assertEqual(failure.exception.code, 1)
            self.assertIn("differs", stderr.getvalue())
            self.assertEqual(path.read_bytes(), self.published.rstrip())

    def test_schema_and_invariants(self):
        schema = json.loads((ROOT / "schemas/eip8538_test_vectors.schema.json").read_bytes())
        self.assertEqual(set(self.document), set(schema["required"]))
        for key, rule in schema["properties"].items():
            if "const" in rule:
                self.assertEqual(self.document[key], rule["const"])
        self.assertEqual(len(self.vectors), self.document["exported_vector_count"])
        self.assertEqual(self.document["draft_commit"], load_pins()["draft_8538"]["commit"])
        self.assertEqual(len({wire(v) for v in self.vectors}), self.document["exported_distinct_call_count"])
        self.assertEqual(len(self.by_id), len(self.vectors))
        self.assertEqual({v["expected_valid"] for v in self.vectors}, {True, False})
        spec = schema["$defs"]["vector"]
        fields = spec["properties"]
        for v in self.vectors:
            with self.subTest(case=v["id"]):
                self.assertEqual(set(v), set(spec["required"]))
                for key in ("id", "input", "expected_output"):
                    self.assertIsNotNone(re.fullmatch(fields[key]["pattern"], v[key]))
                self.assertIn(v["category"], fields["category"]["enum"])
                self.assertTrue(v["description"].strip())
                self.assertIs(type(v["expected_valid"]), bool)
                self.assertEqual(v["expected_output"], "0x" + "0" * 63 + str(int(v["expected_valid"])))
                data = wire(v)
                self.assertEqual(v["input_length"], len(data))
                self.assertEqual(v["eip7623_floor_gas"], 21000 + 40 * len(data) - 30 * data.count(0))
                provenance = v["provenance"]
                rules = fields["provenance"]["properties"]
                self.assertIn(provenance["source"], rules["source"]["enum"])
                if provenance["source"] == "acvp":
                    ref = provenance["acvp_ref"]
                    self.assertRegex(ref, rules["acvp_ref"]["pattern"])
                    self.assertEqual(ref, v["id"])
                elif provenance["source"] == "acvp-derived":
                    ref = provenance["derived_from"]
                    self.assertRegex(ref, rules["derived_from"]["pattern"])
                    self.assertEqual(ref + "-empty", v["id"])
                    self.assertNotIn("acvp_ref", provenance)
                else:
                    self.assertEqual(set(provenance), {"source"})
        exporter.validate_export(self.document)

    def test_exact_supported_corpus_and_report_order(self):
        rows = list(corpus_vectors())
        self.assertEqual(len(rows), self.document["source_corpus_count"])
        supported = []
        for group, row in rows:
            pk, context, message, signature = decode(row)
            if context or len(pk) != 32 or len(signature) != 7856:
                continue
            supported.append(row["id"])
            v = self.by_id[row["id"]]
            self.assertEqual(wire(v), pk + signature + message)
            self.assertEqual(v["category"], group)
            self.assertEqual(v["provenance"]["source"], row["source"])
            self.assertEqual(v["provenance"].get("derived_from"), row.get("derived_from"))
            self.assertEqual(v["expected_valid"], row["expected"])
        self.assertEqual(len(supported), 106)
        self.assertEqual([v["id"] for v in self.vectors[:len(supported)]], supported)
        self.assertEqual([v["category"] for v in self.vectors[len(supported):]], ["supplemental"] * 2)
        with (REPORTS / "conformance.jsonl").open(encoding="utf-8") as stream:
            verdicts = {r["id"]: r["valid"] for r in map(json.loads, stream)
                        if r["transport"] == "Draft8538Raw" and r["profile"] == "python" and r["supported"]}
        self.assertEqual(list(verdicts), supported)
        self.assertEqual(verdicts, {name: self.by_id[name]["expected_valid"] for name in supported})
        with (REPORTS / "gas.csv").open(encoding="utf-8") as stream:
            floors = {r["id"]: int(r["floor_gas"]) for r in csv.DictReader(stream)
                      if r["transport"] == "Draft8538Raw" and r["profile"] == "python" and r["floor_gas"]}
        self.assertEqual(list(floors), supported)
        self.assertEqual(floors, {name: self.by_id[name]["eip7623_floor_gas"] for name in supported})

    def test_empty_message_short_call_and_bit_flips(self):
        empty = self.by_id["openssl-message-0"]
        self.assertTrue(empty["expected_valid"])
        self.assertEqual(len(wire(empty)), 7888)
        short = self.by_id["raw-short-7887"]
        self.assertFalse(short["expected_valid"])
        self.assertEqual(wire(short), wire(empty)[:-1])
        for length, mutation in ((0, "message-0-bad-signature"), (65, "message-65-last-bit"),
                                 (1024, "message-1024-last-bit")):
            original = wire(self.by_id[f"openssl-message-{length}"])
            self.assertEqual(wire(self.by_id[mutation]), original[:-1] + bytes([original[-1] ^ 1]))
            self.assertFalse(self.by_id[mutation]["expected_valid"])

    def test_acvp_positive_control(self):
        sample = next(r for r in read_acvp("siggen-tg19") if r["id"] == "siggen-tg19-tc162")
        control = self.by_id[sample["id"]]
        self.assertTrue(control["expected_valid"])
        self.assertEqual(control["provenance"], {"source": "acvp", "acvp_ref": sample["id"]})
        self.assertEqual(control["input"], sample["pk"] + sample["signature"][2:] + sample["message"][2:])

    def test_paired_raw_calls_preserve_provenance(self):
        for i in range(5):
            valid, worst = (self.by_id[f"andreolf-{kind}-{i}"] for kind in ("valid", "worst"))
            for vector in (valid, worst):
                self.assertEqual(vector["provenance"], {"source": "mldsa-gas-bench"})
                self.assertEqual(vector["category"], "pure-empty")
                self.assertEqual(vector["input_length"], 7920)
                with self.assertRaisesRegex(ValueError, "invalid provenance"):
                    exporter.provenance(vector["id"], "derived")
            self.assertEqual(wire(valid)[:32], wire(worst)[:32])
            self.assertEqual(wire(valid)[7888:], wire(worst)[7888:])
            self.assertTrue(valid["expected_valid"])
            self.assertFalse(worst["expected_valid"])

    def test_context_and_domain_separation(self):
        for size in (1, 21, 255):
            self.assertTrue(self.by_id[f"context-{size}-empty"]["expected_valid"])
            self.assertFalse(self.by_id[f"context-{size}-stripped"]["expected_valid"])
        self.assertFalse(self.by_id["internal-raw-as-pure"]["expected_valid"])
        self.assertTrue(self.by_id["internal-encoded-as-pure"]["expected_valid"])
        self.assertFalse(self.by_id["prehash-sha256-as-pure"]["expected_valid"])
        hashed = self.by_id["prehash-payload-as-pure"]
        pure = self.by_id["pure-prehash-payload"]
        self.assertFalse(hashed["expected_valid"])
        self.assertTrue(pure["expected_valid"])
        self.assertEqual(wire(hashed)[7888:], wire(pure)[7888:])
        self.assertEqual(wire(hashed)[:32], wire(pure)[:32])

    def test_rejects_tampering(self):
        first = self.vectors[0]
        true_word = "0x" + "0" * 63 + "1"
        for change, reason in (
            ({"expected_output": true_word}, "output word"),
            ({"expected_output": "0x00"}, "output word"),
            ({"expected_valid": 0}, "output word"),
            ({"expected_valid": True, "expected_output": true_word}, "raw verification"),
            ({"input": first["input"][:-2]}, "length mismatch"),
            ({"input": first["input"][:-1]}, "input hex"),
            ({"input": first["input"].upper()}, "input hex"),
            ({"input": first["input"] + " "}, "input hex"),
            ({"eip7623_floor_gas": 0}, "calldata floor"),
            ({"id": self.vectors[1]["id"], "provenance": self.vectors[1]["provenance"]}, "duplicate vector ID"),
        ):
            with self.subTest(reason=reason):
                changed = deepcopy(self.document)
                changed["vectors"][0].update(change)
                with self.assertRaisesRegex(ValueError, reason):
                    exporter.validate_export(changed)


if __name__ == "__main__":
    unittest.main()
