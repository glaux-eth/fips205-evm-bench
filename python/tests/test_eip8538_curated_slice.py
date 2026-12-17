"""Check the curated EIP-8538 export against the published bundle."""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from python import export_eip8538_curated_slice as exporter


def wire(vector):
    return bytes.fromhex(vector["input"][2:])


class CuratedSliceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.published_bytes = exporter.SOURCE.read_bytes()
        cls.published = json.loads(cls.published_bytes)
        cls.rendered = exporter.render()
        cls.document = json.loads(cls.rendered)
        cls.vectors = cls.document["vectors"]
        cls.by_id = {vector["id"]: vector for vector in cls.vectors}

    def test_deterministic_published_subset(self):
        self.assertEqual(exporter.render(), self.rendered)
        self.assertEqual(len(self.published["vectors"]), 108)
        self.assertEqual(len(self.vectors), 46)
        self.assertEqual(len(self.by_id), 46)
        self.assertEqual(len({wire(vector) for vector in self.vectors}), 46)
        self.assertEqual(self.vectors, [
            vector for vector in self.published["vectors"] if vector["id"] in self.by_id
        ])

    def test_wots_pairs(self):
        pairs = [(f"andreolf-valid-{i}", f"andreolf-worst-{i}") for i in range(5)]
        self.assertEqual(
            {vector["id"] for vector in self.vectors if vector["provenance"]["source"] == "mldsa-gas-bench"},
            {name for pair in pairs for name in pair},
        )
        for valid, worst in pairs:
            with self.subTest(case=worst):
                baseline, rejected = self.by_id[valid], self.by_id[worst]
                self.assertTrue(baseline["expected_valid"])
                self.assertFalse(rejected["expected_valid"])
                good, bad = wire(baseline), wire(rejected)
                self.assertEqual(len(good), 7888 + 32)
                self.assertEqual(good[:32], bad[:32])
                self.assertEqual(good[7888:], bad[7888:])
                self.assertNotEqual(good[32:7888], bad[32:7888])

    def test_structural_single_bit_flips(self):
        # Offsets are measured in raw calldata, including the 32-byte key.
        fors_start = 32 + 16
        fors_tree = 13 * 16
        hypertree_start = fors_start + 14 * fors_tree
        hypertree_layer = 44 * 16
        offsets = {
            "flip-pk-seed-first": 0,
            "flip-pk-seed-last": 15,
            "flip-pk-root-first": 16,
            "flip-pk-root-last": 31,
            "flip-sig-r": 47,
            "flip-sig-fors-0-sk": fors_start + 15,
            "flip-sig-fors-0-auth-11": fors_start + fors_tree - 1,
            "flip-sig-fors-13-sk": fors_start + 13 * fors_tree + 15,
            "flip-sig-fors-13-auth-11": hypertree_start - 1,
            "flip-sig-ht-0-wots-0": hypertree_start + 15,
            "flip-sig-ht-6-wots-34": hypertree_start + 6 * hypertree_layer + 35 * 16 - 1,
        }
        offsets.update({
            f"flip-sig-ht-{layer}-auth-8": hypertree_start + (layer + 1) * hypertree_layer - 1
            for layer in range(1, 7)
        })
        self.assertEqual({name for name in self.by_id if name.startswith("flip-")}, offsets.keys())
        control = self.by_id["openssl-message-32"]
        self.assertTrue(control["expected_valid"])
        for name, offset in offsets.items():
            with self.subTest(case=name):
                expected = bytearray(wire(control))
                expected[offset] ^= 1
                self.assertEqual(wire(self.by_id[name]), expected)
                self.assertFalse(self.by_id[name]["expected_valid"])

    def test_domain_context_and_bounds(self):
        for name in (
            "internal-raw-as-pure", "internal-double-encoded", "internal-missing-length",
            "prehash-sha256-as-pure", "prehash-payload-as-pure", "prehash-double-encoded",
            "ctxneg-0-prefix-as-message", "ctxneg-1-boundary-left", "ctxneg-1-length-byte-in-message",
            "ctxneg-32-ctx-into-message", "ctxneg-255-stripped", "ctxneg-255-length-byte-in-message",
            "message-truncated", "raw-short-7887",
        ):
            with self.subTest(case=name):
                self.assertFalse(self.by_id[name]["expected_valid"])
        for name in ("internal-encoded-as-pure", "pure-prehash-payload", "ctxneg-0-bound", "openssl-message-0"):
            with self.subTest(case=name):
                self.assertTrue(self.by_id[name]["expected_valid"])

        empty = wire(self.by_id["openssl-message-0"])
        self.assertEqual(len(empty), 7888)
        self.assertEqual(wire(self.by_id["raw-short-7887"]), empty[:-1])
        self.assertEqual(wire(self.by_id["message-truncated"]), wire(self.by_id["internal-encoded-as-pure"])[:-1])

    def test_bundle_and_vector_schema(self):
        schema_path = exporter.ROOT / "schemas" / "eip8538_test_vectors.schema.json"
        schema = json.loads(schema_path.read_bytes())
        self.assertEqual(set(self.document), set(schema["required"]))
        self.assertEqual(self.document["schema"], "eip8538_curated_slice/v1")
        self.assertEqual(self.document["exported_vector_count"], 46)
        self.assertEqual(self.document["exported_distinct_call_count"], 46)
        for key in schema["required"]:
            if key not in {"schema", "exported_vector_count", "exported_distinct_call_count", "vectors"}:
                with self.subTest(field=key):
                    self.assertEqual(self.document[key], self.published[key])
                    if "const" in schema["properties"][key]:
                        self.assertEqual(self.document[key], schema["properties"][key]["const"])
        self.assertRegex(self.document["draft_commit"], schema["properties"]["draft_commit"]["pattern"])

        vector_schema = schema["$defs"]["vector"]
        fields = vector_schema["properties"]
        for vector in self.vectors:
            with self.subTest(case=vector["id"]):
                self.assertEqual(set(vector), set(vector_schema["required"]))
                self.assertIn(vector["category"], fields["category"]["enum"])
                self.assertIsInstance(vector["description"], str)
                self.assertTrue(vector["description"].strip())
                for key in ("id", "input", "expected_output"):
                    self.assertIsNotNone(re.fullmatch(fields[key]["pattern"], vector[key]))
                self.assertGreaterEqual(len(vector["input"]), fields["input"]["minLength"])
                data = wire(vector)
                self.assertIs(type(vector["input_length"]), int)
                self.assertGreaterEqual(len(data), fields["input_length"]["minimum"])
                self.assertEqual(vector["input_length"], len(data))
                self.assertIs(type(vector["expected_valid"]), bool)
                self.assertEqual(bytes.fromhex(vector["expected_output"][2:]), int(vector["expected_valid"]).to_bytes(32, "big"))
                self.assertIs(type(vector["eip7623_floor_gas"]), int)
                self.assertEqual(vector["eip7623_floor_gas"], 21000 + 40 * len(data) - 30 * data.count(0))
                self.assertEqual(set(vector["provenance"]), {"source"})
                self.assertIn(vector["provenance"]["source"], fields["provenance"]["properties"]["source"]["enum"])

    def test_cli_writes_and_checks_without_changing_published_bundle(self):
        command = [sys.executable, exporter.__file__, "--slice", "curated"]
        self.addCleanup(lambda: self.assertEqual(exporter.SOURCE.read_bytes(), self.published_bytes))
        with TemporaryDirectory(dir=exporter.ROOT) as directory:
            path = Path(directory) / "out" / "curated.json"
            missing = subprocess.run([*command, "--check", path], capture_output=True)
            self.assertEqual(missing.returncode, 1)
            self.assertFalse(path.exists())

            subprocess.run([*command, "--out", path], capture_output=True, check=True)
            self.assertEqual(path.read_bytes(), self.rendered)
            subprocess.run([*command, "--check", path], capture_output=True, check=True)

            # A missing final newline, a changed verdict, and an equivalent document in another layout.
            flipped = self.rendered.replace(b'"expected_valid": true', b'"expected_valid": false', 1)
            compact = json.dumps(self.document, sort_keys=True).encode("utf-8")
            for label, drifted in (("newline", self.rendered.rstrip()), ("verdict", flipped), ("layout", compact)):
                with self.subTest(drift=label):
                    self.assertNotEqual(drifted, self.rendered)
                    path.write_bytes(drifted)
                    result = subprocess.run([*command, "--check", path], capture_output=True)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(b"differs", result.stderr)
                    self.assertEqual(path.read_bytes(), drifted)

            alias = Path(directory) / "published.json"
            alias.symlink_to(exporter.SOURCE)
            result = subprocess.run([*command, "--out", alias], capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"published source bundle", result.stderr)


if __name__ == "__main__":
    unittest.main()
