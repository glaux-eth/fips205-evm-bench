"""Checks for transport boundaries, hash inventory, and transaction gas accounting."""

import csv
import json
import subprocess
import sys
import unittest
from collections import Counter
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

# Match the import path of the directly executable runner scripts.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from corpus_io import (
    BENCH_SOURCE, CORPUS, REPORTS, ROOT, VALID_RSP, WORST_RSP, corpus_vectors, decode, input_counts, read_acvp,
    read_rsp, validate, verify_inventory,
)
from measure import comparison_basis, encode_abi, executed_fork, paired_hash_calls, payloads, transaction_gas
from model_8538 import arc_tariff, verify_arc, verify_draft, verify_raw
from oracle import verify_internal, verify_pure


class BenchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = {row["id"]: row for _, row in corpus_vectors()}

    def test_inventory_and_fixture_shapes(self):
        verify_inventory()
        counts = Counter(group for group, _ in corpus_vectors())
        self.assertEqual(set(counts), {"pure-empty", "pure-context", "domain-negatives", "malformed"})
        self.assertEqual(input_counts(list(self.vectors.values())), (180, 173, 164))
        boundary = [row for name, row in self.vectors.items() if name.startswith("ctxneg-")]
        self.assertEqual(input_counts(boundary), (34, 31, 23))
        for count in (0, 1, 31, 32, 33, 64, 65, 1024):
            row = self.vectors[f"openssl-message-{count}"]
            self.assertEqual(len(decode(row)[2]), count)
            self.assertTrue(row["expected"])

    def test_bench_inventory_rejects_drift(self):
        directory = CORPUS / BENCH_SOURCE
        path = directory / "MANIFEST.json"
        original = Path.read_bytes
        for name in (VALID_RSP, WORST_RSP):
            with self.subTest(file=name), patch.object(
                Path, "read_bytes", lambda p: b"" if p == directory / name else original(p)
            ), self.assertRaisesRegex(ValueError, "hash mismatch"):
                verify_inventory()
        manifest = json.loads(path.read_bytes())
        manifest["source"]["commit"] = "0" * 40
        with patch.object(Path, "read_bytes", lambda p: json.dumps(manifest).encode() if p == path else original(p)):
            with self.assertRaisesRegex(ValueError, "upstream pin"):
                verify_inventory()

    def test_response_rejects_invalid_framing(self):
        text = (CORPUS / BENCH_SOURCE / VALID_RSP).read_text(encoding="ascii")
        for field in ("pk", "msg", "sm"):
            bad = text.replace(f"{field} = ", f"{field} = 00", 1)
            with self.subTest(field=field), patch.object(Path, "read_text", return_value=bad):
                with self.assertRaisesRegex(ValueError, "invalid key, message or signed message"):
                    read_rsp(VALID_RSP)
        first = read_rsp(VALID_RSP)[0].message
        bad = text.replace("msg = " + first.hex().upper(), "msg = " + bytes(32).hex(), 1)
        with patch.object(Path, "read_text", return_value=bad), self.assertRaisesRegex(ValueError, "signed message"):
            read_rsp(VALID_RSP)

    def test_paired_verdicts_hash_calls_and_gas(self):
        vectors = [(group, row) for group, row in corpus_vectors() if row["source"] == BENCH_SOURCE]
        self.assertEqual([group for group, _ in vectors], ["pure-empty"] * 10)
        pairs = list(paired_hash_calls(vectors))
        self.assertEqual([v for _, v, _ in pairs], [2025, 2190, 2130, 2175, 2040])
        self.assertEqual([w for _, _, w in pairs], [3105, 3090, 3090, 3075, 3090])
        with (REPORTS / "gas.csv").open(encoding="utf-8") as stream:
            gas = {(r["profile"], r["id"]): int(r["observed_execution_gas"]) for r in csv.DictReader(stream)
                   if r["transport"] == "GlauxPure" and r["profile"] != "python"}
        report = (REPORTS / "reproduction.md").read_text(encoding="utf-8")
        for i, (names, valid_calls, worst_calls) in enumerate(pairs):
            self.assertEqual(names, (f"andreolf-valid-{i}", f"andreolf-worst-{i}"))
            valid, worst = (self.vectors[name] for name in names)
            self.assertEqual(decode(valid)[:3], decode(worst)[:3])
            self.assertTrue(valid["expected"])
            self.assertFalse(worst["expected"])
            for fork in ("prague", "osaka"):
                a, b = (gas[fork, name] for name in names)
                self.assertGreater(b, a)
                self.assertIn(f"| {fork} | {i} | {valid_calls:,} | {worst_calls:,} | {worst_calls / valid_calls:.6f}x "
                              f"| {a:,} | {b:,} | {b - a:+,} | {b / a:.6f}x |", report)

    def test_context_binding_and_transport_support(self):
        for length in (1, 21, 255):
            cases = ("empty", "bound", "stripped", "injected", "changed")
            named = [self.vectors[f"context-{length}-{case}"] for case in cases]
            self.assertEqual({row["pk"] for row in named}, {named[0]["pk"]})
            self.assertEqual({row["message"] for row in named}, {named[0]["message"]})
            empty, bound, stripped, injected, changed = named
            self.assertEqual(empty["sig"], injected["sig"])
            self.assertEqual(bound["ctx"], injected["ctx"])
            self.assertEqual(bound["sig"], stripped["sig"])
            self.assertEqual(bound["sig"], changed["sig"])
            self.assertEqual([row["expected"] for row in named], [True, True, False, False, False])
            for row in (bound, injected, changed):
                args = decode(row)
                self.assertEqual(len(args[1]), length)
                self.assertEqual(verify_pure(*args), row["expected"])
                self.assertEqual(verify_arc(*args), (False, False))
                self.assertEqual(verify_draft(*args), (False, False))
        pk, ctx, message, sig = decode(self.vectors["context-255-bound"])
        extended = decode(self.vectors["context-256-extended"])
        self.assertEqual(extended, (pk, ctx + b"\xff", message, sig))
        self.assertFalse(verify_pure(*extended))

    def test_context_negatives_move_only_the_boundary(self):
        rows = {name: row for name, row in self.vectors.items() if name.startswith("ctxneg-")}
        self.assertEqual(len(rows), 34)
        self.assertEqual([name for name, row in rows.items() if row["expected"]],
                         [f"ctxneg-{length}-bound" for length in (0, 1, 32, 255)])
        for length in (0, 1, 32, 255):
            pk, ctx, message, sig = decode(rows[f"ctxneg-{length}-bound"])
            self.assertEqual((len(ctx), len(message)), (length, 32))
            self.assertTrue(verify_pure(pk, ctx, message, sig))
            encoded = bytes((0, length)) + ctx + message
            cases = [(name, decode(row)) for name, row in rows.items() if name.startswith(f"ctxneg-{length}-")]
            self.assertEqual(len(cases), 4 if length == 0 else 10)
            for name, (key, context, signed, signature) in cases:
                with self.subTest(case=name):
                    self.assertEqual((key, signature), (pk, sig))
                    self.assertEqual(rows[name]["source"], "openssl" if name.endswith("-bound") else "derived")
                    if name.endswith("-bound"):
                        continue
                    if len(context) <= 255:
                        self.assertNotEqual(bytes((0, len(context))) + context + signed, encoded)
                    self.assertFalse(rows[name]["expected"])
                    self.assertFalse(verify_pure(key, context, signed, signature))
                    supported = not context
                    self.assertEqual(verify_arc(key, context, signed, signature), (supported, False))
                    self.assertEqual(verify_draft(key, context, signed, signature), (supported, False))
        for name in ("ctxneg-255-extended-00", "ctxneg-255-boundary-right"):
            self.assertEqual(len(decode(rows[name])[1]), 256)

    def test_domain_negatives_have_valid_internal_signatures(self):
        pk, _, message, pure = decode(self.vectors["openssl-leading-zero"])
        payload = bytes.fromhex("0609608648016503040201") + sha256(message).digest()
        prehash = b"\x01\x00" + payload
        self.assertTrue(verify_internal(pk, b"\0\0" + message, pure))
        self.assertFalse(verify_internal(pk, message, pure))
        for name, encoded in (
            ("internal-raw-as-pure", message),
            ("internal-missing-length", b"\0" + message),
            ("prehash-sha256-as-pure", prehash),
        ):
            with self.subTest(case=name):
                key, ctx, original, sig = decode(self.vectors[name])
                self.assertEqual((key, ctx, original), (pk, b"", message))
                self.assertTrue(verify_internal(pk, encoded, sig))
                self.assertFalse(verify_pure(pk, ctx, original, sig))
        hashed = decode(self.vectors["prehash-sha256-as-pure"])[3]
        self.assertEqual(decode(self.vectors["prehash-payload-as-pure"]), (pk, b"", payload, hashed))
        self.assertEqual(decode(self.vectors["prehash-double-encoded"]), (pk, b"", prehash, hashed))
        self.assertFalse(verify_internal(pk, b"\0\0" + payload, hashed))
        self.assertTrue(verify_pure(*decode(self.vectors["pure-prehash-payload"])))

    def test_malformed_field_boundaries(self):
        valid = payloads(self.vectors["openssl-leading-zero"])["Draft8538Raw"]
        for name, key_size, sig_size in (
            ("key-short", 31, 7856), ("key-long", 33, 7856),
            ("signature-short", 32, 7855), ("signature-long", 32, 7857),
            ("key-short-signature-long", 31, 7857), ("key-long-signature-short", 33, 7855),
        ):
            with self.subTest(case=name):
                row = self.vectors[name]
                pk, ctx, message, sig = decode(row)
                self.assertEqual((len(pk), ctx, len(sig)), (key_size, b"", sig_size))
                self.assertFalse(row["expected"])
                self.assertTrue(payloads(row)["ArcIPQ"])
                self.assertEqual(payloads(row)["Draft8538Raw"], b"")
                if key_size + sig_size == 7888:
                    self.assertEqual(pk + sig + message, valid)
                    self.assertEqual(verify_raw(valid), 1)
                    self.assertEqual(verify_draft(pk, ctx, message, sig), (False, False))

    def test_raw_uses_fixed_boundaries_and_accepts_empty_message(self):
        for length in (0, 32, 65, 1024):
            pk, _, message, sig = decode(self.vectors[f"openssl-message-{length}"])
            self.assertTrue(verify_pure(pk, b"", message, sig))
            self.assertEqual(verify_raw(pk + sig + message), 1)
            self.assertEqual(verify_raw((pk + sig)[:-1]), 0)
            self.assertEqual(verify_raw(pk + sig + message + b"\x00"), 0)
            if length in (65, 1024):
                altered = message[:-1] + bytes((message[-1] ^ 1,))
                self.assertEqual(decode(self.vectors[f"message-{length}-last-bit"]), (pk, b"", altered, sig))
                self.assertEqual(verify_raw(pk + sig + altered), 0)
        self.assertFalse(verify_pure(*decode(self.vectors["message-0-bad-signature"])))

    def test_acvp_internal_known_answers(self):
        for group in (19, 20, 31):
            for row in read_acvp(f"sigver-tg{group}"):
                with self.subTest(case=row["id"]):
                    pk, encoded, sig = (bytes.fromhex(row[field][2:]) for field in ("pk", "mPrime", "signature"))
                    self.assertEqual(verify_internal(pk, encoded, sig), row["testPassed"])

    def test_schemas_reject_extra_fields_and_invalid_types(self):
        _, row = next(corpus_vectors())
        with self.assertRaises(ValueError):
            validate("vector", dict(row, extra=None))
        with self.assertRaises(ValueError):
            validate("vector", dict(row, pk="0x1"))
        with self.assertRaises(ValueError):
            validate("vector", dict(row, expected=1))

    def test_wire_sizes(self):
        pk, message, sig = bytes(32), bytes(32), bytes(7856)
        self.assertEqual(len(encode_abi(bytes(4), (pk, b"", message, sig))), 8196)
        self.assertEqual(len(encode_abi(bytes(4), (pk, message, sig))), 8132)
        self.assertEqual(len(pk + sig + message), 7920)

    def test_tariff_and_calldata_floor(self):
        self.assertEqual([arc_tariff(n) for n in (0, 1, 31, 32, 33, 64, 65, 1024)],
                         [230000, 230006, 230006, 230006, 230012, 230012, 230018, 230192])
        self.assertEqual(transaction_gas(b"\0\1", 0), (5, 21020, 21050, 21050))
        self.assertEqual(transaction_gas(b"\0\1", 100), (5, 21120, 21050, 21120))

    def test_same_length_public_key_root_mutation(self):
        pk, ctx, message, sig = decode(self.vectors["openssl-message-32"])
        self.assertTrue(verify_pure(pk, ctx, message, sig))
        mutated = pk[:-1] + bytes([pk[-1] ^ 1])
        self.assertEqual(len(mutated), 32)
        self.assertFalse(verify_pure(mutated, ctx, message, sig))
        self.assertEqual(verify_arc(mutated, ctx, message, sig), (True, False))
        self.assertEqual(verify_draft(mutated, ctx, message, sig), (True, False))

    def test_context_stripped_acvp_provenance(self):
        for group in (19, 20):
            for original in read_acvp(f"sigver-tg{group}"):
                name = original["id"] + "-empty"
                if name not in self.vectors:
                    continue
                derived = self.vectors[name]
                self.assertEqual(derived["source"], "acvp-derived")
                self.assertEqual(derived["derived_from"], original["id"])
                self.assertNotEqual(original["context"], "0x")
                self.assertEqual(decode(derived), tuple(bytes.fromhex(value[2:]) for value in (
                    original["pk"], "0x", original["message"], original["signature"],
                )))

    def test_conformance_basis_tracks_wire_dispatch(self):
        for name, arc, draft in (
            ("openssl-message-32", "replayed", "replayed"),
            ("key-short", "replayed", "adapter-declined"),
            ("context-255-bound", "adapter-declined", "adapter-declined"),
        ):
            wire = payloads(self.vectors[name])
            self.assertEqual(comparison_basis("GlauxPure", wire["GlauxPure"]), "executed")
            self.assertEqual(comparison_basis("ArcIPQ", wire["ArcIPQ"]), arc)
            self.assertEqual(comparison_basis("Draft8538Raw", wire["Draft8538Raw"]), draft)

    def test_both_runners_require_both_log_files(self):
        with TemporaryDirectory(dir=ROOT) as scratch:
            missing = Path(scratch) / "missing.log"
            for script in ("run_matrix.py", "measure.py"):
                command = [sys.executable, str(ROOT / "runner" / script), "--prague-log", str(missing)]
                omitted = subprocess.run(command, capture_output=True, text=True)
                self.assertNotEqual(omitted.returncode, 0)
                self.assertIn("required: --osaka-log", omitted.stderr)
                absent = subprocess.run(command + ["--osaka-log", str(missing)], capture_output=True, text=True)
                self.assertNotEqual(absent.returncode, 0)
                self.assertIn("prague: required Foundry log is missing", absent.stderr)

    def test_executed_fork_requires_one_runtime_report(self):
        with TemporaryDirectory(dir=ROOT) as scratch:
            log = Path(scratch) / "forge.log"
            log.write_text("Logs:\n  FORK osaka\n  BENCH x\n", encoding="utf-8")
            self.assertEqual(executed_fork(log), "osaka")
            for text in ("Logs:\n", "  FORK osaka\n  FORK prague\n"):
                log.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    executed_fork(log)


if __name__ == "__main__":
    unittest.main()
