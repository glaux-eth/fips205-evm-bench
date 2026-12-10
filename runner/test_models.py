"""Checks for transport boundaries, hash inventory, and transaction gas accounting."""

import unittest
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from corpus_io import corpus_vectors, read_acvp, validate, verify_inventory
from measure import encode_abi, executed_fork, transaction_gas
from model_8538 import arc_tariff, verify_raw
from oracle import verify_internal, verify_pure


class BenchTests(unittest.TestCase):
    def test_inventory_and_fixture_shapes(self):
        verify_inventory()
        counts = Counter(group for group, _ in corpus_vectors())
        self.assertEqual(set(counts), {"pure-empty", "pure-context", "domain-negatives", "malformed"})
        vectors = {row["id"]: row for _, row in corpus_vectors()}
        for count in (0, 1, 31, 32, 33, 64):
            row = vectors[f"openssl-message-{count}"]
            self.assertEqual(len(bytes.fromhex(row["message"][2:])), count)
            self.assertTrue(row["expected"])
        for length in (1, 21, 255):
            named = [vectors[f"context-{length}-{case}"] for case in ("empty", "bound", "stripped")]
            self.assertEqual({row["pk"] for row in named}, {named[0]["pk"]})
            self.assertEqual({row["message"] for row in named}, {named[0]["message"]})
            self.assertEqual(named[1]["sig"], named[2]["sig"])
            self.assertEqual([row["expected"] for row in named], [True, True, False])

    def test_raw_uses_fixed_boundaries_and_accepts_empty_message(self):
        vectors = {row["id"]: row for _, row in corpus_vectors()}
        for name in ("openssl-message-0", "openssl-message-32"):
            row = vectors[name]
            pk, sig, message = (bytes.fromhex(row[field][2:]) for field in ("pk", "sig", "message"))
            self.assertTrue(verify_pure(pk, b"", message, sig))
            self.assertEqual(verify_raw(pk + sig + message), 1)
            self.assertEqual(verify_raw((pk + sig)[:-1]), 0)
            self.assertEqual(verify_raw(pk + sig + message + b"\x00"), 0)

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
        self.assertEqual([arc_tariff(n) for n in (0, 1, 31, 32, 33, 64)],
                         [230000, 230006, 230006, 230006, 230012, 230012])
        self.assertEqual(transaction_gas(b"\0\1", 0), (5, 21020, 21050, 21050))
        self.assertEqual(transaction_gas(b"\0\1", 100), (5, 21120, 21050, 21120))

    def test_executed_fork_requires_one_runtime_report(self):
        with TemporaryDirectory() as scratch:
            log = Path(scratch) / "forge.log"
            log.write_text("Logs:\n  FORK osaka\n  BENCH x\n", encoding="utf-8")
            self.assertEqual(executed_fork(log), "osaka")
            for text in ("Logs:\n", "  FORK osaka\n  FORK prague\n"):
                log.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    executed_fork(log)


if __name__ == "__main__":
    unittest.main()
