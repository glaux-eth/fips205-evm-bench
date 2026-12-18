# SPDX-License-Identifier: MIT
"""Check the hegota preflight model and published tables."""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts import bench_eip8563_sweep as sweep
from scripts import bench_hegota_devnet1 as bench


class ModelTests(unittest.TestCase):
    def test_profiles_and_hash_schedule(self):
        rows = bench.report()["profiles"]
        lean = {work.name: work for work in sweep.lean()}
        for row, name, n, k, height in zip(rows, ("lean-160", "lean-eip8141"),
                                           (20, 18), (17, 16), (30, 28)):
            work = lean[name]
            estimate = sweep.estimate(work, bench.PRICES)
            self.assertEqual(row["signature_bytes"], n * (1 + 11 * k + 6 * n + height) + 12)
            self.assertEqual(row["public_key_bytes"], 2 * n)
            self.assertEqual(row["keccak256_calls"], estimate["fixed_calls"])
            self.assertEqual(row["permutations"], estimate["permutations"])
            self.assertEqual(row["keccak256_gas"], estimate["baseline_gas"]["keccak256"])
            for point in row["curve"]:
                self.assertEqual(point["permutation_gas"], point["price"] * row["permutations"])
                self.assertEqual(point["savings_vs_keccak256"], row["keccak256_gas"] - point["permutation_gas"])
        self.assertEqual([r["signature_bytes"] for r in rows[:3]], [6772, 5646, 7856])
        self.assertEqual(rows[2]["solidity_baseline_gas"], 831665)
        self.assertEqual(rows[3]["gas_per_signature"], (4899342 + 127) // 128)

    def test_signature_hash_and_padding(self):
        digest = bench.report()["signature_hash"]
        self.assertEqual((digest["input_bytes"], digest["output_bytes"], digest["permutations"]), (6772, 40, 50))
        self.assertEqual([bench.permutations(n, 40) for n in (0, 135, 136)], [1, 1, 2])
        self.assertEqual(bench.permutations(136, 137), 3)
        for args in ((-1, 1), (0, 0)):
            with self.assertRaises(ValueError):
                bench.permutations(*args)

    def test_calldata_floor(self):
        for size in (0, 5646, 6772, 7856):
            for nonzero in (0, size // 2, size):
                data = bench.calldata(size, nonzero)
                tokens = size - nonzero + 4 * nonzero
                self.assertEqual(data["standard_gas"], 4 * tokens)
                self.assertEqual(data["floor_gas"], 10 * tokens)
                for execution in (0, 6 * tokens, 6 * tokens + 1):
                    self.assertEqual(bench.transaction_gas(data, execution),
                                     21000 + max(4 * tokens + execution, 10 * tokens))
        for args in ((-1, 0), (1, -1), (1, 2)):
            with self.assertRaises(ValueError):
                bench.calldata(*args)
        with self.assertRaises(ValueError):
            bench.transaction_gas(bench.calldata(1, 0), -1)

    def test_framing(self):
        frame = bench.report()["framing"]
        self.assertEqual((frame["eip7851_prefix"], frame["indicator_bytes"]), ("0xef0101", 3 + 20))
        self.assertEqual(frame["vouch_slot_input_bytes"], 5 * 32)
        self.assertEqual(frame["vouch_minimum_gas"], 30 + 6 * 5 + 100)
        self.assertEqual((frame["ecrecover_warm_gas"], frame["ecrecover_cold_gas"]), (3000, 5900))


class CliTests(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, bench.__file__, *args], text=True,
                              encoding="utf-8", capture_output=True)

    def test_json_and_document(self):
        result = self.cli("--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(set(data), {"prices", "profiles", "signature_hash", "framing"})
        self.assertEqual(data["prices"], [42, 44, 60, 150, 200])
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.encode(), bench.NOTE.read_bytes().partition(bench.MARKER)[2])
        result = self.cli("--check")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_check_and_write(self):
        with TemporaryDirectory() as tmp, patch.object(bench, "NOTE", Path(tmp) / "note.md"):
            intro = b"# Example\n\n" + bench.MARKER
            bench.NOTE.write_bytes(intro + b"stale")
            with patch.object(sys, "argv", ["bench", "--check"]), patch("sys.stderr"):
                with self.assertRaises(SystemExit) as error:
                    bench.main()
                self.assertEqual(error.exception.code, 1)
            with patch.object(sys, "argv", ["bench", "--write"]), patch("sys.stdout"):
                self.assertEqual(bench.main(), 0)
            self.assertEqual(bench.NOTE.read_bytes(), intro + self.cli().stdout.encode())

    def test_invalid_or_missing_note_marker(self):
        with TemporaryDirectory() as tmp, patch.object(bench, "NOTE", Path(tmp) / "note.md"):
            for contents in (None, b"# Missing marker\n", bench.MARKER * 2):
                with self.subTest(contents=contents):
                    if contents is not None:
                        bench.NOTE.write_bytes(contents)
                    for flag in ("--check", "--write"):
                        with patch.object(sys, "argv", ["bench", flag]), patch("sys.stderr"):
                            with self.assertRaises(SystemExit) as error:
                                bench.main()
                            self.assertEqual(error.exception.code, 1)
                    if contents is not None:
                        self.assertEqual(bench.NOTE.read_bytes(), contents)

    def test_mutually_exclusive_flags(self):
        result = self.cli("--json", "--check")
        self.assertEqual(result.returncode, 2)
        self.assertIn("not allowed with argument", result.stderr)

    def test_markdown_stdout_with_ascii_locale(self):
        result = subprocess.run([sys.executable, "-X", "utf8=0", bench.__file__],
                                capture_output=True, env={"PYTHONIOENCODING": "ascii"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, bench.markdown(bench.report()).encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
