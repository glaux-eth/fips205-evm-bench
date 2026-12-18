# SPDX-License-Identifier: MIT
"""Check matrix arithmetic, JSON and published note parity."""

import json
import subprocess
import sys
import unittest
from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts import bench_pq_aa_matrix as matrix


class MatrixTests(unittest.TestCase):
    def test_quorum_ratios_and_thresholds(self):
        q = matrix.report()["rows"][3]
        self.assertEqual(q["direct_9_gas"], 8_863_653)
        self.assertEqual(Fraction(q["ratio_9_of_12_exact"]), Fraction(8_863_653, 4_725_381))
        self.assertEqual(f'{float(Fraction(q["ratio_9_of_12_exact"])):.2f}', "1.88")
        self.assertEqual(q["gas_break_even_strict"], 5)
        self.assertLess(matrix.direct_gas(4), matrix.QUORUM_WORST)
        self.assertGreater(matrix.direct_gas(5), matrix.QUORUM_WORST)
        self.assertEqual(q["calldata_break_even_strict"], 13)
        self.assertLess(12 * 7856, q["wire_proof_bytes"])
        self.assertGreater(13 * 7856, q["wire_proof_bytes"])

    def test_strict_win_ties_and_invalid_inputs(self):
        self.assertEqual(matrix.first_strict_win(100, 0, 20), 6)
        self.assertEqual(matrix.first_strict_win(99, 0, 20), 5)
        self.assertEqual(matrix.first_strict_win(1, 2, 20), 0)
        for value in (0, -1):
            with self.assertRaises(ValueError):
                matrix.first_strict_win(100, 0, value)

    def test_json_schema_and_values(self):
        result = subprocess.run([sys.executable, matrix.__file__, "--json"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(set(data), {"forks", "rows"})
        self.assertEqual(data["forks"], ["Prague", "Osaka", "Hegotá"])
        self.assertEqual(len(data["rows"]), 6)
        self.assertEqual([r["basis"] for r in data["rows"]],
                         ["measured", "measured", "measured", "computed", "tariff/floor", "tariff/floor"])
        self.assertEqual(data["rows"][2]["gas_per_signature_rounded_up"], 38277)
        self.assertEqual(data["rows"][4]["hash_gas_floor"], 55200)
        self.assertEqual((data["rows"][5]["shake_256s_gas"], data["rows"][5]["shake_256f_gas"]),
                         (215700, 447500))
        self.assertEqual(data, matrix.report())

    def test_published_parity_and_cli(self):
        result = subprocess.run([sys.executable, matrix.__file__], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, matrix.NOTE.read_bytes())
        result = subprocess.run([sys.executable, matrix.__file__, "--check"], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([sys.executable, matrix.__file__, "--check", "--json"], capture_output=True)
        self.assertEqual(result.returncode, 2)

    def test_write_and_missing_or_stale_check(self):
        with TemporaryDirectory(dir=matrix.NOTE.parents[1]) as tmp, patch.object(matrix, "NOTE", Path(tmp) / "note.md"):
            with patch.object(sys, "argv", ["matrix", "--check"]), patch("sys.stderr"):
                with self.assertRaises(SystemExit) as error:
                    matrix.main()
                self.assertEqual(error.exception.code, 1)
                matrix.NOTE.write_text("stale", encoding="utf-8")
                with self.assertRaises(SystemExit) as error:
                    matrix.main()
                self.assertEqual(error.exception.code, 1)
            with patch.object(sys, "argv", ["matrix", "--write"]), patch("sys.stdout"):
                self.assertEqual(matrix.main(), 0)
            self.assertEqual(matrix.NOTE.read_bytes(), matrix.markdown(matrix.report()).encode())


if __name__ == "__main__":
    unittest.main()
