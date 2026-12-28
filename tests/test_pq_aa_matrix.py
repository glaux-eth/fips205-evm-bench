# SPDX-License-Identifier: MIT
"""Check matrix arithmetic, JSON and published note parity."""

import json
import re
import subprocess
import sys
import unittest
from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts import bench_pq_aa_matrix as matrix


class MatrixTests(unittest.TestCase):
    def test_blinded_quorum_fixture(self):
        data = matrix.report()
        q = data["rows"][3]
        self.assertEqual(q["version"], "v1.2.0")
        self.assertEqual(q["source"], "https://github.com/glaux-eth/pq-stark-prover/releases/tag/v1.2.0")
        self.assertEqual(q["measured_version"], "v0.9.0")
        self.assertEqual(q["measured_source"], "https://github.com/glaux-eth/pq-stark-prover/releases/tag/v0.9.0")
        self.assertEqual((q["fixture_capacity"], q["fixture_approvals"]), (16, 2))
        self.assertEqual((q["wire_proof_bytes"], q["calldata_bytes"], q["signed_tx_bytes"]),
                         (103_993, 104_388, 104_504))
        self.assertEqual((q["verify_gas"], q["execute_gas"]), (3_110_749, 3_224_648))
        self.assertEqual((q["fixture_zero_bytes"], q["fixture_refund_gas"]), (1_061, 2_800))
        self.assertEqual(q["transaction_gas_actual_calldata"], 4_900_324)
        self.assertEqual(q["transaction_gas_worst_case"], 4_915_856)
        self.assertEqual((q["eip_7825_cap"], q["worst_case_cap_percent"]), (16_777_216, 29.3))
        note = matrix.markdown(data)
        for value in (q["source"], "3,110,749", "3,224,648", "4,900,324", "4,915,856", "29.3%"):
            self.assertIn(value, note)

    def test_quorum_ratios_and_thresholds(self):
        data = matrix.report()
        q = data["rows"][3]
        self.assertEqual(q["direct_9_gas"], 8_863_653)
        self.assertEqual(Fraction(q["ratio_9_of_12_exact"]), Fraction(8_863_653, 4_915_856))
        self.assertIn("1.8031×", matrix.markdown(data))
        self.assertEqual(q["gas_break_even_strict"], 5)
        self.assertLess(matrix.direct_gas(4), matrix.QUORUM_WORST)
        self.assertGreater(matrix.direct_gas(5), matrix.QUORUM_WORST)
        median = q["using_kit_median"]
        self.assertEqual(median["direct_execution_gas_per_signature"], 831_665)
        self.assertEqual(median["direct_5_gas"], 4_807_805)
        self.assertEqual(median["direct_9_gas"], 8_637_249)
        self.assertEqual(Fraction(median["ratio_9_of_12_exact"]), Fraction(8_637_249, 4_915_856))
        self.assertEqual(median["gas_break_even_strict"], 6)
        self.assertLess(median["direct_5_gas"], matrix.QUORUM_WORST)
        self.assertGreater(matrix.direct_gas(6, median["direct_execution_gas_per_signature"]), matrix.QUORUM_WORST)
        for value in ("ACVP reference sample of 856,821", "4,933,585", "4,807,805", "1.757×", "`t* = 6`"):
            self.assertIn(value, matrix.markdown(data))
        self.assertEqual(q["calldata_break_even_strict"], 14)
        for size in (q["wire_proof_bytes"], q["calldata_bytes"]):
            self.assertLess(13 * matrix.SIGNATURE_BYTES, size)
            self.assertGreater(14 * matrix.SIGNATURE_BYTES, size)

    def test_compact_replay_note(self):
        note = matrix.markdown(matrix.report())
        self.assertIn("(evmhash-compact.md)", note)
        for value in ("openssl-message-32", "E0Compact", "unaudited", "3,905 B", "560,745",
                      "GlauxSlhVerifier", "2,058 B", "826,860"):
            self.assertIn(value, note)

    def test_strict_win_ties_and_invalid_inputs(self):
        self.assertEqual(matrix.first_strict_win(100, 0, 20), 6)
        self.assertEqual(matrix.first_strict_win(99, 0, 20), 5)
        self.assertEqual(matrix.first_strict_win(1, 2, 20), 0)
        for value in (0, -1):
            with self.assertRaises(ValueError):
                matrix.first_strict_win(100, 0, value)

    def test_json_schema_and_values(self):
        result = subprocess.run([sys.executable, matrix.__file__, "--json"],
                                capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(set(data), {"forks", "rows", "cpu_benchmark"})
        self.assertEqual(data["forks"], ["Prague", "Osaka", "Hegotá"])
        self.assertEqual(len(data["rows"]), 6)
        self.assertEqual([r["basis"] for r in data["rows"]],
                         ["measured", "measured (external repo)", "measured", "computed", "tariff/floor", "tariff/floor"])
        fragment = data["rows"][1]
        self.assertEqual((fragment["fragment_of_warm_gas"], fragment["execute_fragment_gas"]), (5775, 946291))
        self.assertEqual(fragment["source"], "https://github.com/glaux-eth/slh-dsa-verifier/blob/main/docs/CAPABILITY_FRAGMENTS.md")
        cpu = data["cpu_benchmark"]
        self.assertEqual(cpu["date"], "2026-12-18")
        self.assertEqual(cpu["sources"], ["https://github.com/andreolf/mldsa-gas-bench", "https://github.com/ethereum/EIPs/pull/12945"])
        self.assertEqual(cpu["measurements"], [
            {"hardware": "Haswell", "implementation": "circl", "tariff_ratio": 1.01},
            {"hardware": "Axion Neoverse V2", "implementation": "RustCrypto", "tariff_ratio": 1.32},
        ])
        self.assertEqual(data["rows"][2]["gas_per_signature_rounded_up"], 38277)
        self.assertEqual(data["rows"][4]["hash_gas_floor"], 55200)
        self.assertEqual((data["rows"][5]["shake_256s_gas"], data["rows"][5]["shake_256f_gas"]),
                         (215700, 447500))
        self.assertEqual(data, matrix.report())

    def test_constants_against_source_documents(self):
        root = matrix.NOTE.parents[1]
        reproduction = (root / "reports/reproduction.md").read_text(encoding="utf-8")
        comparison = (root / "docs/eip-8562-comparison.md").read_text(encoding="utf-8")
        crossover = (root / "docs/eip-8563-crossover.md").read_text(encoding="utf-8")
        data = matrix.report()

        for fork in ("prague", "osaka"):
            match = re.search(rf"\| {fork} \| Accepted \| (\d+) \| [\d,]+ \| ([\d,]+)\.0 \|", reproduction)
            self.assertIsNotNone(match, fork)
            self.assertEqual(int(match[1]), data["rows"][0]["accepted_signatures"])
            self.assertEqual(int(match[2].replace(",", "")), data["rows"][0]["median_execution_gas"])

        def number(pattern, source):
            match = re.search(pattern, source)
            self.assertIsNotNone(match, pattern)
            return int(match[1].replace(",", ""))

        for pattern, expected in (
            (r"runtime\]\([^)]*\).*?signature is ([\d,]+) B", matrix.SIGNATURE_BYTES),
            (r"cost model uses ([\d,]+) execution gas", matrix.EXECUTION),
            (r"used ([\d,]+) gas for 128 signatures", matrix.BATCH_TOTAL),
            (r"The ([\d,]+) B wire proof", matrix.WIRE_PROOF_BYTES),
            (r"yielded ([\d,]+) B of calldata", matrix.QUORUM_CALLDATA_BYTES),
            (r"Verification cost ([\d,]+) gas", matrix.QUORUM_VERIFY),
            (r"controller's ([\d,]+) gas execution cost", matrix.QUORUM_EXECUTE),
            (r"fixture transaction totals ([\d,]+) gas", matrix.QUORUM_ACTUAL),
            (r"worst case is ([\d,]+) gas", matrix.QUORUM_WORST),
            (r"`SLH-DSA-SHAKE-256s`[^\n]*\| ([\d,]+) \|", data["rows"][5]["shake_256s_gas"]),
            (r"`SLH-DSA-SHAKE-256f`[^\n]*\| ([\d,]+) \|", data["rows"][5]["shake_256f_gas"]),
        ):
            with self.subTest(pattern=pattern):
                self.assertEqual(number(pattern, comparison), expected)
        for profile, row in (("lean-160", data["rows"][4]), ("lean-eip8141", data["rows"][4]["lean_eip8141"])):
            with self.subTest(profile=profile):
                self.assertEqual(number(rf"\| {profile} \| \[[^\n]*?\| [\d,]+ B \| ([\d,]+) B \|", crossover), row["signature_bytes"])
                self.assertEqual(number(rf"\| {profile} \| same digest \| \d+ \| (\d+) \|", crossover), row["permutations"])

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
