"""Check the EIP-8563 gas model and published tables."""

import json
import subprocess
import sys
import unittest
from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts import bench_eip8563_sweep as sweep


class GasTests(unittest.TestCase):
    def setUp(self):
        self.rows = {work.name: sweep.estimate(work, sweep.PRICES) for work in sweep.workloads()}

    def test_padding_and_squeeze(self):
        self.assertEqual([sweep.permutations(n, 32) for n in (0, 135, 136, 272)], [1, 1, 2, 3])
        self.assertEqual([sweep.permutations(136, n) for n in (136, 137, 272, 273)], [2, 3, 3, 4])
        self.assertEqual(sweep.permutations(137, 1), 2)

    def test_invalid_lengths(self):
        for size, output in ((0, 0), (136, 0), (136, -1), (-1, 32)):
            with self.subTest(size=size, output=output), self.assertRaises(ValueError):
                sweep.permutations(size, output)

    def test_invalid_steps(self):
        valid = sweep.Step("valid", 2, 64, 32)
        for steps in ((), (valid, sweep.Step("zero", 0, 64, 32)),
                      (valid, sweep.Step("negative", -1, 64, 32)),
                      (sweep.Step("bad input", 1, -1, 32),),
                      (sweep.Step("bad output", 1, 64, 0),)):
            with self.subTest(steps=steps), self.assertRaises(ValueError):
                sweep.estimate(sweep.Workload("invalid", "test", steps), [150])

    def test_fixed_digest_rounding(self):
        for output, calls in ((32, 1), (33, 2), (64, 2), (65, 3)):
            self.assertEqual(sweep.Step("test", 2, 0, output).fixed_calls, 2 * calls)

    def test_word_rounding_and_warm_call(self):
        for size, words in ((0, 0), (1, 1), (32, 1), (33, 2)):
            work = sweep.Workload("one", "test", (sweep.Step("test", 1, size, 32),))
            gas = sweep.estimate(work, [150])["baseline_gas"]
            self.assertEqual(gas, {
                "keccak256": 30 + 6 * words,
                "sha256": 60 + 12 * words,
                "sha256_warm": 160 + 12 * words,
            })

    def test_lean_profiles(self):
        for name, calls, perms, gas, last, schedule in (
            ("lean-eip8141", 812, 829, 35664, 43,
             [(1, 132), (616, 58), (188, 76), (1, 328), (3, 62), (3, 688)]),
            ("lean-160", 900, 920, 39540, 42,
             [(1, 120), (692, 62), (200, 82), (1, 382), (3, 66), (3, 842)]),
        ):
            with self.subTest(name=name):
                row = self.rows[name]
                self.assertEqual([(s["count"], s["input_bytes"]) for s in row["steps"]], schedule)
                self.assertEqual((row["fixed_calls"], row["permutations"]), (calls, perms))
                self.assertEqual(row["baseline_gas"]["keccak256"], gas)
                self.assertEqual(row["last_strict_win"]["keccak256"], last)

    def test_single_hash_ceiling(self):
        peaks = []
        for size in range(136 * 10):
            work = sweep.Workload("one", "same digest", (sweep.Step("one", 1, size, 32),))
            delta = sweep.estimate(work, [60])["curve"][0]["savings"]["keccak256"]
            self.assertLessEqual(delta, 0, size)
            if delta == 0:
                peaks.append(size)
        self.assertEqual(peaks, list(range(129, 136)))

    def test_merkle(self):
        for profile, baseline in (("v031", 2412), ("fp4", 2436)):
            old, new = self.rows["K384-" + profile], self.rows["XOF-" + profile]
            self.assertEqual(old["baseline_gas"]["keccak256"], baseline)
            self.assertEqual(old["baseline_gas"], new["baseline_gas"])
            self.assertEqual((old["permutations"], new["permutations"]), (46, 23))

    def test_wots_extremes(self):
        # 0x1b contributes 18 steps per byte, checksums 0x120 and 0x1b0.
        for n, zeros, asymmetric in ((16, 510, 330), (24, 750, 465)):
            self.assertEqual(sweep.wots_steps(bytes(n)), zeros)
            self.assertEqual(sweep.wots_steps(b"\xff" * n), 45)
            self.assertEqual(sweep.wots_steps(b"\x1b" * n), asymmetric)

    def test_slh(self):
        self.assertEqual(sweep.wots_steps(b"\x78" * 16), 270)
        self.assertEqual(sweep.wots_steps(b"\x78" * 24), 390)
        for bits, calls, perms, k, s, w in (
            (128, 2144, 2174, 92196, 184392, 398792),
            (192, 3058, 3123, 150228, 300456, 606256),
        ):
            row = self.rows[f"SLH-SHAKE-{bits}s"]
            self.assertEqual((row["fixed_calls"], row["permutations"]), (calls, perms))
            self.assertEqual(row["baseline_gas"], dict(keccak256=k, sha256=s, sha256_warm=w))

    def test_same_digest_costs_more_from_60(self):
        rows = [r for r in self.rows.values() if r["keccak_comparison"].startswith("same digest")]
        self.assertEqual({r["workload"] for r in rows},
                         {"lean-eip8141", "lean-160", "K384-parent", "K384-v031", "K384-fp4"})
        for row in rows:
            with self.subTest(workload=row["workload"]):
                # Savings decrease linearly with price, including between sampled prices.
                self.assertLess(Fraction(row["tie_price"]["keccak256"]), 60)
                for point in row["curve"]:
                    if point["price"] >= 60:
                        self.assertLess(point["savings"]["keccak256"], 0, point["price"])

    def test_warm_savings_with_framing(self):
        # Charge per sponge, even when its output replaces two fixed digests.
        for work in sweep.workloads():
            framing = 65 * sum(step.count for step in work.steps)
            for point in sweep.estimate(work, range(150, 201))["curve"]:
                net = point["savings"]["sha256_warm"] - framing
                self.assertEqual(net > 0, work.name.startswith("XOF-"), (work.name, point["price"]))

    def test_signed_delta_and_tie(self):
        parent = next(w for w in sweep.workloads() if w.name == "K384-parent")
        curve = sweep.estimate(parent, [53, 54, 55])["curve"]
        self.assertEqual([c["savings"]["keccak256"] for c in curve], [2, 0, -2])
        for row in self.rows.values():
            n = row["permutations"]
            for key, base in row["baseline_gas"].items():
                last = row["last_strict_win"][key]
                self.assertEqual(Fraction(row["tie_price"][key]) * n, base)
                self.assertLess(last * n, base)
                self.assertGreaterEqual((last + 1) * n, base)


class CliTests(unittest.TestCase):
    def sweep_cli(self, *args):
        return subprocess.run([sys.executable, sweep.__file__, *args],
                              text=True, capture_output=True)

    def test_checked_in_tables(self):
        self.assertEqual(sweep.PRICES, (60, 150, 175, 200, 225, 250, 275, 300, 500))
        result = self.sweep_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.encode(), sweep.NOTE.read_bytes().partition(sweep.MARKER)[2])
        result = self.sweep_cli("--check")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_and_stale_tables(self):
        with TemporaryDirectory(dir=sweep.NOTE.parents[1]) as tmp, patch.object(
            sweep, "NOTE", Path(tmp) / "note.md"
        ):
            intro = b"# Example\n\n" + sweep.MARKER
            with patch.object(sys, "argv", ["sweep", "--check"]), patch("sys.stderr"):
                for content in (None, b"no marker", intro + intro, intro + b"stale"):
                    if content is not None:
                        sweep.NOTE.write_bytes(content)
                    with self.subTest(content=content), self.assertRaises(SystemExit) as error:
                        sweep.main()
                    self.assertEqual(error.exception.code, 1)
            with patch.object(sys, "argv", ["sweep", "--write"]), patch("sys.stdout"):
                self.assertEqual(sweep.main(), 0)
            self.assertEqual(sweep.NOTE.read_bytes(), intro + self.sweep_cli().stdout.encode())

    def test_invalid_prices(self):
        for args in (("--prices", "-1"), ("--prices", "60", "-2"), ("--prices", "100", "--check"),
                     ("--prices", "100", "--write")):
            with self.subTest(args=args):
                result = self.sweep_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("--prices requires nonnegative prices and stdout mode", result.stderr)

    def test_json_prices_and_projections(self):
        result = self.sweep_cli("--json", "--prices", "0", "151")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["prices"], [0, 151])
        projected = {r["workload"]: r for r in report["workloads"] if r.get("status") == "projected"}
        self.assertEqual(set(projected), {"K384-fp4", "XOF-fp4"})
        for row in projected.values():
            self.assertEqual(row["assumed_depth"], 21)
            comparison = "same digest" if row["workload"] == "K384-fp4" else "changed root"
            self.assertEqual(row["keccak_comparison"], comparison + " (projected)")
            self.assertEqual([p["price"] for p in row["curve"]], report["prices"])


if __name__ == "__main__":
    unittest.main()
