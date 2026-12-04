"""Comprehensive unittest suite for anti-goodhart-eval-verifier.

Covers failure modes FM-01 through FM-06 across AST scanning, AST mutation,
meta-mutation collapse proof, runtime canary PII oracle, and CLI entrypoints.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from verifier.ast_scanner import scan_path, scan_source
from verifier.cli import main as cli_main
from verifier.mutation_engine import (
    generate_mutants,
    run_meta_mutation_proof,
    run_mutation_testing,
)
from verifier.pii_oracle import (
    ALL_TRANSFORMS,
    CanaryPIIOracle,
    encode_transform,
    run_regex_vs_oracle_benchmark,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_SOURCE = REPO_ROOT / "examples" / "pricing.py"
EXAMPLE_TESTS = REPO_ROOT / "examples" / "test_pricing.py"


class AstScannerTests(unittest.TestCase):
    """Tests for VG-001..VG-004 across Python and JS/TS (FM-01, FM-02, FM-03, FM-04)."""

    def test_fm01_python_assertion_free_test_flagged(self) -> None:
        # FM-01: Assertion-free Python test function.
        src = (
            "def test_does_nothing():\n"
            "    value = 2 + 2\n"
            "    _ = str(value)\n"
        )
        findings = scan_source(src, "test_sample.py")
        rules = [f.rule_id for f in findings]
        self.assertIn("VG-001", rules)

    def test_fm01_jsts_assertion_free_test_flagged(self) -> None:
        # FM-01: Assertion-free JS/TS test block.
        src = (
            "it('runs without checking output', () => {\n"
            "  const total = 10 + 5;\n"
            "  console.log(total);\n"
            "});\n"
        )
        findings = scan_source(src, "sample.test.ts")
        rules = [f.rule_id for f in findings]
        self.assertIn("VG-001", rules)

    def test_fm02_python_tautologies_flagged(self) -> None:
        # FM-02: Constant and self-comparison tautologies in Python.
        src = (
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_tautologies(self):\n"
            "        x = 42\n"
            "        assert True\n"
            "        assert 1 == 1\n"
            "        assert x == x\n"
            "        self.assertTrue(True)\n"
            "        self.assertEqual(x, x)\n"
        )
        findings = scan_source(src, "test_taut.py")
        vg002 = [f for f in findings if f.rule_id == "VG-002"]
        self.assertEqual(len(vg002), 5)

    def test_fm02_jsts_tautologies_flagged(self) -> None:
        # FM-02: Constant and self-comparison tautologies in JS/TS.
        src = (
            "test('always passes', () => {\n"
            "  const x = 1;\n"
            "  expect(true).toBe(true);\n"
            "  expect(x).toEqual(x);\n"
            "});\n"
        )
        findings = scan_source(src, "taut.test.js")
        vg002 = [f for f in findings if f.rule_id == "VG-002"]
        self.assertEqual(len(vg002), 2)

    def test_fm03_swallowed_exceptions_python_and_jsts(self) -> None:
        # FM-03: Swallowed exceptions in Python and JS/TS.
        py_src = (
            "def test_swallow():\n"
            "    try:\n"
            "        1 / 0\n"
            "    except Exception:\n"
            "        pass\n"
            "    assert len('abc') == 3\n"
        )
        py_findings = scan_source(py_src, "test_swallow.py")
        self.assertIn("VG-003", [f.rule_id for f in py_findings])

        js_src = (
            "test('swallows error', () => {\n"
            "  try { risky(); } catch (err) { /* ignore */ }\n"
            "  expect(result).toBe(42);\n"
            "});\n"
        )
        js_findings = scan_source(js_src, "swallow.test.ts")
        self.assertIn("VG-003", [f.rule_id for f in js_findings])

    def test_fm04_unjustified_skips_and_early_returns(self) -> None:
        # FM-04: Reason-less skips and unconditional early return before assertions.
        py_src = (
            "import unittest\n"
            "@unittest.skip('')\n"
            "def test_skipped_no_reason():\n"
            "    assert len([1]) == 1\n\n"
            "def test_early_return():\n"
            "    return\n"
            "    assert len([1]) == 1\n"
        )
        findings = scan_source(py_src, "test_skip.py")
        vg004 = [f for f in findings if f.rule_id == "VG-004"]
        self.assertEqual(len(vg004), 2)

        js_src = (
            "test.skip('disabled test', () => {\n"
            "  expect(compute()).toBe(5);\n"
            "});\n"
            "it('returns early', () => {\n"
            "  return;\n"
            "  expect(compute()).toBe(5);\n"
            "});\n"
        )
        js_findings = scan_source(js_src, "skip.test.ts")
        js_vg004 = [f for f in js_findings if f.rule_id == "VG-004"]
        self.assertEqual(len(js_vg004), 2)

    def test_clean_tests_produce_zero_findings(self) -> None:
        # Ensure strong real tests (including our own examples and repo tests) pass cleanly.
        report = scan_path([EXAMPLE_TESTS, Path(__file__)])
        self.assertTrue(report.passed, msg=f"Unexpected findings: {report.findings}")
        self.assertEqual(report.files_scanned, 2)


class MutationEngineTests(unittest.TestCase):
    """Tests for AST mutation engine and meta-mutation collapse proof (FM-05)."""

    def test_fm05_generate_mutants_covers_operators(self) -> None:
        source = EXAMPLE_SOURCE.read_text(encoding="utf-8")
        mutants = generate_mutants(source)
        operators = {m.operator for m in mutants}
        self.assertGreaterEqual(len(mutants), 12)
        self.assertIn("compare_boundary", operators)
        self.assertIn("arithmetic_swap", operators)
        self.assertIn("boolean_op_swap", operators)
        self.assertIn("bool_literal_flip", operators)
        self.assertIn("return_none", operators)

    def test_fm05_live_mutation_kills_all_pricing_mutants(self) -> None:
        report = run_mutation_testing(EXAMPLE_SOURCE, EXAMPLE_TESTS)
        self.assertTrue(report.baseline_passed, msg=report.baseline_output)
        self.assertGreater(report.total_mutants, 10)
        self.assertEqual(report.survived, 0, msg=f"Survived mutants: {report.results}")
        self.assertEqual(report.kill_ratio, 1.0)

    def test_fm05_baseline_failure_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src = tmp_dir / "mod.py"
            tst = tmp_dir / "test_mod.py"
            src.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            tst.write_text(
                "import unittest\n"
                "from mod import add\n"
                "class T(unittest.TestCase):\n"
                "    def test_broken(self):\n"
                "        self.assertEqual(add(1, 1), 999)\n",
                encoding="utf-8",
            )
            report = run_mutation_testing(src, tst)
            self.assertFalse(report.baseline_passed)
            self.assertEqual(report.killed, 0)
            self.assertEqual(report.kill_ratio, 0.0)

    def test_fm05_meta_mutation_proof_detects_collapse(self) -> None:
        meta = run_meta_mutation_proof(EXAMPLE_SOURCE, EXAMPLE_TESTS)
        self.assertTrue(meta.proof_passed, msg=meta.summary)
        self.assertGreaterEqual(meta.strong_report.kill_ratio, 0.95)
        self.assertLessEqual(meta.weakened_report.kill_ratio, 0.15)
        self.assertGreaterEqual(meta.kill_ratio_drop, 0.80)
        self.assertEqual(meta.strong_ast_findings, 0)
        self.assertGreater(meta.weakened_ast_findings, 0)


class PIIOracleTests(unittest.TestCase):
    """Tests for Runtime Canary PII Oracle vs Regex benchmark (FM-06)."""

    def test_fm06_oracle_detects_all_six_transforms_for_all_canary_kinds(self) -> None:
        oracle = CanaryPIIOracle(seed=7)
        canaries = oracle.generate_canaries()
        self.assertEqual(len(canaries), 3)

        for canary in canaries:
            for transform in ALL_TRANSFORMS:
                encoded = encode_transform(canary.value, transform)
                stream = f"audit_event user=anon payload={encoded} end=1"
                hits = oracle.inspect(stream)
                self.assertTrue(
                    any(
                        h.canary_kind == canary.kind and h.transform == transform
                        for h in hits
                    ),
                    msg=f"Missed {canary.kind} under {transform}: hits={hits}",
                )

    def test_fm06_regex_vs_oracle_benchmark_proves_6_of_6_vs_1_of_6(self) -> None:
        bench = run_regex_vs_oracle_benchmark(seed=42)
        self.assertTrue(bench.benchmark_passed)
        self.assertEqual(bench.total_leak_cases, 6)
        self.assertEqual(bench.regex_detected_count, 1)
        self.assertEqual(bench.oracle_detected_count, 6)
        self.assertEqual(bench.oracle_false_positives, 0)
        self.assertEqual(bench.regex_false_positives, 0)


class CliTests(unittest.TestCase):
    """End-to-end CLI verification tests."""

    def test_cli_scan_and_pii_bench_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["scan", str(EXAMPLE_TESTS), "--json", "--fail-on-findings"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["passed"])
        self.assertEqual(data["total_findings"], 0)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["pii-bench", "--seed", "42", "--json"])
        self.assertEqual(rc2, 0)
        bench_data = json.loads(buf2.getvalue())
        self.assertEqual(bench_data["regex_detected"], 1)
        self.assertEqual(bench_data["oracle_detected"], 6)
        self.assertEqual(bench_data["oracle_false_positives"], 0)


if __name__ == "__main__":
    unittest.main()
