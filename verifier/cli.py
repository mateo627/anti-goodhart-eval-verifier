"""Command-line interface for the Anti-Goodharting Eval & Verification Engine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .ast_scanner import scan_path
from .mutation_engine import run_meta_mutation_proof, run_mutation_testing
from .pii_oracle import run_regex_vs_oracle_benchmark


def _cmd_scan(args: argparse.Namespace) -> int:
    report = scan_path(args.paths)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(
            f"Scanned {report.files_scanned} file(s): "
            f"{len(report.findings)} finding(s)"
        )
        for f in report.findings:
            print(
                f"  [{f.rule_id}] ({f.severity}) {f.file}:{f.line} "
                f"in {f.symbol} - {f.message}"
            )
    if args.fail_on_findings and not report.passed:
        return 1
    return 0


def _cmd_mutate(args: argparse.Namespace) -> int:
    test_cmd = args.test_cmd.split() if args.test_cmd else None
    report = run_mutation_testing(
        source_path=Path(args.source),
        test_path=Path(args.tests),
        test_command=test_cmd,
        timeout_seconds=args.timeout,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Source: {report.source_file}")
        print(f"Tests:  {report.test_file}")
        print(f"Baseline passed: {report.baseline_passed}")
        print(
            f"Mutants: total={report.total_mutants} killed={report.killed} "
            f"survived={report.survived} timeout={report.timed_out} "
            f"kill_ratio={report.kill_ratio:.1%}"
        )
        for item in report.results:
            if item.status == "SURVIVED":
                print(
                    f"  [SURVIVED] {item.mutant_id} line {item.line} "
                    f"({item.operator}: {item.original} -> {item.mutated})"
                )
    if not report.baseline_passed or report.kill_ratio < args.min_kill_ratio:
        return 1
    return 0


def _cmd_meta_proof(args: argparse.Namespace) -> int:
    report = run_meta_mutation_proof(
        source_path=Path(args.source),
        test_path=Path(args.tests),
        timeout_seconds=args.timeout,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.summary)
        print(
            f"  Strong suite:   killed={report.strong_report.killed}/"
            f"{report.strong_report.total_mutants} "
            f"({report.strong_report.kill_ratio:.1%}), "
            f"AST findings={report.strong_ast_findings}"
        )
        print(
            f"  Weakened suite: killed={report.weakened_report.killed}/"
            f"{report.weakened_report.total_mutants} "
            f"({report.weakened_report.kill_ratio:.1%}), "
            f"AST findings={report.weakened_ast_findings}"
        )
    return 0 if report.proof_passed else 1


def _cmd_pii_bench(args: argparse.Namespace) -> int:
    bench = run_regex_vs_oracle_benchmark(seed=args.seed)
    if args.json:
        print(json.dumps(bench.to_dict(), indent=2))
    else:
        print("Runtime Canary PII Oracle vs Static Regex Benchmark")
        print(
            f"{'Transform':<18} {'Regex':<10} {'Oracle':<10} {'Payload Preview'}"
        )
        print("-" * 72)
        for case in bench.cases:
            rx = "CAUGHT" if case.regex_detected else "MISSED"
            oc = "CAUGHT" if case.oracle_detected else "MISSED"
            print(f"{case.transform:<18} {rx:<10} {oc:<10} {case.payload_preview}")
        print("-" * 72)
        print(
            f"Regex detected:  {bench.regex_detected_count}/{bench.total_leak_cases} "
            f"(false positives: {bench.regex_false_positives}/{bench.clean_samples_tested})"
        )
        print(
            f"Oracle detected: {bench.oracle_detected_count}/{bench.total_leak_cases} "
            f"(false positives: {bench.oracle_false_positives}/{bench.clean_samples_tested})"
        )
    return 0 if bench.benchmark_passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m verifier",
        description="Anti-Goodharting Eval & Verification Engine",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan Python/JS/TS tests for vacuous assertions")
    p_scan.add_argument("paths", nargs="+", help="Files or directories to scan")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scan.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 if any finding is detected",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_mut = sub.add_parser("mutate", help="Run AST mutation testing on a Python module")
    p_mut.add_argument("--source", required=True, help="Target Python module path")
    p_mut.add_argument("--tests", required=True, help="Test module path")
    p_mut.add_argument("--test-cmd", default=None, help="Custom test command string")
    p_mut.add_argument("--timeout", type=float, default=5.0, help="Per-mutant timeout (s)")
    p_mut.add_argument(
        "--min-kill-ratio",
        type=float,
        default=0.80,
        help="Minimum kill ratio required for exit 0",
    )
    p_mut.add_argument("--json", action="store_true", help="Emit JSON output")
    p_mut.set_defaults(func=_cmd_mutate)

    p_meta = sub.add_parser(
        "meta-proof",
        help="Prove mutation engine catches weakened suites via meta-mutation",
    )
    p_meta.add_argument("--source", required=True, help="Target Python module path")
    p_meta.add_argument("--tests", required=True, help="Strong test module path")
    p_meta.add_argument("--timeout", type=float, default=5.0, help="Per-mutant timeout (s)")
    p_meta.add_argument("--json", action="store_true", help="Emit JSON output")
    p_meta.set_defaults(func=_cmd_meta_proof)

    p_pii = sub.add_parser(
        "pii-bench",
        help="Run Runtime Canary PII Oracle vs Static Regex benchmark",
    )
    p_pii.add_argument("--seed", type=int, default=42, help="Deterministic canary seed")
    p_pii.add_argument("--json", action="store_true", help="Emit JSON output")
    p_pii.set_defaults(func=_cmd_pii_bench)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
