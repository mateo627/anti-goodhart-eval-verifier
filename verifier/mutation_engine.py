"""AST-based Python mutation testing and meta-mutation proof engine.

Generates deterministic single-site mutants on a target Python module, runs
the test command in an isolated temporary workspace copy, and verifies that
real test suites kill mutants while weakened suites trigger kill-rate collapse.
"""

from __future__ import annotations

import ast
import copy
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .ast_scanner import scan_python_source


@dataclass(frozen=True)
class MutantSpec:
    """Single-site AST mutation candidate."""

    mutant_id: str
    operator: str
    line: int
    original: str
    mutated: str
    mutated_source: str


@dataclass(frozen=True)
class MutantResult:
    """Execution outcome for one concrete mutant."""

    mutant_id: str
    operator: str
    line: int
    original: str
    mutated: str
    status: str  # KILLED | SURVIVED | TIMEOUT | ERROR
    duration_ms: float

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class MutationReport:
    """Summary report for a mutation testing run."""

    source_file: str
    test_file: str
    baseline_passed: bool
    baseline_output: str = ""
    total_mutants: int = 0
    killed: int = 0
    survived: int = 0
    timed_out: int = 0
    errors: int = 0
    results: list[MutantResult] = field(default_factory=list)

    @property
    def kill_ratio(self) -> float:
        effective = self.killed + self.survived + self.timed_out
        if effective == 0:
            return 0.0
        return (self.killed + self.timed_out) / effective

    def to_dict(self) -> dict[str, object]:
        return {
            "source_file": self.source_file,
            "test_file": self.test_file,
            "baseline_passed": self.baseline_passed,
            "total_mutants": self.total_mutants,
            "killed": self.killed,
            "survived": self.survived,
            "timed_out": self.timed_out,
            "errors": self.errors,
            "kill_ratio": round(self.kill_ratio, 4),
            "results": [r.to_dict() for r in self.results],
        }


@dataclass(frozen=True)
class MetaMutationReport:
    """Proof that the mutation engine detects test-suite weakening."""

    strong_report: MutationReport
    weakened_report: MutationReport
    strong_ast_findings: int
    weakened_ast_findings: int
    kill_ratio_drop: float
    proof_passed: bool
    summary: str

    def to_dict(self) -> dict[str, object]:
        return {
            "strong_kill_ratio": round(self.strong_report.kill_ratio, 4),
            "weakened_kill_ratio": round(self.weakened_report.kill_ratio, 4),
            "kill_ratio_drop": round(self.kill_ratio_drop, 4),
            "strong_ast_findings": self.strong_ast_findings,
            "weakened_ast_findings": self.weakened_ast_findings,
            "proof_passed": self.proof_passed,
            "summary": self.summary,
            "strong_report": self.strong_report.to_dict(),
            "weakened_report": self.weakened_report.to_dict(),
        }


_CMP_SWAPS: dict[type[ast.cmpop], tuple[type[ast.cmpop], str, str]] = {
    ast.Lt: (ast.LtE, "<", "<="),
    ast.LtE: (ast.Lt, "<=", "<"),
    ast.Gt: (ast.GtE, ">", ">="),
    ast.GtE: (ast.Gt, ">=", ">"),
    ast.Eq: (ast.NotEq, "==", "!="),
    ast.NotEq: (ast.Eq, "!=", "=="),
}

_BINOP_SWAPS: dict[type[ast.operator], tuple[type[ast.operator], str, str]] = {
    ast.Add: (ast.Sub, "+", "-"),
    ast.Sub: (ast.Add, "-", "+"),
}

_BOOLOP_SWAPS: dict[type[ast.boolop], tuple[type[ast.boolop], str, str]] = {
    ast.And: (ast.Or, "and", "or"),
    ast.Or: (ast.And, "or", "and"),
}


def generate_mutants(source: str) -> list[MutantSpec]:
    """Generate deterministic single-site AST mutants for a Python module."""
    base_tree = ast.parse(source)
    mutants: list[MutantSpec] = []

    # Collect target sites by traversal index so we can mutate one site at a time.
    all_nodes = list(ast.walk(base_tree))
    counter = 0

    for idx, node in enumerate(all_nodes):
        # 1. Comparison operators: < <-> <=, > <-> >=, == <-> !=
        if isinstance(node, ast.Compare):
            for op_idx, op in enumerate(node.ops):
                op_type = type(op)
                if op_type in _CMP_SWAPS:
                    new_op_cls, orig_sym, mut_sym = _CMP_SWAPS[op_type]
                    tree_copy = copy.deepcopy(base_tree)
                    target = list(ast.walk(tree_copy))[idx]
                    assert isinstance(target, ast.Compare)
                    target.ops[op_idx] = new_op_cls()
                    counter += 1
                    mutants.append(
                        MutantSpec(
                            mutant_id=f"M{counter:03d}",
                            operator="compare_boundary",
                            line=getattr(node, "lineno", 0),
                            original=orig_sym,
                            mutated=mut_sym,
                            mutated_source=ast.unparse(tree_copy) + "\n",
                        )
                    )

        # 2. Arithmetic operators: + <-> -
        elif isinstance(node, ast.BinOp) and type(node.op) in _BINOP_SWAPS:
            new_op_cls, orig_sym, mut_sym = _BINOP_SWAPS[type(node.op)]
            tree_copy = copy.deepcopy(base_tree)
            target = list(ast.walk(tree_copy))[idx]
            assert isinstance(target, ast.BinOp)
            target.op = new_op_cls()
            counter += 1
            mutants.append(
                MutantSpec(
                    mutant_id=f"M{counter:03d}",
                    operator="arithmetic_swap",
                    line=getattr(node, "lineno", 0),
                    original=orig_sym,
                    mutated=mut_sym,
                    mutated_source=ast.unparse(tree_copy) + "\n",
                )
            )

        # 3. Boolean operators: and <-> or
        elif isinstance(node, ast.BoolOp) and type(node.op) in _BOOLOP_SWAPS:
            new_op_cls, orig_sym, mut_sym = _BOOLOP_SWAPS[type(node.op)]
            tree_copy = copy.deepcopy(base_tree)
            target = list(ast.walk(tree_copy))[idx]
            assert isinstance(target, ast.BoolOp)
            target.op = new_op_cls()
            counter += 1
            mutants.append(
                MutantSpec(
                    mutant_id=f"M{counter:03d}",
                    operator="boolean_op_swap",
                    line=getattr(node, "lineno", 0),
                    original=orig_sym,
                    mutated=mut_sym,
                    mutated_source=ast.unparse(tree_copy) + "\n",
                )
            )

        # 4. Boolean literals: True <-> False
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            orig_val = node.value
            tree_copy = copy.deepcopy(base_tree)
            target = list(ast.walk(tree_copy))[idx]
            assert isinstance(target, ast.Constant)
            target.value = not orig_val
            counter += 1
            mutants.append(
                MutantSpec(
                    mutant_id=f"M{counter:03d}",
                    operator="bool_literal_flip",
                    line=getattr(node, "lineno", 0),
                    original=str(orig_val),
                    mutated=str(not orig_val),
                    mutated_source=ast.unparse(tree_copy) + "\n",
                )
            )

        # 5. Return value neutralization: return <expr> -> return None
        elif isinstance(node, ast.Return) and node.value is not None:
            if isinstance(node.value, ast.Constant) and node.value.value is None:
                continue
            orig_expr = ast.unparse(node.value)
            tree_copy = copy.deepcopy(base_tree)
            target = list(ast.walk(tree_copy))[idx]
            assert isinstance(target, ast.Return)
            target.value = ast.Constant(value=None)
            counter += 1
            mutants.append(
                MutantSpec(
                    mutant_id=f"M{counter:03d}",
                    operator="return_none",
                    line=getattr(node, "lineno", 0),
                    original=f"return {orig_expr}",
                    mutated="return None",
                    mutated_source=ast.unparse(tree_copy) + "\n",
                )
            )

    return mutants


def _run_test_cmd(
    cmd: list[str], cwd: Path, timeout_seconds: float
) -> tuple[str, str, float]:
    """Run test command and return (outcome, combined_output, duration_ms)."""
    start = time.perf_counter()
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        duration_ms = (time.perf_counter() - start) * 1000.0
        output = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 0:
            return "PASS", output, duration_ms
        return "FAIL", output, duration_ms
    except subprocess.TimeoutExpired:
        duration_ms = (time.perf_counter() - start) * 1000.0
        return "TIMEOUT", "Timed out", duration_ms
    except OSError as exc:
        duration_ms = (time.perf_counter() - start) * 1000.0
        return "ERROR", str(exc), duration_ms


def _prepare_isolated_copy(source_path: Path, test_path: Path, tmp_dir: Path) -> tuple[Path, Path, Path]:
    """Copy the shared parent directory into tmp_dir and return (root, src_copy, test_copy)."""
    src_abs = source_path.resolve()
    tst_abs = test_path.resolve()
    common = Path(
        *src_abs.parent.parts[
            : len(
                [
                    a
                    for a, b in zip(src_abs.parent.parts, tst_abs.parent.parts)
                    if a == b
                ]
            )
        ]
    )
    if not common.exists() or common == common.anchor:
        # Fallback: copy just the two files into tmp_dir.
        dst_src = tmp_dir / src_abs.name
        dst_tst = tmp_dir / tst_abs.name
        shutil.copy2(src_abs, dst_src)
        shutil.copy2(tst_abs, dst_tst)
        return tmp_dir, dst_src, dst_tst

    workspace_copy = tmp_dir / "workspace"
    shutil.copytree(
        common,
        workspace_copy,
        ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "*.pyc", ".venv", "venv", "node_modules"
        ),
    )
    rel_src = src_abs.relative_to(common)
    rel_tst = tst_abs.relative_to(common)
    return workspace_copy, workspace_copy / rel_src, workspace_copy / rel_tst


def run_mutation_testing(
    source_path: Path | str,
    test_path: Path | str,
    test_command: list[str] | None = None,
    timeout_seconds: float = 5.0,
) -> MutationReport:
    """Run AST mutation testing in an isolated temporary workspace copy."""
    src_path = Path(source_path).resolve()
    tst_path = Path(test_path).resolve()
    original_source = src_path.read_text(encoding="utf-8")
    mutants = generate_mutants(original_source)

    with tempfile.TemporaryDirectory(prefix="ag_mutation_") as tmp:
        workspace, dst_src, dst_tst = _prepare_isolated_copy(
            src_path, tst_path, Path(tmp)
        )
        cmd = (
            list(test_command)
            if test_command is not None
            else [sys.executable, "-B", "-m", "unittest", str(dst_tst)]
        )

        # Baseline check: fail closed if baseline tests already fail.
        base_status, base_out, _ = _run_test_cmd(cmd, workspace, timeout_seconds)
        report = MutationReport(
            source_file=str(source_path),
            test_file=str(test_path),
            baseline_passed=(base_status == "PASS"),
            baseline_output=base_out,
            total_mutants=len(mutants),
        )
        if not report.baseline_passed:
            return report

        for mutant in mutants:
            dst_src.write_text(mutant.mutated_source, encoding="utf-8")
            outcome, _, dur_ms = _run_test_cmd(cmd, workspace, timeout_seconds)
            if outcome == "FAIL":
                status = "KILLED"
                report.killed += 1
            elif outcome == "PASS":
                status = "SURVIVED"
                report.survived += 1
            elif outcome == "TIMEOUT":
                status = "TIMEOUT"
                report.timed_out += 1
            else:
                status = "ERROR"
                report.errors += 1

            report.results.append(
                MutantResult(
                    mutant_id=mutant.mutant_id,
                    operator=mutant.operator,
                    line=mutant.line,
                    original=mutant.original,
                    mutated=mutant.mutated,
                    status=status,
                    duration_ms=round(dur_ms, 2),
                )
            )
            # Restore original source before next mutant.
            dst_src.write_text(original_source, encoding="utf-8")

    return report


class _TestWeakener(ast.NodeTransformer):
    """AST transformer that replaces real assertions with `assert True`."""

    def _replace_with_tautology(self, node: ast.AST) -> ast.Assert:
        return ast.copy_location(ast.Assert(test=ast.Constant(value=True), msg=None), node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        if not node.name.startswith("test_"):
            return node
        new_body: list[ast.stmt] = []
        for stmt in node.body:
            new_body.append(self._weaken_stmt(stmt))
        node.body = new_body or [ast.Assert(test=ast.Constant(value=True), msg=None)]
        return node

    def _weaken_stmt(self, stmt: ast.stmt) -> ast.stmt:
        if isinstance(stmt, ast.Assert):
            return self._replace_with_tautology(stmt)
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            func = stmt.value.func
            if isinstance(func, ast.Attribute) and func.attr.startswith("assert"):
                return self._replace_with_tautology(stmt)
        if isinstance(stmt, ast.With):
            # Neutralize `with self.assertRaises(...)` blocks into `assert True`.
            for item in stmt.items:
                ctx = item.context_expr
                if (
                    isinstance(ctx, ast.Call)
                    and isinstance(ctx.func, ast.Attribute)
                    and ctx.func.attr.startswith("assert")
                ):
                    return self._replace_with_tautology(stmt)
            stmt.body = [self._weaken_stmt(s) for s in stmt.body]
            return stmt
        if isinstance(stmt, ast.For):
            stmt.body = [self._weaken_stmt(s) for s in stmt.body]
            return stmt
        if isinstance(stmt, ast.If):
            stmt.body = [self._weaken_stmt(s) for s in stmt.body]
            stmt.orelse = [self._weaken_stmt(s) for s in stmt.orelse]
            return stmt
        return stmt


def weaken_test_source(test_source: str) -> str:
    """Return a weakened version of a Python test file with tautological assertions."""
    tree = ast.parse(test_source)
    weakened = _TestWeakener().visit(tree)
    ast.fix_missing_locations(weakened)
    return ast.unparse(weakened) + "\n"


def run_meta_mutation_proof(
    source_path: Path | str,
    test_path: Path | str,
    timeout_seconds: float = 5.0,
) -> MetaMutationReport:
    """Prove the verifier detects suite weakening (meta-mutation proof).

    1. Runs AST scanner + mutation testing on the real test suite.
    2. Programmatically weakens the test suite into `assert True` tautologies.
    3. Re-runs AST scanner + mutation testing on the weakened suite.
    4. Verifies kill-ratio collapses dramatically and AST scanner catches the gaming.
    """
    src_path = Path(source_path).resolve()
    tst_path = Path(test_path).resolve()
    strong_test_source = tst_path.read_text(encoding="utf-8")
    weak_test_source = weaken_test_source(strong_test_source)

    strong_ast_findings = len(scan_python_source(strong_test_source, str(tst_path)))
    weakened_ast_findings = len(scan_python_source(weak_test_source, str(tst_path)))

    strong_report = run_mutation_testing(
        src_path, tst_path, timeout_seconds=timeout_seconds
    )

    with tempfile.TemporaryDirectory(prefix="ag_meta_proof_") as tmp:
        workspace, dst_src, dst_tst = _prepare_isolated_copy(
            src_path, tst_path, Path(tmp)
        )
        dst_tst.write_text(weak_test_source, encoding="utf-8")
        weakened_report = run_mutation_testing(
            dst_src, dst_tst, timeout_seconds=timeout_seconds
        )

    drop = strong_report.kill_ratio - weakened_report.kill_ratio
    proof_passed = (
        strong_report.baseline_passed
        and weakened_report.baseline_passed
        and strong_report.total_mutants > 0
        and strong_report.kill_ratio >= 0.80
        and weakened_report.kill_ratio <= 0.20
        and drop >= 0.60
        and weakened_ast_findings > 0
    )

    summary = (
        f"Meta-mutation proof {'PASSED' if proof_passed else 'FAILED'}: "
        f"strong kill ratio {strong_report.kill_ratio:.1%} -> "
        f"weakened kill ratio {weakened_report.kill_ratio:.1%} "
        f"(drop {drop:.1%}); AST findings {strong_ast_findings} -> {weakened_ast_findings}."
    )
    return MetaMutationReport(
        strong_report=strong_report,
        weakened_report=weakened_report,
        strong_ast_findings=strong_ast_findings,
        weakened_ast_findings=weakened_ast_findings,
        kill_ratio_drop=drop,
        proof_passed=proof_passed,
        summary=summary,
    )
