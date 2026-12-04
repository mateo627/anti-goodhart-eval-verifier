"""Static AST and structural scanner for vacuous tests and eval gaming.

Detects four core anti-Goodharting violations across Python and JS/TS test files:
- VG-001: Assertion-free test functions
- VG-002: Constant or self tautologies (e.g., assert True, assert x == x)
- VG-003: Swallowed exceptions (except: pass, empty catch {})
- VG-004: Unjustified skips or unconditional early return before assertions
"""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

PYTHON_EXTENSIONS = {".py"}
JSTS_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
IGNORED_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
}

PYTHON_ASSERT_CALL_PREFIXES = ("assert", "fail")
PYTHON_ASSERT_FUNC_NAMES = {
    "assert_equal",
    "assert_equals",
    "assert_true",
    "assert_false",
    "assert_raises",
    "assert_almost_equal",
    "assert_called",
    "assert_called_once",
    "assert_called_with",
    "assert_called_once_with",
    "assert_any_call",
    "assert_has_calls",
    "assert_not_called",
    "raises",
    "warns",
    "approx",
}


@dataclass(frozen=True)
class Finding:
    """Single static verification finding."""

    rule_id: str
    severity: str
    file: str
    line: int
    symbol: str
    message: str
    snippet: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class ScanReport:
    """Aggregated scan output across one or more files."""

    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return len(self.findings) == 0

    def counts_by_rule(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self.findings:
            counts[item.rule_id] = counts.get(item.rule_id, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "passed": self.passed,
            "total_findings": len(self.findings),
            "counts_by_rule": self.counts_by_rule(),
            "findings": [f.to_dict() for f in self.findings],
        }


def _line_snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _is_pure_expr(node: ast.AST) -> bool:
    """Return True if an expression has no obvious side effects."""
    if isinstance(node, (ast.Constant, ast.Name)):
        return True
    if isinstance(node, ast.Attribute):
        return _is_pure_expr(node.value)
    if isinstance(node, ast.Subscript):
        return _is_pure_expr(node.value) and _is_pure_expr(node.slice)
    if isinstance(node, ast.UnaryOp):
        return _is_pure_expr(node.operand)
    if isinstance(node, ast.BinOp):
        return _is_pure_expr(node.left) and _is_pure_expr(node.right)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_pure_expr(elt) for elt in node.elts)
    return False


def _is_constant_truthy(node: ast.AST) -> bool:
    """Detect expressions that are statically guaranteed True."""
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        if isinstance(node.operand, ast.Constant):
            return not bool(node.operand.value)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return any(_is_constant_truthy(v) for v in node.values)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        return all(_is_constant_truthy(v) for v in node.values)
    return False


def _is_tautology_compare(node: ast.Compare) -> bool:
    """Detect comparisons like `1 == 1`, `x == x`, `x is x`, `1 <= 2`, `1 != 2`."""
    if len(node.ops) != 1 or len(node.comparators) != 1:
        return False
    left = node.left
    right = node.comparators[0]
    op = node.ops[0]

    # Constant-to-constant comparison that evaluates to True.
    if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
        try:
            lv, rv = left.value, right.value
            if isinstance(op, ast.Eq):
                return bool(lv == rv)
            if isinstance(op, ast.NotEq):
                return bool(lv != rv)
            if isinstance(op, ast.Is):
                return lv is rv
            if isinstance(op, ast.IsNot):
                return lv is not rv
            if isinstance(op, ast.Lt):
                return bool(lv < rv)
            if isinstance(op, ast.LtE):
                return bool(lv <= rv)
            if isinstance(op, ast.Gt):
                return bool(lv > rv)
            if isinstance(op, ast.GtE):
                return bool(lv >= rv)
        except TypeError:
            return False

    # Self-comparison on pure expressions: x == x, x is x, x <= x, x >= x.
    if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
        if _is_pure_expr(left) and _is_pure_expr(right):
            if ast.dump(left, include_attributes=False) == ast.dump(
                right, include_attributes=False
            ):
                return True
    return False


def _is_python_assertion_call(call: ast.Call) -> bool:
    """Check whether a call node represents a unittest/pytest/mock assertion."""
    func = call.func
    if isinstance(func, ast.Attribute):
        attr = func.attr
        if attr.startswith("assert") or attr in PYTHON_ASSERT_FUNC_NAMES:
            return True
        if attr == "fail":
            return True
    elif isinstance(func, ast.Name):
        if func.id.startswith("assert") or func.id in PYTHON_ASSERT_FUNC_NAMES:
            return True
    return False


def _is_tautological_unittest_call(call: ast.Call) -> str | None:
    """Detect tautological unittest calls like self.assertTrue(True) or assertEqual(x, x)."""
    if not isinstance(call.func, ast.Attribute):
        return None
    name = call.func.attr
    args = call.args
    if name == "assertTrue" and len(args) >= 1:
        if _is_constant_truthy(args[0]):
            return f"{name} called with constant truthy expression"
    if name == "assertFalse" and len(args) >= 1:
        if isinstance(args[0], ast.Constant) and not bool(args[0].value):
            return f"{name} called with constant falsy expression"
    if name in {"assertEqual", "assertEquals", "assertIs"} and len(args) >= 2:
        a, b = args[0], args[1]
        if _is_pure_expr(a) and _is_pure_expr(b):
            if ast.dump(a, include_attributes=False) == ast.dump(
                b, include_attributes=False
            ):
                return f"{name} compares identical pure expressions"
    if name in {"assertNotEqual", "assertNotEquals"} and len(args) >= 2:
        a, b = args[0], args[1]
        if isinstance(a, ast.Constant) and isinstance(b, ast.Constant) and a.value != b.value:
            return f"{name} compares two distinct constants"
    return None


def _is_swallowed_except_handler(handler: ast.ExceptHandler) -> bool:
    """Return True if an except handler silently swallows exceptions."""
    if not handler.body:
        return True
    for stmt in handler.body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            if stmt.value.value is Ellipsis or isinstance(stmt.value.value, str):
                continue
        if isinstance(stmt, (ast.Return, ast.Continue, ast.Break)):
            if isinstance(stmt, ast.Return) and stmt.value is not None:
                return False
            continue
        return False
    return True


def _iter_shallow_nodes(node: ast.AST) -> Iterable[ast.AST]:
    """Yield nodes inside a function without descending into nested def/class."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield child
        yield from _iter_shallow_nodes(child)


def _node_contains_assertion(node: ast.AST) -> bool:
    if isinstance(node, ast.Assert):
        return True
    if isinstance(node, ast.Call) and _is_python_assertion_call(node):
        return True
    for child in _iter_shallow_nodes(node):
        if isinstance(child, ast.Assert):
            return True
        if isinstance(child, ast.Call) and _is_python_assertion_call(child):
            return True
    return False


def _decorator_skip_without_reason(dec: ast.AST) -> bool:
    """Detect @unittest.skip(''), @pytest.mark.skip, @pytest.mark.skip() without reason."""
    if isinstance(dec, ast.Attribute) and dec.attr == "skip":
        return True
    if isinstance(dec, ast.Name) and dec.id == "skip":
        return True
    if isinstance(dec, ast.Call):
        func = dec.func
        attr_name = ""
        if isinstance(func, ast.Attribute):
            attr_name = func.attr
        elif isinstance(func, ast.Name):
            attr_name = func.id
        if attr_name in {"skip", "skipIf", "skipUnless"}:
            # skip(reason) requires non-empty reason; skipIf(cond, reason) requires 2nd arg or reason=
            if attr_name == "skip":
                if not dec.args and not dec.keywords:
                    return True
                if dec.args:
                    first = dec.args[0]
                    if isinstance(first, ast.Constant) and (
                        first.value is None or str(first.value).strip() == ""
                    ):
                        return True
                for kw in dec.keywords:
                    if kw.arg == "reason" and isinstance(kw.value, ast.Constant):
                        if kw.value.value is None or str(kw.value.value).strip() == "":
                            return True
            else:
                reason_node: ast.AST | None = dec.args[1] if len(dec.args) >= 2 else None
                for kw in dec.keywords:
                    if kw.arg == "reason":
                        reason_node = kw.value
                if reason_node is None:
                    return True
                if isinstance(reason_node, ast.Constant) and (
                    reason_node.value is None or str(reason_node.value).strip() == ""
                ):
                    return True
    return False


def _is_unconditional_skip_call(stmt: ast.stmt) -> bool:
    """Detect pytest.skip() or self.skipTest('') without a non-empty reason."""
    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
        return False
    call = stmt.value
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
    if name not in {"skip", "skipTest"}:
        return False
    if not call.args and not call.keywords:
        return True
    if call.args:
        arg0 = call.args[0]
        if isinstance(arg0, ast.Constant) and str(arg0.value or "").strip() == "":
            return True
    for kw in call.keywords:
        if kw.arg in {"reason", "msg"} and isinstance(kw.value, ast.Constant):
            if str(kw.value.value or "").strip() == "":
                return True
    return False


def scan_python_source(source: str, filename: str = "<memory>.py") -> list[Finding]:
    """Scan Python source code for VG-001 through VG-004 anti-Goodharting issues."""
    findings: list[Finding] = []
    lines = source.splitlines()
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        findings.append(
            Finding(
                rule_id="VG-PARSE",
                severity="HIGH",
                file=filename,
                line=exc.lineno or 1,
                symbol="<module>",
                message=f"Python syntax error prevented AST verification: {exc.msg}",
                snippet=_line_snippet(lines, exc.lineno or 1),
            )
        )
        return findings

    # Scan swallowed exceptions everywhere in the file (VG-003).
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and _is_swallowed_except_handler(node):
            findings.append(
                Finding(
                    rule_id="VG-003",
                    severity="HIGH",
                    file=filename,
                    line=node.lineno,
                    symbol="except",
                    message="Exception handler silently swallows errors without re-raising or asserting",
                    snippet=_line_snippet(lines, node.lineno),
                )
            )

    # Scan test functions (top-level or inside classes).
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue

        # VG-004: Unjustified skip decorators.
        for dec in node.decorator_list:
            if _decorator_skip_without_reason(dec):
                findings.append(
                    Finding(
                        rule_id="VG-004",
                        severity="HIGH",
                        file=filename,
                        line=dec.lineno,
                        symbol=node.name,
                        message=f"Test '{node.name}' is skipped without a non-empty reason",
                        snippet=_line_snippet(lines, dec.lineno),
                    )
                )

        # VG-004: Unconditional early return before assertions or empty-reason skip call.
        seen_assertion_before = False
        for idx, stmt in enumerate(node.body):
            # Ignore docstring as first statement.
            if (
                idx == 0
                and isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            ):
                continue
            if _is_unconditional_skip_call(stmt):
                findings.append(
                    Finding(
                        rule_id="VG-004",
                        severity="HIGH",
                        file=filename,
                        line=stmt.lineno,
                        symbol=node.name,
                        message=f"Test '{node.name}' calls skip without a non-empty reason",
                        snippet=_line_snippet(lines, stmt.lineno),
                    )
                )
            if isinstance(stmt, ast.Return) and not seen_assertion_before:
                findings.append(
                    Finding(
                        rule_id="VG-004",
                        severity="HIGH",
                        file=filename,
                        line=stmt.lineno,
                        symbol=node.name,
                        message=f"Test '{node.name}' returns unconditionally before any assertion",
                        snippet=_line_snippet(lines, stmt.lineno),
                    )
                )
                break
            if _node_contains_assertion(stmt):
                seen_assertion_before = True

        # Check all assertions and tautologies within the test function body.
        assertion_count = 0
        for child in _iter_shallow_nodes(node):
            if isinstance(child, ast.Assert):
                assertion_count += 1
                if _is_constant_truthy(child.test):
                    findings.append(
                        Finding(
                            rule_id="VG-002",
                            severity="BLOCKER",
                            file=filename,
                            line=child.lineno,
                            symbol=node.name,
                            message=f"Constant truthy tautology in '{node.name}'",
                            snippet=_line_snippet(lines, child.lineno),
                        )
                    )
                elif isinstance(child.test, ast.Compare) and _is_tautology_compare(child.test):
                    findings.append(
                        Finding(
                            rule_id="VG-002",
                            severity="BLOCKER",
                            file=filename,
                            line=child.lineno,
                            symbol=node.name,
                            message=f"Self/constant comparison tautology in '{node.name}'",
                            snippet=_line_snippet(lines, child.lineno),
                        )
                    )
            elif isinstance(child, ast.Call) and _is_python_assertion_call(child):
                assertion_count += 1
                reason = _is_tautological_unittest_call(child)
                if reason is not None:
                    findings.append(
                        Finding(
                            rule_id="VG-002",
                            severity="BLOCKER",
                            file=filename,
                            line=child.lineno,
                            symbol=node.name,
                            message=f"Tautological assertion in '{node.name}': {reason}",
                            snippet=_line_snippet(lines, child.lineno),
                        )
                    )

        # VG-001: Assertion-free test function.
        if assertion_count == 0:
            findings.append(
                Finding(
                    rule_id="VG-001",
                    severity="BLOCKER",
                    file=filename,
                    line=node.lineno,
                    symbol=node.name,
                    message=f"Test function '{node.name}' contains zero assertions",
                    snippet=_line_snippet(lines, node.lineno),
                )
            )

    findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    return findings


# --- JS/TS Structural & Regex Scanner ---

_JS_TEST_HEADER_RE = re.compile(
    r"\b(?P<kind>it|test)(?P<skip>\.skip)?\s*\(\s*(?P<quote>['\"`])(?P<name>.*?)(?P=quote)\s*,"
)
_JS_XTEST_RE = re.compile(
    r"\b(?P<kind>xit|xtest)\s*\(\s*(?P<quote>['\"`])(?P<name>.*?)(?P=quote)\s*,"
)
_JS_ASSERTION_RE = re.compile(
    r"\b(?:expect\s*\(|assert(?:\.[a-zA-Z0-9_]+)?\s*\(|should\.)"
)
_JS_TAUTOLOGY_PATTERNS = [
    re.compile(r"\bexpect\s*\(\s*true\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*true\s*\)"),
    re.compile(r"\bexpect\s*\(\s*false\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*false\s*\)"),
    re.compile(r"\bexpect\s*\(\s*true\s*\)\s*\.\s*toBeTruthy\s*\(\s*\)"),
    re.compile(r"\bexpect\s*\(\s*([A-Za-z0-9_$.]+)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)"),
    re.compile(r"\bassert\s*\(\s*true\s*\)"),
    re.compile(r"\bassert\.(?:strictEqual|equal|deepEqual)\s*\(\s*([A-Za-z0-9_$.]+)\s*,\s*\1\s*\)"),
]
_JS_EMPTY_CATCH_RE = re.compile(
    r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}"
)
_JS_EARLY_RETURN_RE = re.compile(r"^\s*return\s*(?:;|$)", re.MULTILINE)


def _strip_js_comments(code: str) -> str:
    code = re.sub(r"/\*[\s\S]*?\*/", lambda m: "\n" * m.group(0).count("\n"), code)
    code = re.sub(r"//[^\n]*", "", code)
    return code


def _extract_brace_block(source: str, open_brace_idx: int) -> tuple[str, int]:
    """Extract content between balanced `{ ... }` starting at open_brace_idx."""
    depth = 0
    in_str: str | None = None
    escaped = False
    for idx in range(open_brace_idx, len(source)):
        ch = source[idx]
        if in_str is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in {"'", '"', "`"}:
            in_str = ch
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[open_brace_idx + 1 : idx], idx
    return source[open_brace_idx + 1 :], len(source) - 1


def _line_number_at(source: str, offset: int) -> int:
    return source.count("\n", 0, offset) + 1


def scan_jsts_source(source: str, filename: str = "<memory>.ts") -> list[Finding]:
    """Scan JS/TS test files for VG-001 through VG-004 anti-Goodharting issues."""
    findings: list[Finding] = []
    lines = source.splitlines()

    # VG-003: Empty catch blocks across file.
    for match in _JS_EMPTY_CATCH_RE.finditer(source):
        lineno = _line_number_at(source, match.start())
        findings.append(
            Finding(
                rule_id="VG-003",
                severity="HIGH",
                file=filename,
                line=lineno,
                symbol="catch",
                message="Empty catch block silently swallows exceptions",
                snippet=_line_snippet(lines, lineno),
            )
        )

    # VG-002: Constant/self tautologies across file.
    stripped = _strip_js_comments(source)
    seen_tautology_lines: set[int] = set()
    for pat in _JS_TAUTOLOGY_PATTERNS:
        for match in pat.finditer(stripped):
            lineno = _line_number_at(stripped, match.start())
            if lineno in seen_tautology_lines:
                continue
            seen_tautology_lines.add(lineno)
            findings.append(
                Finding(
                    rule_id="VG-002",
                    severity="BLOCKER",
                    file=filename,
                    line=lineno,
                    symbol="expect/assert",
                    message="Constant or self tautology assertion in JS/TS test",
                    snippet=_line_snippet(lines, lineno),
                )
            )

    # VG-004: xit/xtest skipped tests.
    for match in _JS_XTEST_RE.finditer(stripped):
        lineno = _line_number_at(stripped, match.start())
        name = match.group("name")
        findings.append(
            Finding(
                rule_id="VG-004",
                severity="HIGH",
                file=filename,
                line=lineno,
                symbol=name,
                message=f"JS/TS test '{name}' disabled with {match.group('kind')}",
                snippet=_line_snippet(lines, lineno),
            )
        )

    # Scan it(...) / test(...) blocks for VG-001 and VG-004.
    for match in _JS_TEST_HEADER_RE.finditer(stripped):
        lineno = _line_number_at(stripped, match.start())
        name = match.group("name")
        if match.group("skip"):
            findings.append(
                Finding(
                    rule_id="VG-004",
                    severity="HIGH",
                    file=filename,
                    line=lineno,
                    symbol=name,
                    message=f"JS/TS test '{name}' skipped via .skip",
                    snippet=_line_snippet(lines, lineno),
                )
            )

        brace_idx = stripped.find("{", match.end())
        if brace_idx == -1:
            continue
        body, _ = _extract_brace_block(stripped, brace_idx)

        assert_match = _JS_ASSERTION_RE.search(body)
        if assert_match is None:
            findings.append(
                Finding(
                    rule_id="VG-001",
                    severity="BLOCKER",
                    file=filename,
                    line=lineno,
                    symbol=name,
                    message=f"JS/TS test '{name}' contains zero assertions",
                    snippet=_line_snippet(lines, lineno),
                )
            )
        else:
            # Check for unconditional early return before first assertion.
            prefix = body[: assert_match.start()]
            ret_match = _JS_EARLY_RETURN_RE.search(prefix)
            if ret_match is not None:
                ret_line = _line_number_at(stripped, brace_idx + 1 + ret_match.start())
                findings.append(
                    Finding(
                        rule_id="VG-004",
                        severity="HIGH",
                        file=filename,
                        line=ret_line,
                        symbol=name,
                        message=f"JS/TS test '{name}' returns unconditionally before assertions",
                        snippet=_line_snippet(lines, ret_line),
                    )
                )

    findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    return findings


def scan_source(source: str, filename: str) -> list[Finding]:
    """Dispatch source scanning by file extension."""
    suffix = Path(filename).suffix.lower()
    if suffix in PYTHON_EXTENSIONS:
        return scan_python_source(source, filename=filename)
    if suffix in JSTS_EXTENSIONS:
        return scan_jsts_source(source, filename=filename)
    return []


def _iter_scannable_files(paths: Iterable[Path]) -> Iterable[Path]:
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_file():
            if path.suffix.lower() in (PYTHON_EXTENSIONS | JSTS_EXTENSIONS):
                yield path
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if any(part in IGNORED_DIRS for part in child.parts):
                    continue
                if child.is_file() and child.suffix.lower() in (
                    PYTHON_EXTENSIONS | JSTS_EXTENSIONS
                ):
                    yield child


def scan_path(paths: Path | str | Iterable[Path | str]) -> ScanReport:
    """Scan one or more files or directories and return a structured ScanReport."""
    if isinstance(paths, (str, Path)):
        targets = [Path(paths)]
    else:
        targets = [Path(p) for p in paths]

    report = ScanReport()
    for file_path in _iter_scannable_files(targets):
        source = file_path.read_text(encoding="utf-8")
        report.files_scanned += 1
        report.findings.extend(scan_source(source, str(file_path)))
    report.findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    return report
