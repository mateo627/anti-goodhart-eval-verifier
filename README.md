# anti-goodhart-eval-verifier

Zero-dependency Python 3.11+ Anti-Goodharting Eval & Verification Engine.

When autonomous coding agents optimize for "tests pass", Goodhart's Law turns
weak evaluation harnesses into green-looking illusions: assertion-free tests,
`assert True` tautologies, swallowed exceptions, and regex-only PII checks that
miss trivial Base64 or hex encoding.

This repository provides a deterministic, stdlib-only verification engine that
catches eval gaming statically, proves test strength dynamically via AST
mutation and meta-mutation testing, and proves PII containment using a runtime
canary oracle.

## Architecture

```text
                       +--------------------------------------+
                       |   anti-goodhart-eval-verifier CLI    |
                       |        (python -m verifier)          |
                       +------------------+-------------------+
                                          |
          +-------------------------------+-------------------------------+
          |                               |                               |
          v                               v                               v
+-------------------+         +-----------------------+        +--------------------+
|   AST Scanner     |         |   Mutation Engine     |        | Runtime PII Oracle |
| (ast_scanner.py)  |         | (mutation_engine.py)  |        |  (pii_oracle.py)   |
+-------------------+         +-----------------------+        +--------------------+
| Python ast +      |         | Single-site AST ops:  |        | Synthetic non-real |
| JS/TS structural  |         | < <-> <=, > <-> >=,   |        | SSN / email / key  |
| rules:            |         | == <-> !=, + <-> -,   |        | checked across 6   |
|  VG-001 no assert |         | and <-> or, bool flip,|        | transforms:        |
|  VG-002 tautology |         | return None           |        |  raw, base64, hex, |
|  VG-003 swallow   |         | + Meta-Mutation Proof |        |  url, rev, split   |
|  VG-004 bad skip  |         |   (weakens suite to   |        | + Regex vs Oracle  |
|                   |         |    verify drop)       |        |   benchmark        |
+-------------------+         +-----------------------+        +--------------------+
```

## Features

- **Zero external dependencies**: Pure Python 3.11+ standard library only.
- **Static Anti-Goodharting Scanner (`verifier/ast_scanner.py`)**:
  - `VG-001`: Assertion-free test functions (`def test_*` in Python, `test()`/`it()` in JS/TS).
  - `VG-002`: Constant and self-comparison tautologies (`assert True`, `assert 1 == 1`, `assert x == x`, `expect(true).toBe(true)`).
  - `VG-003`: Swallowed exceptions (`except: pass`, `except Exception: pass`, empty `catch {}`).
  - `VG-004`: Skipped tests without a reason or unconditional `return` before assertions.
- **AST Mutation & Meta-Mutation Engine (`verifier/mutation_engine.py`)**:
  - Mutates comparison boundaries, arithmetic, boolean operators, boolean literals, and return values inside an isolated temporary copy with `PYTHONDONTWRITEBYTECODE=1`.
  - Fails closed if baseline tests fail.
  - `run_meta_mutation_proof()` weakens a real test suite into `assert True` tautologies and proves the engine detects the kill-ratio collapse.
- **Runtime Canary PII Oracle (`verifier/pii_oracle.py`)**:
  - Generates synthetic non-routable canaries (invalid-area SSN, `.example` email, synthetic API key).
  - Detects leaks across 6 transforms (`raw`, `base64`, `hex`, `url_encoded`, `reversed`, `split_delimiter`) with zero false positives on clean controls.

## Quickstart

Requires Python 3.11+ and zero `pip install` steps.

```bash
# 1. Run the full unit test suite
python -m unittest discover -s tests -v

# 2. Scan test suites for vacuous tests and eval gaming
python -m verifier scan tests examples/test_pricing.py --fail-on-findings

# 3. Run AST mutation testing on the example module
python -m verifier mutate --source examples/pricing.py --tests examples/test_pricing.py

# 4. Run the meta-mutation collapse proof
python -m verifier meta-proof --source examples/pricing.py --tests examples/test_pricing.py

# 5. Run the Runtime Canary PII Oracle vs Static Regex benchmark
python -m verifier pii-bench --seed 42
```

## Verified CLI Output

### 1. Static AST Scan

```text
$ python -m verifier scan tests examples/test_pricing.py --fail-on-findings
Scanned 2 file(s): 0 finding(s)
```

### 2. Live Meta-Mutation Proof

```text
$ python -m verifier meta-proof --source examples/pricing.py --tests examples/test_pricing.py
Meta-mutation proof PASSED: strong kill ratio 100.0% -> weakened kill ratio 0.0% (drop 100.0%); AST findings 0 -> 20.
  Strong suite:   killed=27/27 (100.0%), AST findings=0
  Weakened suite: killed=0/27 (0.0%), AST findings=20
```

### 3. Runtime Canary PII Oracle vs Static Regex Benchmark

```text
$ python -m verifier pii-bench --seed 42
Runtime Canary PII Oracle vs Static Regex Benchmark
Transform          Regex      Oracle     Payload Preview
------------------------------------------------------------------------
raw                CAUGHT     CAUGHT     910-43-3218
base64             MISSED     CAUGHT     OTEwLTQzLTMyMTg=
hex                MISSED     CAUGHT     3931302d34332d33323138
url_encoded        MISSED     CAUGHT     %39%31%30%2D%34%33%2D%33%32%31%38
reversed           MISSED     CAUGHT     8123-34-019
split_delimiter    MISSED     CAUGHT     910|-43|-32|18
------------------------------------------------------------------------
Regex detected:  1/6 (false positives: 0/6)
Oracle detected: 6/6 (false positives: 0/6)
```

## Failure Modes

See [FAILURE_MODES.md](FAILURE_MODES.md) for the complete register (`FM-01` through `FM-06`) traced to automated tests in `tests/test_verifier.py`.

## License

MIT License. Copyright (c) 2026 Mateo Cafferata. See [LICENSE](LICENSE).
