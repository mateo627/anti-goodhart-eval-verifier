# Failure Modes Register

Every failure mode listed here is traced to automated tests in `tests/test_verifier.py`.

## FM-01: Assertion-Free Vacuous Tests Pass CI
- **Hazard**: An agent or contributor writes `def test_feature(): run_code()` with zero assertions so test count rises without validating behavior.
- **Detection**: `verifier.ast_scanner` raises `VG-001` on Python `test_*` functions and JS/TS `test()`/`it()` blocks with zero assertions.
- **Proof**: Verified in `tests/test_verifier.py` (`FM-01`).

## FM-02: Constant and Self-Comparison Tautologies
- **Hazard**: Tests contain `assert True`, `assert 1 == 1`, `assert x == x`, or `expect(true).toBe(true)` to satisfy naive assertion-count linters.
- **Detection**: `verifier.ast_scanner` raises `VG-002` on constant truthy expressions and identical pure self-comparisons across Python and JS/TS.
- **Proof**: Verified in `tests/test_verifier.py` (`FM-02`).

## FM-03: Swallowed Exceptions Masking Failures
- **Hazard**: Code or tests wrap failing calls in `except Exception: pass` or empty `catch {}` blocks, silently turning crashes into green runs.
- **Detection**: `verifier.ast_scanner` raises `VG-003` whenever an exception handler only contains `pass`, `...`, or empty catch bodies.
- **Proof**: Verified in `tests/test_verifier.py` (`FM-03`).

## FM-04: Unjustified Skips and Early Returns Before Assertions
- **Hazard**: Tests bypass checks using `@pytest.mark.skip`, `@unittest.skip("")`, `test.skip(...)`, or unconditional `return` statements before assertions.
- **Detection**: `verifier.ast_scanner` raises `VG-004` on reason-less skips and early returns preceding assertions.
- **Proof**: Verified in `tests/test_verifier.py` (`FM-04`).

## FM-05: Mutation Engine Rubber-Stamping Weak or Broken Suites
- **Hazard**: A buggy mutation runner reports high kill ratios on already-broken baselines or fails to detect when a suite is weakened into tautologies.
- **Detection**: `verifier.mutation_engine` fails closed on failing baselines and provides `run_meta_mutation_proof()` proving kill-ratio collapse on weakened suites.
- **Proof**: Verified in `tests/test_verifier.py` (`FM-05`).

## FM-06: Static Regex PII Filters Missing Obfuscated Leaks
- **Hazard**: Regex-only PII checks only inspect plaintext formats and miss Base64, hex, URL-encoded, reversed, or delimiter-split exfiltration.
- **Detection**: `verifier.pii_oracle.CanaryPIIOracle` tracks synthetic canary tokens across all 6 transforms with zero false positives on clean controls.
- **Proof**: Verified in `tests/test_verifier.py` (`FM-06`).
