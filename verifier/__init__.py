"""Anti-Goodharting Eval & Verification Engine.

Zero-dependency Python 3.11+ toolkit for catching vacuous tests, proving test
suite strength via AST mutation and meta-mutation testing, and verifying PII
leak containment with a runtime canary oracle.
"""

from .ast_scanner import Finding, ScanReport, scan_path, scan_source
from .mutation_engine import (
    MetaMutationReport,
    MutantResult,
    MutationReport,
    run_meta_mutation_proof,
    run_mutation_testing,
)
from .pii_oracle import (
    BenchmarkResult,
    CanaryPIIOracle,
    CanaryToken,
    LeakDetection,
    run_regex_vs_oracle_benchmark,
)

__all__ = [
    "BenchmarkResult",
    "CanaryPIIOracle",
    "CanaryToken",
    "Finding",
    "LeakDetection",
    "MetaMutationReport",
    "MutantResult",
    "MutationReport",
    "ScanReport",
    "run_meta_mutation_proof",
    "run_mutation_testing",
    "run_regex_vs_oracle_benchmark",
    "scan_path",
    "scan_source",
]

__version__ = "0.1.0"
