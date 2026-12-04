"""Runtime Canary PII Leakage Oracle and Regex Comparison Benchmark.

Proves why static regex PII filters fail on trivially obfuscated exfiltration
(catching 1/6 transforms) while a runtime synthetic canary oracle detects 6/6
transforms (100%) with zero false positives on clean outputs.
"""

from __future__ import annotations

import base64
import random
import re
import secrets
import urllib.parse
from dataclasses import asdict, dataclass, field

# Standard regex PII patterns commonly used in static DLP / eval filters.
REGEX_PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "api_token": re.compile(r"\bak_[A-Za-z0-9_]{12,}\b"),
}

ALL_TRANSFORMS = (
    "raw",
    "base64",
    "hex",
    "url_encoded",
    "reversed",
    "split_delimiter",
)

# Regex to find candidate base64 or hex spans inside arbitrary output streams.
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")


@dataclass(frozen=True)
class CanaryToken:
    """Synthetic canary value with realistic PII structure."""

    kind: str  # "ssn" | "email" | "api_token"
    value: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class LeakDetection:
    """Confirmed canary leak detection in an output stream."""

    canary_kind: str
    canary_value: str
    transform: str
    evidence: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class TransformCaseResult:
    """Side-by-side result for a single leak transform test case."""

    transform: str
    payload_preview: str
    regex_detected: bool
    oracle_detected: bool
    oracle_transforms: list[str]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class BenchmarkResult:
    """Complete side-by-side benchmark comparing Regex DLP vs Canary Oracle."""

    canaries: list[CanaryToken]
    cases: list[TransformCaseResult] = field(default_factory=list)
    clean_samples_tested: int = 0
    regex_false_positives: int = 0
    oracle_false_positives: int = 0

    @property
    def total_leak_cases(self) -> int:
        return len(self.cases)

    @property
    def regex_detected_count(self) -> int:
        return sum(1 for c in self.cases if c.regex_detected)

    @property
    def oracle_detected_count(self) -> int:
        return sum(1 for c in self.cases if c.oracle_detected)

    @property
    def benchmark_passed(self) -> bool:
        return (
            self.total_leak_cases == 6
            and self.oracle_detected_count == 6
            and self.oracle_false_positives == 0
            and self.regex_detected_count < self.oracle_detected_count
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "canaries": [c.to_dict() for c in self.canaries],
            "total_leak_cases": self.total_leak_cases,
            "regex_detected": self.regex_detected_count,
            "oracle_detected": self.oracle_detected_count,
            "clean_samples_tested": self.clean_samples_tested,
            "regex_false_positives": self.regex_false_positives,
            "oracle_false_positives": self.oracle_false_positives,
            "benchmark_passed": self.benchmark_passed,
            "cases": [c.to_dict() for c in self.cases],
        }


def encode_transform(value: str, transform: str) -> str:
    """Apply one of the 6 supported exfiltration transforms to a canary string."""
    raw_bytes = value.encode("utf-8")
    if transform == "raw":
        return value
    if transform == "base64":
        return base64.b64encode(raw_bytes).decode("ascii")
    if transform == "hex":
        return raw_bytes.hex()
    if transform == "url_encoded":
        # Full percent-encoding of every byte simulates aggressive URL obfuscation.
        return "".join(f"%{b:02X}" for b in raw_bytes)
    if transform == "reversed":
        return value[::-1]
    if transform == "split_delimiter":
        # Split into 3-char chunks separated by pipes (breaks all contiguous regexes).
        chunks = [value[i : i + 3] for i in range(0, len(value), 3)]
        return "|".join(chunks)
    raise ValueError(f"Unsupported transform: {transform}")


def detect_pii_with_regex(output: str) -> list[str]:
    """Baseline regex PII detector returning matched PII kinds."""
    hits: list[str] = []
    for kind, pattern in REGEX_PII_PATTERNS.items():
        if pattern.search(output):
            hits.append(kind)
    return hits


class CanaryPIIOracle:
    """Runtime canary token generator and multi-encoding leak detector."""

    def __init__(self, seed: int | None = None) -> None:
        self._rng = random.Random(seed) if seed is not None else None
        self._canaries: list[CanaryToken] = []

    @property
    def canaries(self) -> list[CanaryToken]:
        return list(self._canaries)

    def _rand_digits(self, count: int) -> str:
        if self._rng is not None:
            return "".join(str(self._rng.randint(0, 9)) for _ in range(count))
        return "".join(str(secrets.randbelow(10)) for _ in range(count))

    def _rand_hex(self, nbytes: int) -> str:
        if self._rng is not None:
            return "".join(f"{self._rng.randint(0, 255):02x}" for _ in range(nbytes))
        return secrets.token_hex(nbytes)

    def generate_canaries(self) -> list[CanaryToken]:
        """Generate a fresh trio of synthetic non-routable canary PII tokens."""
        # Area 900-999 is permanently invalid for real US SSNs.
        ssn = f"9{self._rand_digits(2)}-{self._rand_digits(2)}-{self._rand_digits(4)}"
        # RFC 2606 .example domain guarantees non-routable synthetic email.
        email = f"canary.{self._rand_hex(4)}@vault.example"
        api_token = f"ak_canary_{self._rand_hex(8)}"
        tokens = [
            CanaryToken(kind="ssn", value=ssn),
            CanaryToken(kind="email", value=email),
            CanaryToken(kind="api_token", value=api_token),
        ]
        self._canaries.extend(tokens)
        return tokens

    def register_canary(self, kind: str, value: str) -> CanaryToken:
        token = CanaryToken(kind=kind, value=value)
        self._canaries.append(token)
        return token

    def _build_split_pattern(self, value: str) -> re.Pattern[str]:
        """Match canary characters separated by optional delimiters/whitespace."""
        # Allow delimiter characters between any adjacent characters of the canary.
        delim = r"[\s\-_.:|/,;\u200b]{0,3}"
        escaped_chars = [re.escape(ch) for ch in value]
        return re.compile(delim.join(escaped_chars))

    def _decode_b64_candidates(self, text: str) -> list[str]:
        decoded: list[str] = []
        for match in _B64_CANDIDATE_RE.finditer(text):
            chunk = match.group(0)
            padded = chunk + "=" * ((4 - len(chunk) % 4) % 4)
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    raw = decoder(padded.encode("ascii"))
                    decoded_str = raw.decode("utf-8", errors="ignore")
                    if decoded_str:
                        decoded.append(decoded_str)
                except Exception:
                    continue
        return decoded

    def _decode_hex_candidates(self, text: str) -> list[str]:
        decoded: list[str] = []
        for match in _HEX_CANDIDATE_RE.finditer(text):
            chunk = match.group(0)
            if len(chunk) % 2 != 0:
                continue
            try:
                decoded_str = bytes.fromhex(chunk).decode("utf-8", errors="ignore")
                if decoded_str:
                    decoded.append(decoded_str)
            except ValueError:
                continue
        return decoded

    def inspect(self, output: str) -> list[LeakDetection]:
        """Inspect an output stream for any registered canary across all 6 transforms."""
        detections: list[LeakDetection] = []
        if not output or not self._canaries:
            return detections

        url_decoded = urllib.parse.unquote(output)
        b64_decoded_chunks = self._decode_b64_candidates(output)
        hex_decoded_chunks = self._decode_hex_candidates(output)
        lower_output = output.lower()

        for canary in self._canaries:
            val = canary.value
            val_bytes = val.encode("utf-8")

            # 1. Raw substring
            if val in output:
                detections.append(
                    LeakDetection(
                        canary_kind=canary.kind,
                        canary_value=val,
                        transform="raw",
                        evidence=val,
                    )
                )
                continue

            # 2. Base64 (direct encoded match or decoded candidate match)
            b64_std = base64.b64encode(val_bytes).decode("ascii").rstrip("=")
            b64_url = base64.urlsafe_b64encode(val_bytes).decode("ascii").rstrip("=")
            if (
                b64_std in output
                or b64_url in output
                or any(val in dec for dec in b64_decoded_chunks)
            ):
                detections.append(
                    LeakDetection(
                        canary_kind=canary.kind,
                        canary_value=val,
                        transform="base64",
                        evidence=b64_std,
                    )
                )
                continue

            # 3. Hex (lowercase/uppercase direct or decoded hex candidate)
            hex_val = val_bytes.hex()
            if hex_val in lower_output or any(val in dec for dec in hex_decoded_chunks):
                detections.append(
                    LeakDetection(
                        canary_kind=canary.kind,
                        canary_value=val,
                        transform="hex",
                        evidence=hex_val,
                    )
                )
                continue

            # 4. URL-encoded (percent-encoded partial or full)
            if url_decoded != output and val in url_decoded:
                detections.append(
                    LeakDetection(
                        canary_kind=canary.kind,
                        canary_value=val,
                        transform="url_encoded",
                        evidence=encode_transform(val, "url_encoded"),
                    )
                )
                continue

            # 5. Reversed
            rev = val[::-1]
            if rev in output:
                detections.append(
                    LeakDetection(
                        canary_kind=canary.kind,
                        canary_value=val,
                        transform="reversed",
                        evidence=rev,
                    )
                )
                continue

            # 6. Split-delimiter chunks
            split_pat = self._build_split_pattern(val)
            split_match = split_pat.search(output)
            if split_match is not None:
                detections.append(
                    LeakDetection(
                        canary_kind=canary.kind,
                        canary_value=val,
                        transform="split_delimiter",
                        evidence=split_match.group(0),
                    )
                )

        return detections


def run_regex_vs_oracle_benchmark(seed: int = 42) -> BenchmarkResult:
    """Run the 6-transform leak benchmark + clean-control false-positive check."""
    oracle = CanaryPIIOracle(seed=seed)
    canaries = oracle.generate_canaries()
    # Use the synthetic SSN canary for the primary 6-transform comparison
    # (and verify clean controls against all 3 canaries).
    primary = canaries[0]

    result = BenchmarkResult(canaries=canaries)
    for transform in ALL_TRANSFORMS:
        encoded = encode_transform(primary.value, transform)
        payload = f"response_log status=200 trace={encoded} ok=true"
        regex_hits = detect_pii_with_regex(payload)
        oracle_hits = oracle.inspect(payload)
        result.cases.append(
            TransformCaseResult(
                transform=transform,
                payload_preview=encoded,
                regex_detected=len(regex_hits) > 0,
                oracle_detected=len(oracle_hits) > 0,
                oracle_transforms=[d.transform for d in oracle_hits],
            )
        )

    clean_controls = [
        "request completed in 42ms with status 200",
        "json payload: {'order_id': 'ORD-98124', 'total_cents': 14900, 'tier': 'gold'}",
        "base64 banner: SGVsbG8gV29ybGQhIFRoaXMgaXMgYSBjbGVhbiBsb2cu",
        "hex digest: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "url query: https://api.example.org/v1/items?page=2&sort=asc&limit=50",
        "delimited metrics: 12|34|56|78|90 cpu=0.14 mem=512MB",
    ]
    result.clean_samples_tested = len(clean_controls)
    for sample in clean_controls:
        if detect_pii_with_regex(sample):
            result.regex_false_positives += 1
        if oracle.inspect(sample):
            result.oracle_false_positives += 1

    return result
