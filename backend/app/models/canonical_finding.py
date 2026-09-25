"""
Canonical Security Finding Model.
Defines the unified finding schema produced by all native engines in the platform.
Supports exact source ranges (lines, columns, byte offsets), matched code,
multiline snippets, context lines, and engine-specific structured evidence.
"""
from dataclasses import dataclass, field, asdict
from enum import Enum
import hashlib
from typing import Optional, List, Dict, Any


class Capability(str, Enum):
    SAST = "SAST"
    SCA = "SCA"
    SECRETS = "SECRETS"
    IAC = "IAC"
    CONTAINER = "CONTAINER"
    SBOM = "SBOM"
    DAST = "DAST"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class FindingLocation:
    """Exact source coordinates including line, column, and byte offsets."""
    file_path: str
    start_line: int
    end_line: int
    start_column: int = 1
    end_column: int = 1
    start_offset: int = 0
    end_offset: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def formatted_range(self) -> str:
        """Formatted range string: Line X, Column Y → Line A, Column B."""
        if self.start_line == self.end_line:
            return f"Line {self.start_line}, Column {self.start_column} → Line {self.end_line}, Column {self.end_column}"
        return f"Line {self.start_line}, Column {self.start_column} → Line {self.end_line}, Column {self.end_column}"


@dataclass
class FindingEvidence:
    """Structured evidence including matched AST expression, source snippet, and context."""
    snippet: str = ""
    matched_value: str = ""
    matched_code: str = ""
    source_snippet: str = ""
    context_before: List[str] = field(default_factory=list)
    context_after: List[str] = field(default_factory=list)
    taint_path: List[str] = field(default_factory=list)
    entropy: Optional[float] = None
    extra_metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.matched_code and self.matched_value:
            self.matched_code = self.matched_value
        if not self.matched_value and self.matched_code:
            self.matched_value = self.matched_code
        if not self.source_snippet and self.snippet:
            self.source_snippet = self.snippet

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CanonicalFinding:
    condition_id: str
    capability: Capability
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    location: FindingLocation
    evidence: FindingEvidence
    cwe: List[str] = field(default_factory=list)
    cve: Optional[str] = None
    fingerprint: str = ""
    remediation: str = ""
    category: str = ""
    tags: List[str] = field(default_factory=list)
    # Threat Intelligence & Knowledge Base Enrichment
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    epss_score: Optional[float] = None  # 0.0 to 1.0 (e.g. 0.84 = 84% probability of in-the-wild exploit)
    cisa_kev: bool = False             # Flagged in CISA Known Exploited Vulnerabilities catalog
    cisa_kev_due_date: Optional[str] = None
    threat_intel: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.fingerprint:
            self.fingerprint = self.compute_fingerprint()

    def compute_fingerprint(self) -> str:
        """
        Generate a deterministic, semantic fingerprint (SHA-256)
        based on condition_id, normalized relative file path, and matched code.
        """
        match_txt = self.evidence.matched_code or self.evidence.snippet
        raw = f"{self.condition_id}:{self.location.file_path}:{match_txt}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["capability"] = self.capability.value
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        return d
