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
    PENTEST = "PENTEST"
    AI_SECURITY = "AI_SECURITY"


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


class FindingClassification(str, Enum):
    CONFIRMED = "CONFIRMED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    WITHDRAWN = "WITHDRAWN"
    TEST_FIXTURE = "TEST_FIXTURE"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    SUPPRESSED = "SUPPRESSED"
    VERIFIED = "VERIFIED"
    REOPENED = "REOPENED"


class FindingEnvironment(str, Enum):
    PRODUCTION = "PRODUCTION"
    DEVELOPMENT = "DEVELOPMENT"
    TEST = "TEST"
    FIXTURE = "FIXTURE"
    EXAMPLE = "EXAMPLE"
    DOCUMENTATION = "DOCUMENTATION"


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
    fingerprint_version: int = 1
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

    # Lightweight Finding Accuracy & Validation Layer Attributes
    finding_id: str = ""
    engine: str = ""
    rule_id: str = ""
    vulnerability_id: str = ""
    asset: str = "default-asset"
    repository: str = ""
    branch: str = "main"
    file_path: str = ""
    line: int = 1
    classification: str = FindingClassification.NEEDS_REVIEW.value
    environment: str = FindingEnvironment.PRODUCTION.value
    production_exposure: bool = True
    validation_reason: str = ""
    affected_version: Optional[str] = None
    affected_range: Optional[str] = None
    fixed_version: Optional[str] = None
    source_to_sink_trace: Optional[str] = None
    sanitizer_status: str = "NONE"
    test_fixture_status: str = "PRODUCTION"
    correlation_sources: List[str] = field(default_factory=list)
    risk: Dict[str, Any] = field(default_factory=dict)
    status: str = "OPEN"

    def __post_init__(self):
        if not self.finding_id:
            loc_path = getattr(self.location, "file_path", "")
            loc_line = getattr(self.location, "start_line", 1)
            raw_id = f"{self.condition_id}:{loc_path}:{loc_line}:{self.title}"
            self.finding_id = f"VULN-{hashlib.sha256(raw_id.encode('utf-8')).hexdigest()[:10].upper()}"
        if not self.engine:
            self.engine = self.capability.value if hasattr(self.capability, "value") else str(self.capability)
        if not self.rule_id:
            self.rule_id = self.condition_id
        if not self.vulnerability_id:
            self.vulnerability_id = self.cve or self.condition_id
        if not self.file_path and hasattr(self, "location") and self.location:
            self.file_path = self.location.file_path
        if (not self.line or self.line == 1) and hasattr(self, "location") and self.location:
            self.line = self.location.start_line
        if not self.correlation_sources:
            self.correlation_sources = [self.engine]
        if not self.fingerprint:
            self.fingerprint = self.compute_fingerprint()

    def compute_fingerprint(self) -> str:
        """
        Generate a deterministic, engine-specific semantic fingerprint (SHA-256).
        Does not depend on shifting line numbers, tracking the same underlying vulnerability across scans:
        - SAST: Rule ID + normalized relative file path + normalized AST/code snippet (whitespace-agnostic)
        - SCA: Advisory ID/CVE + Package Name/PURL + file path (version-independent)
        - SECRETS: Detection Rule + normalized file path + hashed context digest (never plaintext)
        - IAC: Rule ID + Resource Address + property
        - Fallback: Deterministic capability + rule + file path + normalized code
        """
        cap = (self.capability.value if hasattr(self.capability, "value") else str(self.capability)).upper()
        norm_path = (self.location.file_path or "").replace("\\", "/").strip().lstrip("./")

        if cap == "SCA":
            pkg = (
                self.evidence.extra_metadata.get("package")
                or self.evidence.extra_metadata.get("package_name")
                or self.evidence.extra_metadata.get("purl")
                or ""
            ).lower().strip()
            advisory = (self.cve or self.condition_id or "").upper().strip()
            raw = f"v{self.fingerprint_version}:SCA:{norm_path}:{pkg}:{advisory}"

        elif cap == "SECRETS":
            rule = (self.condition_id or "secret").strip()
            matched = (self.evidence.matched_code or self.evidence.snippet or "").strip()
            ctx_hash = hashlib.sha256(matched.encode("utf-8")).hexdigest()[:16]
            raw = f"v{self.fingerprint_version}:SECRETS:{norm_path}:{rule}:{ctx_hash}"

        elif cap == "IAC":
            res = (
                self.evidence.extra_metadata.get("resource")
                or self.evidence.extra_metadata.get("resource_address")
                or self.evidence.extra_metadata.get("resource_id")
                or norm_path
            ).strip()
            prop = (self.evidence.extra_metadata.get("property") or "").strip()
            raw = f"v{self.fingerprint_version}:IAC:{self.condition_id}:{res}:{prop}"

        elif cap == "SAST":
            match_txt = " ".join((self.evidence.matched_code or self.evidence.snippet or "").split())
            raw = f"v{self.fingerprint_version}:SAST:{norm_path}:{self.condition_id}:{match_txt}"

        else:
            match_txt = " ".join((self.evidence.matched_code or self.evidence.snippet or "").split())
            raw = f"v{self.fingerprint_version}:{cap}:{norm_path}:{self.condition_id}:{match_txt}"

        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def compute_trigram_similarity(self, other: "CanonicalFinding") -> float:
        """
        Computes Jaccard Trigram Similarity between this finding's code evidence
        and another finding's code evidence to detect near-duplicate findings or code shifts.
        """
        from engines.common.trigram import trigram_jaccard_similarity
        text_a = self.evidence.matched_code or self.evidence.snippet or ""
        text_b = other.evidence.matched_code or other.evidence.snippet or ""
        return trigram_jaccard_similarity(text_a, text_b)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["capability"] = self.capability.value if hasattr(self.capability, "value") else str(self.capability)
        d["severity"] = self.severity.value if hasattr(self.severity, "value") else str(self.severity)
        d["confidence"] = self.confidence.value if hasattr(self.confidence, "value") else str(self.confidence)
        if hasattr(self.classification, "value"):
            d["classification"] = self.classification.value
        if hasattr(self.environment, "value"):
            d["environment"] = self.environment.value
        return d
