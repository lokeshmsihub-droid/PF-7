"""
Rule Schema for Native SAST Engine.
Native implementation of Rule.ml.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
from ..models import CanonicalNode


class RuleMode(str, Enum):
    SEARCH = "search"
    TAINT = "taint"
    HYBRID = "hybrid"


@dataclass
class FormulaCondition:
    """Represents a formula node (pattern, pattern-inside, pattern-not, pattern-either, etc.)."""
    type: str  # 'pattern', 'pattern-inside', 'pattern-not', 'pattern-not-inside', 'pattern-either', 'patterns', 'pattern-regex'
    pattern_str: Optional[str] = None
    compiled_pattern: Optional[CanonicalNode] = None
    sub_conditions: List["FormulaCondition"] = field(default_factory=list)
    regex: Optional[str] = None


@dataclass
class SASTRule:
    """Native platform representation of a declarative SAST rule."""
    id: str
    message: str
    severity: str  # ERROR, WARNING, INFO -> mapped to CRITICAL, HIGH, MEDIUM, LOW
    languages: List[str]
    mode: RuleMode = RuleMode.SEARCH
    confidence: str = "HIGH"
    category: str = "General"
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    remediation: Optional[str] = None

    # Search mode formula
    formula: Optional[FormulaCondition] = None

    # Taint mode specifications
    sources: List[FormulaCondition] = field(default_factory=list)
    sinks: List[FormulaCondition] = field(default_factory=list)
    sanitizers: List[FormulaCondition] = field(default_factory=list)

    # Remediation & Autofix
    fix: Optional[str] = None
    fix_regex: Optional[Dict[str, str]] = None

    # Path filters
    paths_include: List[str] = field(default_factory=list)
    paths_exclude: List[str] = field(default_factory=list)

    metadata: Dict[str, Any] = field(default_factory=dict)
