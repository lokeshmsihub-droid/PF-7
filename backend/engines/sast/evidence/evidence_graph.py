"""
Evidence Graph & Finding Model Generator.
Produces human-auditable, machine-readable evidence graphs for every detected vulnerability,
including exact step-by-step source-to-sink dataflow paths, AST expressions, and remediations.
"""
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional
from ..semantic.interprocedural_engine import EngineFinding, TaintStep

@dataclass
class CanonicalEvidenceGraph:
    finding_id: str
    rule_id: str
    rule_name: str
    category: str
    severity: str
    confidence: str
    status: str
    file_path: str
    line: int
    column: int
    cwe: str
    owasp: str
    source: str
    sink: str
    sanitizer_state: str
    evidence_path: List[Dict[str, Any]]
    remediation: str
    safe_example: str
    fingerprint: str
    kb_version: str = "1.2.0"
    engine_version: str = "3.0.0-native"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_ascii_tree(self) -> str:
        """Renders visual ASCII dataflow trace for audit reports."""
        lines = [f"[*] Evidence Trace: {self.rule_id} ({self.severity}) in {self.file_path}:{self.line}"]
        for step in self.evidence_path:
            lines.append(f"    │")
            lines.append(f"    ▼ [Step {step['step_number']}] {step['file_path']}:{step['line']}")
            lines.append(f"      Symbol:     {step['symbol']}")
            lines.append(f"      Expression: {step['expression']}")
            lines.append(f"      Semantics:  {step['description']}")
        lines.append(f"    │")
        lines.append(f"    └─▶ Result: {self.status} ({self.confidence} Confidence)")
        return "\n".join(lines)

class EvidenceGraphBuilder:
    @classmethod
    def build(cls, finding: EngineFinding) -> CanonicalEvidenceGraph:
        finding_id = f"FND-{abs(hash(finding.fingerprint)) % 1000000:06d}"
        sanitizer_state = "NONE_RECOGNIZED"
        if finding.status == "UNKNOWN":
            sanitizer_state = "OPAQUE_TRANSFORMATION_UNVERIFIED"

        steps = [
            {
                "step_number": s.step_number,
                "file_path": s.file_path,
                "line": s.line,
                "col": s.col,
                "symbol": s.symbol,
                "expression": s.expression,
                "description": s.description
            }
            for s in finding.evidence_path
        ]

        return CanonicalEvidenceGraph(
            finding_id=finding_id,
            rule_id=finding.rule_id,
            rule_name=finding.rule_name,
            category=finding.category,
            severity=finding.severity,
            confidence=finding.confidence,
            status=finding.status,
            file_path=finding.file_path,
            line=finding.start_line,
            column=finding.start_col,
            cwe=finding.cwe,
            owasp=finding.owasp,
            source=finding.source_symbol,
            sink=finding.sink_call,
            sanitizer_state=sanitizer_state,
            evidence_path=steps,
            remediation=finding.remediation_guidance,
            safe_example=finding.safe_example,
            fingerprint=finding.fingerprint
        )
