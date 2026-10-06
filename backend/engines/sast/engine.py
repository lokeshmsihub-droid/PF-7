"""
Native SAST Analysis Engine.
Native structural AST analysis and interprocedural semantic dataflow analysis.
Unified platform-owned implementation for Python, JavaScript, and TypeScript.
Generates exact source coordinates (line, column, byte offsets), matched code expressions,
Native line-numbered source snippets, semantic dataflow traces, and code fingerprints.
"""
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from engines.common.base_engine import NativeSecurityEngine
from engines.common.result import RawEngineResult

from .correlation.correlator import FindingCorrelator
from .hybrid.evaluator import HybridAnalyzer
from .models import CanonicalNode, PatternMatch
from .parsing.js_adapter import JavaScriptASTAdapter
from .parsing.normalizer import ASTNormalizer
from .parsing.python_adapter import PythonASTAdapter
from .rules.registry import SASTRuleRegistry
from .rules.schema import SASTRule
from .semantic.analyzer import SemanticAnalyzer
from .structural.analyzer import StructuralAnalyzer
from .evidence.evidence_graph import EvidenceGraphBuilder
from .semantic.interprocedural_engine import InterproceduralAnalysisEngine
from .targeting.discovery import TargetDiscovery, TargetFile


class NativeSASTEngine(NativeSecurityEngine):
    """
    Platform-owned Native SAST Engine coordinating:
    1. Structural Analysis (structural AST model: AST pattern matching, metavariables, ellipsis, formulas, lexical prefiltering).
    2. Semantic Analysis (semantic dataflow model: CFG, symbols, call graph, source->sanitizer->sink dataflow taint tracking).
    3. Hybrid Analysis (Structural candidate detection + semantic taint verification).
    4. Finding Correlation (Deduplication and enrichment with step-by-step dataflow propagation trails).
    """

    @property
    def engine_name(self) -> str:
        return "NativeSASTEngine"

    @property
    def capability(self) -> str:
        return Capability.SAST.value

    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Applicable if repository contains Python, JavaScript, or TypeScript."""
        languages = repository_profile.get("languages", [])
        lang_set = {l.lower() for l in languages}
        return bool(lang_set.intersection({"python", "javascript", "typescript"}))

    def analyze(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> RawEngineResult:
        """Scan workspace using unified Structural, Semantic, and Hybrid sub-engines."""
        result = RawEngineResult(engine_name=self.engine_name, capability=self.capability, status="RUNNING")
        base_path = Path(workspace_path)

        if not base_path.exists():
            result.errors.append(f"Workspace path does not exist: {workspace_path}")
            result.mark_completed("FAILED")
            return result

        # 1. Target Discovery
        discovery = TargetDiscovery()
        targets: List[TargetFile] = discovery.discover(workspace_path)
        result.items_scanned = len(targets)

        # 2. Collect Applicable Rules
        all_rules: List[SASTRule] = SASTRuleRegistry.get_all_rules()

        # 3. Target Handler Pipeline
        for target in targets:
            try:
                with open(target.absolute_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                    lines = content.splitlines()
            except Exception as e:
                result.errors.append(f"Error reading {target.relative_path}: {e}")
                continue

            # Compute line byte offsets
            line_starts = [0]
            for l in lines:
                line_starts.append(line_starts[-1] + len(l) + 1)

            # Parse root CanonicalNode AST for structural/semantic analysis
            root_node: Optional[CanonicalNode] = None
            if target.language == "python":
                root_node = PythonASTAdapter.parse_source(content, filename=target.relative_path)
            elif target.language in {"javascript", "typescript"}:
                root_node = JavaScriptASTAdapter.parse_source(content, filename=target.relative_path)

            if root_node:
                root_node = ASTNormalizer.normalize(root_node)

            # --- A. Semantic Analysis Sub-Engine (Semantic Dataflow Model) ---
            semantic_findings = SemanticAnalyzer.analyze_file(
                content=content,
                lines=lines,
                line_starts=line_starts,
                relative_path=target.relative_path,
                language=target.language,
                root_node=root_node,
            )

            # --- B. Structural Analysis Sub-Engine (Structural AST Model) ---
            structural_matches: List[PatternMatch] = []
            if root_node:
                structural_matches = StructuralAnalyzer.analyze_file(
                    root_node=root_node,
                    content=content,
                    lines=lines,
                    line_starts=line_starts,
                    rules=all_rules,
                    relative_path=target.relative_path,
                    language=target.language,
                )

            # --- C. Hybrid Analysis Sub-Engine ---
            hybrid_matches = HybridAnalyzer.evaluate(
                structural_matches=structural_matches,
                semantic_findings=semantic_findings,
                rules=all_rules,
            )

            # --- D. Finding Correlation & Deduplication ---
            file_findings = FindingCorrelator.correlate(
                structural_matches=hybrid_matches,
                semantic_findings=semantic_findings,
                file_lines=lines,
                line_starts=line_starts,
                relative_path=target.relative_path,
                absolute_path=target.absolute_path,
                language=target.language,
            )

            result.raw_findings.extend(file_findings)

        # --- E. Native Inter-Procedural Taint & Security Knowledge Engine ---
        try:
            inter_engine = InterproceduralAnalysisEngine(workspace_root=base_path)
            target_paths = [Path(t.absolute_path) for t in targets]
            kb_findings = inter_engine.analyze_workspace(target_paths)
            for fnd in kb_findings:
                graph = EvidenceGraphBuilder.build(fnd)
                raw_dict = {
                    "rule_id": fnd.rule_id,
                    "title": fnd.rule_name,
                    "description": fnd.remediation_guidance,
                    "severity": fnd.severity,
                    "confidence": fnd.confidence,
                    "file_path": fnd.file_path,
                    "line_number": fnd.start_line,
                    "end_line_number": fnd.end_line,
                    "start_column": fnd.start_col,
                    "end_column": fnd.end_col,
                    "matched_code": fnd.snippet,
                    "source_snippet": fnd.snippet,
                    "snippet": fnd.snippet,
                    "cwe": fnd.cwe,
                    "owasp": fnd.owasp,
                    "category": fnd.category,
                    "remediation": fnd.remediation_guidance,
                    "fingerprint": fnd.fingerprint,
                    "language": "javascript" if any(fnd.file_path.endswith(ext) for ext in [".js", ".ts", ".jsx", ".tsx"]) else "python",
                    "evidence_graph": graph.to_dict(),
                    "taint_path": graph.to_ascii_tree(),
                    "status": fnd.status,
                }
                result.raw_findings.append(raw_dict)
        except Exception as e:
            result.errors.append(f"Interprocedural analysis error: {e}")

        result.mark_completed("SUCCESS")
        return result

    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Convert raw SAST matches into canonical platform findings."""
        findings: List[CanonicalFinding] = []

        for raw in raw_result.raw_findings:
            sev_str = raw.get("severity", "MEDIUM").upper()
            try:
                severity = Severity(sev_str)
            except ValueError:
                severity = Severity.MEDIUM

            conf_str = raw.get("confidence", "HIGH").upper()
            try:
                confidence = Confidence(conf_str)
            except ValueError:
                confidence = Confidence.HIGH

            trace_data = raw.get("trace")
            taint_path = ""
            if trace_data and trace_data.get("source") and trace_data.get("sink"):
                src_sym = trace_data["source"]["symbol"]
                sink_sym = trace_data["sink"]["symbol"]
                taint_path = f"Source ({src_sym}) -> Sink ({sink_sym})"
            elif raw.get("taint_path"):
                taint_path = str(raw["taint_path"])

            cwe_val = raw.get("cwe", "CWE-Unknown")
            cwe_list = [cwe_val] if isinstance(cwe_val, str) else list(cwe_val)
            category = raw.get("category", "General")
            remediation = raw.get("remediation") or (
                f"Suggested remediation: {raw.get('fix')}"
                if raw.get("fix")
                else "Use parameterized APIs or avoid passing untrusted data to execution sinks."
            )

            matched_code = raw.get("matched_code") or raw.get("matched_value", "")
            source_snippet = raw.get("source_snippet") or raw.get("snippet", "")

            finding = CanonicalFinding(
                condition_id=raw["rule_id"],
                capability=Capability.SAST,
                title=raw.get("title", raw.get("message", "Security issue")),
                description=raw.get("description", raw.get("message", "Security issue")),
                severity=severity,
                confidence=confidence,
                location=FindingLocation(
                    file_path=raw["file_path"],
                    start_line=raw["line_number"],
                    end_line=raw.get("end_line_number", raw.get("end_line", raw["line_number"])),
                    start_column=raw.get("start_column", raw.get("start_col", 1)),
                    end_column=raw.get("end_column", raw.get("end_col", 1)),
                    start_offset=raw.get("start_offset", 0),
                    end_offset=raw.get("end_offset", 0),
                ),
                evidence=FindingEvidence(
                    snippet=raw.get("snippet", ""),
                    matched_value=matched_code,
                    matched_code=matched_code,
                    source_snippet=source_snippet,
                    context_before=raw.get("context_before", []),
                    context_after=raw.get("context_after", []),
                    taint_path=taint_path,
                    extra_metadata={
                        "language": raw["language"],
                        "category": category,
                        "cwe": cwe_val,
                        "owasp": raw.get("owasp"),
                        "metavariables": raw.get("metavariables", {}),
                        "trace": trace_data,
                        "suggested_fix": raw.get("fix"),
                    },
                ),
                cwe=cwe_list,
                remediation=remediation,
                category=category,
                tags=["SAST", raw["language"], cwe_val, category],
                fingerprint=raw.get("fingerprint"),
            )
            findings.append(finding)

        return findings
