"""
Finding Correlator and Deduplication Engine.
Merges structural AST pattern hits with semantic dataflow traces.
Deduplicates overlapping findings and produces unified canonical raw findings.
"""
import hashlib
from typing import Any, Dict, List, Optional, Set
from engines.sast.models import PatternMatch
from engines.sast.semantic.taint import SemanticFinding
from engines.sast.suppression.autofix import AutoFixGenerator
from engines.sast.suppression.inline_suppression import InlineSuppression
from engines.sast.conditions.evaluator import SASTConditionEvaluator


class FindingCorrelator:
    """Correlates and deduplicates findings from structural, semantic, and hybrid analyzers."""

    @classmethod
    def correlate(
        cls,
        structural_matches: List[PatternMatch],
        semantic_findings: List[SemanticFinding],
        file_lines: List[str],
        line_starts: List[int],
        relative_path: str,
        absolute_path: str,
        language: str,
    ) -> List[Dict[str, Any]]:
        """
        Merges structural and semantic findings, eliminating duplicate reports
        while preserving rich dataflow traces and exact coordinates.
        """
        raw_findings: List[Dict[str, Any]] = []
        seen_keys: Set[str] = set()

        # 1. Process Semantic Findings (high-confidence path problems)
        for sf in semantic_findings:
            if InlineSuppression.is_suppressed(sf.rule_id, sf.start_line, file_lines):
                continue

            # Evaluate condition engine for semantic findings
            all_ctx = sf.context_before + [sf.snippet] + sf.context_after
            keep, adj_sev, adj_conf, reason = SASTConditionEvaluator.evaluate_finding(
                rule_id=sf.rule_id,
                file_path=relative_path,
                line_number=sf.start_line,
                matched_code=sf.matched_code,
                snippet=sf.snippet,
                context_lines=all_ctx,
            )
            if not keep:
                continue

            dedup_key = f"{sf.rule_id}:{relative_path}:{sf.start_line}"
            seen_keys.add(dedup_key)

            s_off = line_starts[sf.start_line - 1] + (sf.start_col - 1) if sf.start_line <= len(line_starts) else 0
            e_off = line_starts[sf.end_line - 1] + (sf.end_col - 1) if sf.end_line <= len(line_starts) else s_off

            fp_input = f"{sf.rule_id}:{language.lower()}:{relative_path}:{sf.matched_code}"
            fingerprint = hashlib.sha256(fp_input.encode("utf-8")).hexdigest()

            raw_findings.append({
                "rule_id": sf.rule_id,
                "language": language.capitalize(),
                "message": sf.description,
                "title": sf.title,
                "description": sf.description,
                "severity": adj_sev or sf.severity,
                "confidence": adj_conf or sf.confidence,
                "category": sf.category,
                "cwe": sf.cwe,
                "owasp": sf.owasp,
                "remediation": sf.remediation,
                "file_path": relative_path,
                "absolute_path": absolute_path,
                "line_number": sf.start_line,
                "start_line": sf.start_line,
                "start_column": sf.start_col,
                "start_col": sf.start_col,
                "end_line_number": sf.end_line,
                "end_line": sf.end_line,
                "end_column": sf.end_col,
                "end_col": sf.end_col,
                "start_offset": s_off,
                "end_offset": e_off,
                "sink_call": sf.sink_call,
                "matched_value": sf.sink_call,
                "matched_code": sf.matched_code,
                "snippet": sf.snippet,
                "source_snippet": sf.source_snippet,
                "context_before": sf.context_before,
                "context_after": sf.context_after,
                "taint_path": sf.taint_path,
                "metavariables": {},
                "trace": sf.trace.to_dict() if sf.trace else None,
                "fix": None,
                "fingerprint": fingerprint,
            })

        # 2. Process Structural / Hybrid Matches
        for m in structural_matches:
            if InlineSuppression.is_suppressed(m.rule_id, m.range.start_line, file_lines):
                continue

            # Evaluate condition engine for structural finding
            all_ctx = m.context_before + [m.snippet] + m.context_after
            keep, adj_sev, adj_conf, reason = SASTConditionEvaluator.evaluate_finding(
                rule_id=m.rule_id,
                file_path=relative_path,
                line_number=m.range.start_line,
                matched_code=m.matched_code or m.snippet,
                snippet=m.snippet,
                context_lines=all_ctx,
                metavariables={k: v.text for k, v in m.metavariables.items()},
            )
            if not keep:
                continue

            # Check for overlap with already processed semantic findings on same line/category
            semantic_overlap = False
            for sf in semantic_findings:
                if sf.start_line == m.range.start_line and (
                    sf.category.lower() == m.category.lower() or "injection" in m.category.lower()
                ):
                    semantic_overlap = True
                    break

            if semantic_overlap:
                continue

            dedup_key = f"{m.rule_id}:{relative_path}:{m.range.start_line}"
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            autofix_code = AutoFixGenerator.generate_fix(m.fix, m.metavariables) if m.fix else None

            fp_input = f"{m.rule_id}:{language.lower()}:{relative_path}:{m.matched_code or m.snippet}"
            fingerprint = hashlib.sha256(fp_input.encode("utf-8")).hexdigest()

            raw_findings.append({
                "rule_id": m.rule_id,
                "language": language.capitalize(),
                "message": m.message,
                "title": m.message,
                "description": m.message,
                "severity": adj_sev or m.severity,
                "confidence": adj_conf or m.confidence,
                "category": m.category,
                "cwe": getattr(m, "cwe", "CWE-Unknown"),
                "owasp": getattr(m, "owasp", "OWASP-Unknown"),
                "remediation": f"Suggested remediation: {autofix_code}" if autofix_code else "Replace with secure standard library APIs.",
                "file_path": relative_path,
                "absolute_path": absolute_path,
                "line_number": m.range.start_line,
                "start_line": m.range.start_line,
                "start_column": m.range.start_col,
                "start_col": m.range.start_col,
                "end_line_number": m.range.end_line,
                "end_line": m.range.end_line,
                "end_column": m.range.end_col,
                "end_col": m.range.end_col,
                "start_offset": m.range.start_offset,
                "end_offset": m.range.end_offset,
                "snippet": m.snippet,
                "source_snippet": m.source_snippet or f"{m.range.start_line:>5}┆ {m.snippet}",
                "matched_code": m.matched_code or (m.matched_node.text if m.matched_node else m.snippet),
                "context_before": m.context_before,
                "context_after": m.context_after,
                "sink_call": m.matched_node.text if m.matched_node else "",
                "matched_value": m.matched_code or (m.matched_node.text if m.matched_node else ""),
                "metavariables": {k: v.text for k, v in m.metavariables.items()},
                "trace": m.trace.to_dict() if m.trace else None,
                "fix": autofix_code,
                "fingerprint": fingerprint,
            })

        return raw_findings
