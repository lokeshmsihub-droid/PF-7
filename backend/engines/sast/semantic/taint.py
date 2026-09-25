"""
Semantic Taint Analysis Sub-Engine (Semantic Dataflow Model).
Path-problem analysis tracking dataflow from untrusted sources through propagators,
respecting sanitizers / barrier guards, to sensitive sinks.
"""
import ast
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from ..models import (
    CanonicalNode,
    DataflowTrace,
    MatchRange,
    PatternMatch,
    SourcePosition,
    SourceSnippet,
    TraceNode,
)
from ..taint.tracker import PythonTaintTracker, TaintHit
from .dataflow import DataflowGraph, DataflowKind, DataflowNode


@dataclass
class SemanticFinding:
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: str
    category: str
    cwe: str
    owasp: str
    file_path: str
    start_line: int
    end_line: int
    start_col: int
    end_col: int
    sink_call: str
    matched_code: str
    snippet: str
    source_snippet: str
    context_before: List[str]
    context_after: List[str]
    taint_path: List[str]
    trace: Optional[DataflowTrace]
    remediation: str


class SemanticTaintEngine:
    """Taint tracking engine modeled on interprocedural taint tracking configuration."""

    @classmethod
    def analyze_python_source(
        cls,
        content: str,
        relative_path: str,
        lines: List[str],
        line_starts: List[int],
    ) -> List[SemanticFinding]:
        """Runs route-level and statement-level taint tracking for Python."""
        findings: List[SemanticFinding] = []

        try:
            py_ast = ast.parse(content, filename=relative_path)
        except Exception:
            return findings

        tracker = PythonTaintTracker(filename=relative_path)
        hits: List[TaintHit] = tracker.analyze(py_ast)

        for hit in hits:
            s_line = hit.lineno
            e_line = hit.end_lineno or s_line
            s_col = hit.col_offset + 1
            e_col = hit.end_col_offset + 1 if hit.end_col_offset else s_col + len(hit.sink_call)

            # Build line-numbered source snippet with enclosing function/block context
            source_snippet = SourceSnippet.build_context_snippet(lines, s_line, e_line)

            raw_line = lines[s_line - 1] if 1 <= s_line <= len(lines) else ""
            snippet = raw_line.strip()
            matched_code = hit.sink_call

            ctx_before = lines[max(0, s_line - 3):s_line - 1]
            ctx_after = lines[e_line:min(len(lines), e_line + 2)]

            category = "SQL Injection" if "SQL" in hit.rule_id else "Command Injection"
            remediation = "Use parameterized queries or avoid passing untrusted data directly to execution sinks."

            # Construct DataflowTrace
            trace_steps: List[TraceNode] = []
            for i, step_desc in enumerate(hit.taint_path, start=1):
                node_type = "source" if i == 1 else "propagation"
                trace_steps.append(
                    TraceNode(
                        step=i,
                        file_path=relative_path,
                        line=s_line,
                        col=s_col,
                        symbol=hit.tainted_var,
                        node_type=node_type,
                        description=step_desc,
                        snippet=snippet,
                    )
                )

            # Add sink step
            trace_steps.append(
                TraceNode(
                    step=len(trace_steps) + 1,
                    file_path=relative_path,
                    line=s_line,
                    col=s_col,
                    symbol=hit.sink_call,
                    node_type="sink",
                    description=f"Untrusted input reaches sensitive sink '{hit.sink_call}'",
                    snippet=snippet,
                )
            )

            src_node = trace_steps[0] if trace_steps else None
            sink_node = trace_steps[-1] if trace_steps else None
            trace = DataflowTrace(
                source=src_node,
                propagation_steps=trace_steps[1:-1] if len(trace_steps) > 2 else [],
                sink=sink_node,
                steps=trace_steps,
            ) if src_node and sink_node else None

            findings.append(
                SemanticFinding(
                    rule_id=hit.rule_id,
                    title=hit.title,
                    description=hit.description,
                    severity=hit.severity,
                    confidence="HIGH",
                    category=category,
                    cwe=hit.cwe,
                    owasp="A03:2021-Injection",
                    file_path=relative_path,
                    start_line=s_line,
                    end_line=e_line,
                    start_col=s_col,
                    end_col=e_col,
                    sink_call=hit.sink_call,
                    matched_code=matched_code,
                    snippet=snippet,
                    source_snippet=source_snippet,
                    context_before=ctx_before,
                    context_after=ctx_after,
                    taint_path=hit.taint_path,
                    trace=trace,
                    remediation=remediation,
                )
            )

        return findings
