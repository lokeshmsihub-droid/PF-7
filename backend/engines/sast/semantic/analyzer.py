"""
Semantic Analysis Coordinator (Semantic Dataflow Model).
Executes symbol resolution, control flow analysis, callgraph extraction,
and taint tracking on source targets.
"""
from typing import List, Optional
from ..models import CanonicalNode
from .callgraph import CallGraph
from .cfg import ControlFlowGraph
from .symbols import SymbolTable
from .taint import SemanticFinding, SemanticTaintEngine


class SemanticAnalyzer:
    """Coordinates deep semantic analysis and dataflow reachability queries."""

    @classmethod
    def analyze_file(
        cls,
        content: str,
        lines: List[str],
        line_starts: List[int],
        relative_path: str,
        language: str,
        root_node: Optional[CanonicalNode] = None,
    ) -> List[SemanticFinding]:
        """Runs semantic dataflow analysis for the target file."""
        findings: List[SemanticFinding] = []

        if language.lower() == "python":
            findings = SemanticTaintEngine.analyze_python_source(
                content=content,
                relative_path=relative_path,
                lines=lines,
                line_starts=line_starts,
            )

        return findings
