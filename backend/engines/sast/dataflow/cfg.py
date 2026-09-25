"""
Intraprocedural Control Flow Graph (CFG).
Native implementation of CFG_build.ml.
Builds basic block and statement sequences for dataflow analysis.
"""
from dataclasses import dataclass, field
from typing import List, Optional
from ..models import CanonicalNode


@dataclass
class CFGStatement:
    index: int
    node: CanonicalNode
    assigned_var: Optional[str] = None
    used_vars: List[str] = field(default_factory=list)


class IntraproceduralCFG:
    """Represents the statement flow inside a function or module."""

    def __init__(self):
        self.statements: List[CFGStatement] = []

    @classmethod
    def build(cls, root: CanonicalNode) -> "IntraproceduralCFG":
        cfg = cls()
        idx = 0

        for child in root.children:
            assigned = None
            used: List[str] = []

            # Check if this child is an assignment
            if child.kind == "Assign" and len(child.children) >= 2:
                target = child.children[0]
                if target.kind == "Name" and target.text:
                    assigned = target.text
                val = child.children[1]
                for sub in val.walk():
                    if sub.kind == "Name" and sub.text and sub.text != assigned:
                        used.append(sub.text)
            else:
                for sub in child.walk():
                    if sub.kind == "Name" and sub.text:
                        used.append(sub.text)

            cfg.statements.append(
                CFGStatement(
                    index=idx,
                    node=child,
                    assigned_var=assigned,
                    used_vars=used,
                )
            )
            idx += 1

        return cfg
