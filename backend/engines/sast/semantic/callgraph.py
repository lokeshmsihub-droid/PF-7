"""
Call Graph Analysis (Semantic Dataflow Model).
Resolves call sites to target functions and models caller-callee relationships.
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from ..models import CanonicalNode


@dataclass
class CallSite:
    caller_function: str
    callee_name: str
    line: int
    col: int
    file_path: str
    arguments: List[str] = field(default_factory=list)
    ast_node: Optional[CanonicalNode] = None


class CallGraph:
    """Interprocedural call graph mapping callers to callee functions."""

    def __init__(self):
        self.call_sites: List[CallSite] = []
        self.function_defs: Dict[str, CanonicalNode] = {}  # func_name -> node
        self.callees: Dict[str, Set[str]] = {}  # caller -> set of callees
        self.callers: Dict[str, Set[str]] = {}  # callee -> set of callers

    def register_function(self, name: str, node: CanonicalNode):
        self.function_defs[name] = node

    def add_call(self, site: CallSite):
        self.call_sites.append(site)
        self.callees.setdefault(site.caller_function, set()).add(site.callee_name)
        self.callers.setdefault(site.callee_name, set()).add(site.caller_function)

    def get_callees_of(self, func_name: str) -> Set[str]:
        return self.callees.get(func_name, set())

    def get_callers_of(self, func_name: str) -> Set[str]:
        return self.callers.get(func_name, set())

    @classmethod
    def extract_from_ast(cls, root: CanonicalNode, file_path: str = "") -> "CallGraph":
        cg = cls()
        current_func = "<module>"

        for node in root.walk():
            if node.kind in {"FunctionDef", "AsyncFunctionDef"} and node.text:
                current_func = node.text
                cg.register_function(current_func, node)

            elif node.kind == "Call":
                callee = ""
                if node.children:
                    callee = node.children[0].text or ""

                args = []
                for a in node.children[1:]:
                    args.append(a.text or "")

                site = CallSite(
                    caller_function=current_func,
                    callee_name=callee,
                    line=node.start_line,
                    col=node.start_col,
                    file_path=file_path,
                    arguments=args,
                    ast_node=node,
                )
                cg.add_call(site)

        return cg
