"""
Dataflow Graph and Reachability Analysis (Semantic Dataflow Model).
Builds def-use chains, value-flow edges, and tracks data movement through code.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set
from ..models import CanonicalNode


class DataflowKind(Enum):
    SOURCE = "SOURCE"
    DEF = "DEF"
    USE = "USE"
    PROPAGATION = "PROPAGATION"
    SANITIZER = "SANITIZER"
    SINK = "SINK"


@dataclass
class DataflowNode:
    node_id: str
    symbol_name: str
    line: int
    col: int
    kind: DataflowKind
    file_path: str = ""
    ast_node: Optional[CanonicalNode] = None
    description: str = ""


@dataclass
class DataflowEdge:
    from_id: str
    to_id: str
    edge_type: str  # ASSIGN, CONCAT, CALL_ARG, RETURN, INTERPROCEDURAL


class DataflowGraph:
    """Directed graph representing the flow of values between program expressions."""

    def __init__(self):
        self.nodes: Dict[str, DataflowNode] = {}
        self.edges: List[DataflowEdge] = []
        self.adj_out: Dict[str, List[str]] = {}
        self.adj_in: Dict[str, List[str]] = {}

    def add_node(self, node: DataflowNode):
        self.nodes[node.node_id] = node
        self.adj_out.setdefault(node.node_id, [])
        self.adj_in.setdefault(node.node_id, [])

    def add_edge(self, from_id: str, to_id: str, edge_type: str = "ASSIGN"):
        if from_id in self.nodes and to_id in self.nodes:
            self.edges.append(DataflowEdge(from_id=from_id, to_id=to_id, edge_type=edge_type))
            self.adj_out.setdefault(from_id, []).append(to_id)
            self.adj_in.setdefault(to_id, []).append(from_id)

    def find_paths(self, start_id: str, end_id: str, max_depth: int = 15) -> List[List[str]]:
        """Finds all paths from a source dataflow node to a sink dataflow node."""
        paths: List[List[str]] = []

        def dfs(current: str, target: str, current_path: List[str], visited: Set[str]):
            if len(current_path) > max_depth:
                return
            if current == target:
                paths.append(list(current_path))
                return

            visited.add(current)
            for next_node in self.adj_out.get(current, []):
                if next_node not in visited:
                    current_path.append(next_node)
                    dfs(next_node, target, current_path, visited)
                    current_path.pop()
            visited.remove(current)

        dfs(start_id, end_id, [start_id], set())
        return paths
