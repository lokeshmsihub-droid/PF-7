"""
IaC Resource Graph.
Native implementation of local resource relationship graph.
Maintains vertices, edges, incoming/outgoing indices, and fast type-based lookups.
"""
from typing import Dict, List, Optional, Set
from .edge import IaCResourceEdge
from .node import IaCResourceNode


class ResourceGraph:
    """Directed multi-graph connecting IaC resources across files and modules."""

    def __init__(self):
        self.vertices: Dict[str, IaCResourceNode] = {}
        self.edges: List[IaCResourceEdge] = []
        self.out_edges: Dict[str, List[IaCResourceEdge]] = {}
        self.in_edges: Dict[str, List[IaCResourceEdge]] = {}
        self.vertices_by_type: Dict[str, List[IaCResourceNode]] = {}

    def add_node(self, node: IaCResourceNode):
        self.vertices[node.node_id] = node
        if node.resource_type not in self.vertices_by_type:
            self.vertices_by_type[node.resource_type] = []
        self.vertices_by_type[node.resource_type].append(node)
        if node.node_id not in self.out_edges:
            self.out_edges[node.node_id] = []
        if node.node_id not in self.in_edges:
            self.in_edges[node.node_id] = []

    def add_edge(self, edge: IaCResourceEdge):
        self.edges.append(edge)
        if edge.source not in self.out_edges:
            self.out_edges[edge.source] = []
        self.out_edges[edge.source].append(edge)

        if edge.target not in self.in_edges:
            self.in_edges[edge.target] = []
        self.in_edges[edge.target].append(edge)

    def get_node(self, node_id: str) -> Optional[IaCResourceNode]:
        return self.vertices.get(node_id)

    def get_nodes_by_type(self, resource_type: str) -> List[IaCResourceNode]:
        return self.vertices_by_type.get(resource_type, [])

    def find_connected(
        self,
        node_id: str,
        target_type: Optional[str] = None,
        relation: Optional[str] = None,
        direction: str = "both",  # 'out', 'in', 'both'
    ) -> List[IaCResourceNode]:
        """Finds all resources connected to node_id matching target_type and relation."""
        connected_ids: Set[str] = set()

        # Outgoing edges (this resource references/connects to target)
        if direction in ("out", "both"):
            for edge in self.out_edges.get(node_id, []):
                if relation is None or edge.relation == relation:
                    connected_ids.add(edge.target)

        # Incoming edges (other resource references/connects to this resource)
        if direction in ("in", "both"):
            for edge in self.in_edges.get(node_id, []):
                if relation is None or edge.relation == relation:
                    connected_ids.add(edge.source)

        results: List[IaCResourceNode] = []
        for cid in connected_ids:
            target_node = self.vertices.get(cid)
            if target_node:
                if target_type is None or target_type == "*" or target_node.resource_type == target_type:
                    results.append(target_node)

        return results

    def has_connection(
        self,
        source_id: str,
        target_id: str,
        relation: Optional[str] = None,
    ) -> bool:
        """Checks if a direct or reciprocal connection exists between two nodes."""
        # Direct
        for e in self.out_edges.get(source_id, []):
            if e.target == target_id and (relation is None or e.relation == relation):
                return True
        # Reciprocal
        for e in self.out_edges.get(target_id, []):
            if e.target == source_id and (relation is None or e.relation == relation):
                return True
        return False
