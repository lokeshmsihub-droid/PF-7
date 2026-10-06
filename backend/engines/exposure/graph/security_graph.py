"""
Phase 7 Security Graph Engine.
Maintains the relational topology of enterprise assets, identities, controls, and exposures.
Enables reachability analysis, blast-radius calculation, and cross-engine exposure paths.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


class GraphNodeType(str, Enum):
    ASSET = "ASSET"
    EXPOSURE = "EXPOSURE"
    IDENTITY = "IDENTITY"
    CONTROL = "CONTROL"
    INTERNET_INGRESS = "INTERNET_INGRESS"


class GraphEdgeType(str, Enum):
    CONTAINS = "CONTAINS"
    CONNECTS_TO = "CONNECTS_TO"
    DISPATCHES_TOOL = "DISPATCHES_TOOL"
    INVOKES_MCP = "INVOKES_MCP"
    EXPOSES = "EXPOSES"
    GOVERNS = "GOVERNS"
    AUTHENTICATES_AS = "AUTHENTICATES_AS"
    ACCESSES_DATA = "ACCESSES_DATA"


@dataclass
class GraphNode:
    node_id: str
    node_type: GraphNodeType
    name: str
    properties: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GraphEdge:
    source_id: str
    target_id: str
    edge_type: GraphEdgeType
    properties: Dict[str, Any] = field(default_factory=dict)


class SecurityGraph:
    def __init__(self):
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: List[GraphEdge] = []
        self._adjacency: Dict[str, List[Tuple[str, GraphEdgeType]]] = {}

    def add_node(self, node_id: str, node_type: GraphNodeType, name: str, properties: Optional[Dict[str, Any]] = None) -> GraphNode:
        node = GraphNode(node_id=node_id, node_type=node_type, name=name, properties=properties or {})
        self.nodes[node_id] = node
        if node_id not in self._adjacency:
            self._adjacency[node_id] = []
        return node

    def add_edge(self, source_id: str, target_id: str, edge_type: GraphEdgeType, properties: Optional[Dict[str, Any]] = None) -> GraphEdge:
        edge = GraphEdge(source_id=source_id, target_id=target_id, edge_type=edge_type, properties=properties or {})
        self.edges.append(edge)
        if source_id not in self._adjacency:
            self._adjacency[source_id] = []
        self._adjacency[source_id].append((target_id, edge_type))
        return edge

    def find_shortest_path(self, start_id: str, end_id: str) -> Optional[List[str]]:
        """BFS shortest path between two nodes in the security topology."""
        if start_id not in self.nodes or end_id not in self.nodes:
            return None

        queue = [[start_id]]
        visited = {start_id}

        while queue:
            path = queue.pop(0)
            current = path[-1]

            if current == end_id:
                return path

            for neighbor, _ in self._adjacency.get(current, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    new_path = list(path)
                    new_path.append(neighbor)
                    queue.append(new_path)

        return None

    def calculate_blast_radius(self, node_id: str, max_depth: int = 3) -> List[str]:
        """Calculates all downstream nodes reachable within max_depth."""
        if node_id not in self.nodes:
            return []

        visited: Set[str] = set()
        queue = [(node_id, 0)]

        while queue:
            curr, depth = queue.pop(0)
            if depth < max_depth:
                for neighbor, _ in self._adjacency.get(curr, []):
                    if neighbor not in visited and neighbor != node_id:
                        visited.add(neighbor)
                        queue.append((neighbor, depth + 1))

        return list(visited)

    def export_mermaid(self, title: str = "Enterprise Exposure Graph") -> str:
        """Renders the graph into GitHub-compatible Mermaid flowchart syntax."""
        lines = [f"--- title: {title} ---", "flowchart TD"]

        # Class styles
        lines.append("    classDef crownJewel fill:#ffcccc,stroke:#cc0000,stroke-width:2px;")
        lines.append("    classDef publicIngress fill:#e6f3ff,stroke:#0066cc,stroke-width:2px;")
        lines.append("    classDef exposure fill:#fff0f0,stroke:#ff3333,stroke-width:2px,stroke-dasharray: 5 5;")
        lines.append("    classDef aiAgent fill:#ffffcc,stroke:#ffaa00,stroke-width:2px;")

        for nid, node in self.nodes.items():
            safe_id = nid.replace("-", "_")
            safe_name = node.name.replace('"', "'")
            lines.append(f'    {safe_id}["{safe_name}"]')

            if node.properties.get("criticality") == "CRITICAL":
                lines.append(f"    class {safe_id} crownJewel;")
            elif node.node_type == GraphNodeType.INTERNET_INGRESS or node.properties.get("is_internet_facing"):
                lines.append(f"    class {safe_id} publicIngress;")
            elif node.node_type == GraphNodeType.EXPOSURE:
                lines.append(f"    class {safe_id} exposure;")
            elif "AGENT" in nid:
                lines.append(f"    class {safe_id} aiAgent;")

        for edge in self.edges:
            s_id = edge.source_id.replace("-", "_")
            t_id = edge.target_id.replace("-", "_")
            label = edge.edge_type.value.replace("_", " ")
            lines.append(f'    {s_id} -->|"{label}"| {t_id}')

        return "\n".join(lines)
