"""
IaC Resource Graph Builder.
Constructs a unified ResourceGraph from parsed multi-format Resource objects.
Extracts implicit and explicit references, dependencies, and associations.
"""
import re
from typing import Any, Dict, List, Optional
from ..models import Resource
from .edge import IaCResourceEdge
from .graph import ResourceGraph
from .node import IaCResourceNode


class GraphBuilder:
    """Extracts references and relationships between resources to construct the ResourceGraph."""

    # Regex for Terraform resource reference e.g. aws_s3_bucket.example.id
    TF_REF_PATTERN = re.compile(r"([a-zA-Z0-9_]+)\.([a-zA-Z0-9_-]+)(?:\.[a-zA-Z0-9_]+)?")

    @classmethod
    def build(cls, resources: List[Resource]) -> ResourceGraph:
        graph = ResourceGraph()

        # 1. Register all nodes
        for res in resources:
            node = IaCResourceNode(
                node_id=res.id,
                provider=res.provider,
                resource_type=res.type,
                resource_name=res.name,
                file_path=res.file_path,
                start_line=res.start_line,
                end_line=res.end_line,
                attributes=dict(res.attributes),
                raw_config={},
                format=res.format,
            )
            graph.add_node(node)

        # 2. Extract references from attributes
        for res in resources:
            cls._extract_edges_for_resource(res, graph)

        return graph

    @classmethod
    def _extract_edges_for_resource(cls, res: Resource, graph: ResourceGraph):
        # Scan all attributes
        for attr_name, attr_val in res.attributes.items():
            cls._scan_value_for_refs(res.id, attr_name, attr_val, graph)

        # Check explicit dependencies
        depends_on = res.attributes.get("depends_on")
        if isinstance(depends_on, list):
            for dep in depends_on:
                dep_str = str(dep).strip("\"'")
                if dep_str in graph.vertices:
                    graph.add_edge(
                        IaCResourceEdge(
                            source=res.id,
                            target=dep_str,
                            relation="depends_on",
                            attribute="depends_on",
                            expression=dep_str,
                        )
                    )

    @classmethod
    def _scan_value_for_refs(cls, source_id: str, attr_name: str, value: Any, graph: ResourceGraph):
        if value is None:
            return

        if isinstance(value, str):
            # Check direct match with any known node_id
            clean_val = value.strip("\"'")
            if clean_val in graph.vertices and clean_val != source_id:
                graph.add_edge(
                    IaCResourceEdge(
                        source=source_id,
                        target=clean_val,
                        relation="references",
                        attribute=attr_name,
                        expression=value,
                    )
                )
                return

            # Check regex match for resource.name.attribute (e.g. aws_s3_bucket.example.id)
            matches = cls.TF_REF_PATTERN.findall(value)
            for r_type, r_name in matches:
                candidate_id = f"{r_type}.{r_name}"
                if candidate_id in graph.vertices and candidate_id != source_id:
                    relation = "attached_to" if "bucket" in attr_name or "target" in attr_name else "references"
                    graph.add_edge(
                        IaCResourceEdge(
                            source=source_id,
                            target=candidate_id,
                            relation=relation,
                            attribute=attr_name,
                            expression=value,
                        )
                    )

            # Heuristic match: If attribute is 'bucket' and value matches resource_name of an aws_s3_bucket
            if attr_name in ("bucket", "bucket_name"):
                s3_nodes = graph.get_nodes_by_type("aws_s3_bucket")
                for s3 in s3_nodes:
                    if s3.resource_name == clean_val or s3.attributes.get("bucket") == clean_val:
                        graph.add_edge(
                            IaCResourceEdge(
                                source=source_id,
                                target=s3.node_id,
                                relation="attached_to",
                                attribute=attr_name,
                                expression=value,
                            )
                        )

        elif isinstance(value, list):
            for item in value:
                cls._scan_value_for_refs(source_id, attr_name, item, graph)

        elif isinstance(value, dict):
            for k, v in value.items():
                cls._scan_value_for_refs(source_id, f"{attr_name}.{k}", v, graph)
