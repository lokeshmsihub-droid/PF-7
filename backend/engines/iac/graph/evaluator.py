"""
Graph Policy Evaluator.
Executes cross-resource connection and relationship queries against the ResourceGraph.
Implements cross-resource policy verification.
"""
from typing import Any, Dict, List, Optional
from ..policy.condition import EvaluationResult, EvaluationState
from ..policy.operator import IaCOperator
from .graph import ResourceGraph
from .node import IaCResourceNode


class GraphPolicyEvaluator:
    """Evaluates cross-resource connection policies on the ResourceGraph."""

    @classmethod
    def evaluate(
        cls,
        graph_definition: Dict[str, Any],
        primary_node: IaCResourceNode,
        graph: ResourceGraph,
    ) -> EvaluationResult:
        """
        Evaluates graph connection query on primary_node in graph.
        Returns EvaluationResult with detailed multi-resource cause.
        """
        op = graph_definition.get("operator", "exists").lower()
        connected_types = graph_definition.get("connected_resource_types", [])
        relation = graph_definition.get("relation")
        connected_conditions = graph_definition.get("connected_conditions", [])

        # Collect all connected resources matching target types
        connected_nodes: List[IaCResourceNode] = []
        for target_type in connected_types:
            nodes = graph.find_connected(
                node_id=primary_node.node_id,
                target_type=target_type,
                relation=relation,
                direction="both",
            )
            connected_nodes.extend(nodes)

        # 1. operator: exists (e.g. S3 bucket must have a public access block resource)
        if op == "exists":
            if not connected_nodes:
                target_str = ", ".join(connected_types)
                return EvaluationResult(
                    state=EvaluationState.FAIL,
                    cause=f"Graph Connection Missing: '{primary_node.node_id}' must connect to '{target_str}', but none was found.",
                )

            # Check attribute constraints on the connected resources if requested
            if connected_conditions:
                for c_node in connected_nodes:
                    for cond in connected_conditions:
                        attr_name = cond.get("attribute") or cond.get("field", "")
                        cond_op = cond.get("operator", "equals")
                        expected_val = cond.get("value")
                        actual_val = c_node.get_attribute(attr_name)

                        cond_passed = IaCOperator.evaluate(cond_op, actual_val, expected_val)
                        if not cond_passed:
                            return EvaluationResult(
                                state=EvaluationState.FAIL,
                                cause=(
                                    f"Connected resource '{c_node.node_id}' violated policy: "
                                    f"'{attr_name}' ({actual_val}) does not satisfy {cond_op} {expected_val}"
                                ),
                                related_resources=[{
                                    "id": c_node.node_id,
                                    "type": c_node.resource_type,
                                    "file_path": c_node.file_path,
                                    "start_line": c_node.start_line,
                                    "end_line": c_node.end_line,
                                }],
                            )

            return EvaluationResult(
                state=EvaluationState.PASS,
                related_resources=[{
                    "id": n.node_id,
                    "type": n.resource_type,
                    "file_path": n.file_path,
                    "start_line": n.start_line,
                    "end_line": n.end_line,
                } for n in connected_nodes],
            )

        # 2. operator: not_exists (e.g. EC2 instance must not connect to default security group)
        elif op in ("not_exists", "not_exist"):
            if connected_nodes:
                c_ids = ", ".join(n.node_id for n in connected_nodes)
                return EvaluationResult(
                    state=EvaluationState.FAIL,
                    cause=f"Forbidden Graph Connection: '{primary_node.node_id}' connects to prohibited resource(s): {c_ids}",
                    related_resources=[{
                        "id": n.node_id,
                        "type": n.resource_type,
                        "file_path": n.file_path,
                        "start_line": n.start_line,
                        "end_line": n.end_line,
                    } for n in connected_nodes],
                )

            return EvaluationResult(state=EvaluationState.PASS)

        return EvaluationResult(state=EvaluationState.PASS)
