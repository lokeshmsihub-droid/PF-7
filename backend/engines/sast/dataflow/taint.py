"""
Dataflow Taint Analysis Engine.
Native implementation of OSS_dataflow_tainting.ml and Taint_rule_inst.ml.
Tracks propagation of untrusted sources through variable assignments to sensitive sinks.
"""
from typing import Dict, List, Optional, Tuple
from ..models import CanonicalNode, DataflowTrace, MatchRange, PatternMatch, TraceNode
from ..rules.schema import SASTRule
from ..matching.formula import FormulaEvaluator
from .constant_prop import ConstantPropagator


class TaintAnalysisEngine:
    """Performs intraprocedural taint flow analysis using rule sources, sinks, and sanitizers."""

    @classmethod
    def analyze_rule(
        cls,
        rule: SASTRule,
        root: CanonicalNode,
        file_path: str = "",
        lines: Optional[List[str]] = None,
    ) -> List[PatternMatch]:
        """Runs taint analysis on root AST for a given taint rule."""
        if not rule.sinks:
            return []

        findings: List[PatternMatch] = []
        lines = lines or []

        # 1. Identify all source matches
        source_nodes: List[Tuple[CanonicalNode, TraceNode]] = []
        step_counter = 1

        for src_cond in rule.sources:
            src_matches = FormulaEvaluator.evaluate(src_cond, root, file_path)
            for node, _, rng in src_matches:
                snippet = lines[node.start_line - 1].strip() if 1 <= node.start_line <= len(lines) else ""
                tn = TraceNode(
                    step=step_counter,
                    file_path=file_path,
                    line=node.start_line,
                    col=node.start_col,
                    symbol=node.text or "source",
                    node_type="source",
                    description=f"Untrusted input origin: {node.text or 'source'}",
                    snippet=snippet,
                )
                source_nodes.append((node, tn))
                step_counter += 1

        # 2. Identify all sanitizer matches
        sanitizer_ranges: List[MatchRange] = []
        for san_cond in rule.sanitizers:
            san_matches = FormulaEvaluator.evaluate(san_cond, root, file_path)
            for _, _, rng in san_matches:
                sanitizer_ranges.append(rng)

        # 3. Track variable taint state
        # var_name -> (TraceNode, [propagation_TraceNodes])
        tainted_vars: Dict[str, Tuple[TraceNode, List[TraceNode]]] = {}
        const_prop = ConstantPropagator()

        for node in root.walk():
            # Check for assignments: target = val
            if node.kind == "Assign" and len(node.children) >= 2:
                target = node.children[0]
                val = node.children[1]

                const_prop.record_assignment(target, val)
                var_name = target.text

                # Check if val directly matches a source
                matched_source = None
                for s_node, t_node in source_nodes:
                    if s_node.start_line == val.start_line and s_node.start_col == val.start_col:
                        matched_source = t_node
                        break

                if matched_source and var_name:
                    tainted_vars[var_name] = (matched_source, [])
                    continue

                # Check if val uses a tainted variable
                used_taint = None
                for vname, (origin, prop_list) in tainted_vars.items():
                    for sub in val.walk():
                        if sub.kind == "Name" and sub.text == vname:
                            # Check if sanitized
                            is_sanitized = any(
                                sr.start_line <= sub.start_line <= sr.end_line for sr in sanitizer_ranges
                            )
                            if not is_sanitized:
                                used_taint = (origin, prop_list, vname)
                                break
                    if used_taint:
                        break

                if used_taint and var_name:
                    origin, prop_list, from_var = used_taint
                    snippet = lines[node.start_line - 1].strip() if 1 <= node.start_line <= len(lines) else ""
                    step_counter += 1
                    prop_step = TraceNode(
                        step=step_counter,
                        file_path=file_path,
                        line=node.start_line,
                        col=node.start_col,
                        symbol=var_name,
                        node_type="propagator",
                        description=f"Taint propagated from {from_var} to {var_name}",
                        snippet=snippet,
                    )
                    new_props = list(prop_list) + [prop_step]
                    tainted_vars[var_name] = (origin, new_props)

        # 4. Evaluate sink matches
        for sink_cond in rule.sinks:
            sink_matches = FormulaEvaluator.evaluate(sink_cond, root, file_path)
            for sink_node, env, sink_range in sink_matches:
                # Check if any argument in sink contains a tainted variable or is a constant
                for sub in sink_node.walk():
                    if sub.kind == "Name" and sub.text in tainted_vars:
                        # If constant propagation shows it's a safe literal, skip
                        if const_prop.is_constant(sub.text):
                            continue

                        origin, props = tainted_vars[sub.text]
                        sink_snippet = lines[sink_node.start_line - 1].strip() if 1 <= sink_node.start_line <= len(lines) else ""
                        step_counter += 1
                        sink_trace = TraceNode(
                            step=step_counter,
                            file_path=file_path,
                            line=sink_node.start_line,
                            col=sink_node.start_col,
                            symbol=sink_node.text or "sink",
                            node_type="sink",
                            description=f"Tainted variable '{sub.text}' reached execution sink",
                            snippet=sink_snippet,
                        )

                        trace = DataflowTrace(
                            source=origin,
                            propagation_steps=props,
                            sink=sink_trace,
                        )

                        match = PatternMatch(
                            rule_id=rule.id,
                            range=sink_range,
                            metavariables=env.bindings,
                            matched_node=sink_node,
                            snippet=sink_snippet,
                            trace=trace,
                            severity=rule.severity,
                            message=rule.message,
                            fix=rule.fix,
                        )
                        findings.append(match)
                        break

        return findings
