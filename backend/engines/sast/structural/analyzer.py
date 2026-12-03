"""
Structural Analysis Coordinator (Structural AST Model).
Executes lexical prefiltering, structural pattern matching, metavariable consistency,
and formula evaluations on normalized Canonical ASTs.
"""
from typing import List, Optional, Sequence
from ..models import CanonicalNode, MatchRange, PatternMatch, SourceSnippet
from ..rules.schema import RuleMode, SASTRule
from ..suppression.path_filter import PathFilter
from .formula import FormulaEvaluator
from .prefilter import LexicalPrefilter
from engines.common.trigram import extract_trigrams


class StructuralAnalyzer:
    """Coordinates structural AST pattern matching against AST representations."""

    @classmethod
    def analyze_file(
        cls,
        root_node: CanonicalNode,
        content: str,
        lines: List[str],
        line_starts: List[int],
        rules: Sequence[SASTRule],
        relative_path: str,
        language: str,
    ) -> List[PatternMatch]:
        """Runs applicable structural rules on the parsed AST."""
        matches: List[PatternMatch] = []

        # Filter rules by language
        lang_rules = [r for r in rules if language.lower() in [l.lower() for l in r.languages]]
        # Compute trigram profile once per file for O(1) subset prefiltering
        file_trigrams = extract_trigrams(content)

        for rule in lang_rules:
            # 1. Path inclusion / exclusion
            if not PathFilter.matches(relative_path, rule.paths_include, rule.paths_exclude):
                continue

            # 2. Fast lexical and trigram prefilter
            if not LexicalPrefilter.can_rule_match_file(rule, content, file_trigrams=file_trigrams):
                continue

            # 3. Evaluate Search Mode formulas
            if rule.mode == RuleMode.SEARCH and rule.formula:
                eval_results = FormulaEvaluator.evaluate(rule.formula, root_node, relative_path)
                for matched_node, env, match_range in eval_results:
                    s_line = match_range.start_line
                    e_line = match_range.end_line
                    s_col = match_range.start_col
                    e_col = match_range.end_col

                    # Build Native line-numbered source snippet with full function/block context
                    source_snippet = SourceSnippet.build_context_snippet(lines, s_line, e_line)

                    raw_line = lines[s_line - 1] if 1 <= s_line <= len(lines) else ""
                    snippet = raw_line.strip()

                    # Extract exact matched code expression
                    if s_line == e_line and 0 <= s_col - 1 < e_col - 1 <= len(raw_line):
                        matched_code = raw_line[s_col - 1:e_col - 1]
                    elif matched_node and matched_node.text:
                        matched_code = matched_node.text
                    else:
                        matched_code = snippet

                    ctx_before = lines[max(0, s_line - 3):s_line - 1]
                    ctx_after = lines[e_line:min(len(lines), e_line + 2)]

                    s_off = line_starts[s_line - 1] + (s_col - 1) if s_line <= len(line_starts) else 0
                    e_off = line_starts[e_line - 1] + (e_col - 1) if e_line <= len(line_starts) else s_off
                    match_range.start_offset = s_off
                    match_range.end_offset = e_off

                    matches.append(
                        PatternMatch(
                            rule_id=rule.id,
                            range=match_range,
                            metavariables=env.bindings,
                            matched_node=matched_node,
                            snippet=snippet,
                            matched_code=matched_code,
                            source_snippet=source_snippet,
                            context_before=ctx_before,
                            context_after=ctx_after,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            category=rule.category,
                            cwe=rule.cwe or "CWE-Unknown",
                            owasp=rule.owasp or "OWASP-Unknown",
                            message=rule.message,
                            fix=rule.fix,
                        )
                    )

        return matches
