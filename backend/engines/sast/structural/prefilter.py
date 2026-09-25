"""
Lexical Prefilter for SAST Rules.
Native implementation of Analyze_pattern.ml and Regexp_prefilter.ml.
Extracts mandatory fixed identifiers to eliminate non-matching files before AST parsing.
"""
import re
from typing import List, Optional, Set
from ..rules.schema import FormulaCondition, SASTRule

IDENT_REGEX = re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]{2,}\b")
KEYWORDS_TO_IGNORE = {"true", "false", "none", "null", "undefined", "return", "import", "from", "def"}


class LexicalPrefilter:
    """Extracts required lexical tokens from rules and performs cheap string filtering."""

    @classmethod
    def extract_required_tokens(cls, condition: Optional[FormulaCondition]) -> Set[str]:
        """Extracts required identifiers from a condition tree."""
        tokens: Set[str] = set()
        if not condition:
            return tokens

        if condition.pattern_str:
            cleaned = re.sub(r"\$[\.a-zA-Z0-9_]+|\.\.\.", "", condition.pattern_str)
            matches = IDENT_REGEX.findall(cleaned)
            for m in matches:
                if m.lower() not in KEYWORDS_TO_IGNORE:
                    tokens.add(m)

        for sub in condition.sub_conditions:
            sub_tokens = cls.extract_required_tokens(sub)
            if condition.type == "patterns":
                # For AND: union all tokens (any missing means no match)
                tokens.update(sub_tokens)
            elif condition.type == "pattern-either":
                # For OR: tokens must be present in either branch, not all
                pass

        return tokens

    @classmethod
    def can_rule_match_file(cls, rule: SASTRule, file_content: str) -> bool:
        """
        Quick check if the file content could possibly match the rule.
        Returns False if a mandatory token is definitely missing from file_content.
        """
        # 1. Search mode formula
        if rule.formula:
            required = cls.extract_required_tokens(rule.formula)
            for tok in required:
                # If a mandatory identifier is completely absent from the file, it cannot match
                if tok not in file_content:
                    return False

        # 2. Taint mode sinks
        if rule.sinks:
            sink_tokens: Set[str] = set()
            for sink in rule.sinks:
                sink_tokens.update(cls.extract_required_tokens(sink))
            # At least one sink token must be in the file
            if sink_tokens and not any(tok in file_content for tok in sink_tokens):
                return False

        return True
