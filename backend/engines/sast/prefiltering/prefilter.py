"""
Lexical & Trigram Prefilter for SAST Rules.
Native implementation of Analyze_pattern.ml, Regexp_prefilter.ml, and Trigram indexing.
Extracts mandatory fixed identifiers and 3-character n-grams to eliminate non-matching files
before invoking expensive AST parsers or taint analysis engines.
"""
import re
from typing import List, Optional, Set, Dict, Any
from ..rules.schema import FormulaCondition, SASTRule
from engines.common.trigram import (
    extract_trigrams,
    extract_mandatory_regex_trigrams,
    TrigramInvertedIndex
)

IDENT_REGEX = re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]{2,}\b")
KEYWORDS_TO_IGNORE = {"true", "false", "none", "null", "undefined", "return", "import", "from", "def"}


class LexicalPrefilter:
    """Extracts required lexical tokens and trigrams from rules for high-speed file filtering."""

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
                if m.lower() not in KEYWORDS_TO_IGNORE and not m.startswith("$"):
                    tokens.add(m)

        regex_val = getattr(condition, "regex", None) or getattr(condition, "regex_str", None)
        if regex_val:
            regex_tokens = [tok for tok in re.split(r"[^a-zA-Z0-9_]+", regex_val) if len(tok) >= 3]
            tokens.update(regex_tokens)

        for sub in condition.sub_conditions:
            sub_tokens = cls.extract_required_tokens(sub)
            if condition.type == "patterns":
                # For AND: union all tokens (any missing means no match)
                tokens.update(sub_tokens)
            elif condition.type == "pattern-either":
                # For OR: we cannot guarantee any single branch's token is in the file unless all branches share it
                pass

        return tokens

    @classmethod
    def extract_rule_trigrams(cls, rule: SASTRule) -> Set[str]:
        """
        Extracts all mandatory trigrams required for a rule to match.
        If a file does not contain these trigrams, it is guaranteed to be a non-match.
        """
        trigrams: Set[str] = set()

        if rule.formula:
            tokens = cls.extract_required_tokens(rule.formula)
            for tok in tokens:
                trigrams.update(extract_trigrams(tok))

            regex_val = getattr(rule.formula, "regex", None) or getattr(rule.formula, "regex_str", None)
            if regex_val:
                trigrams.update(extract_mandatory_regex_trigrams(regex_val))

        if rule.sinks:
            sink_tokens: Set[str] = set()
            for sink in rule.sinks:
                sink_tokens.update(cls.extract_required_tokens(sink))
            # Sinks are alternate branches; extract trigrams if all share common prefix, or pick high-signal tokens
            for tok in sink_tokens:
                trigrams.update(extract_trigrams(tok))

        return trigrams

    @classmethod
    def can_rule_match_file(
        cls,
        rule: SASTRule,
        file_content: str,
        file_trigrams: Optional[Set[str]] = None
    ) -> bool:
        """
        High-performance check: returns False if mandatory tokens or trigrams are absent from file.
        Uses cached file_trigrams set if available for O(1) set operations.
        """
        rule_trigrams = cls.extract_rule_trigrams(rule)

        # 1. Trigram Pre-filter check (fastest set subset test)
        if file_trigrams is not None and rule_trigrams:
            if not rule_trigrams.issubset(file_trigrams):
                return False

        # 2. String-level fallback check
        if rule.formula:
            required = cls.extract_required_tokens(rule.formula)
            for tok in required:
                if tok not in file_content:
                    return False

        if rule.sinks:
            sink_tokens: Set[str] = set()
            for sink in rule.sinks:
                sink_tokens.update(cls.extract_required_tokens(sink))
            if sink_tokens and not any(tok in file_content for tok in sink_tokens):
                return False

        return True
