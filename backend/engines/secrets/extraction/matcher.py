"""
Regex Matcher and Secret Group Extractor.
Executes compiled rule patterns, extracts exact secret values, and calculates character offsets.
"""
from dataclasses import dataclass
from typing import Any, Iterator, Optional


@dataclass
class MatchHit:
    rule: Any
    full_match: str
    secret_value: str
    start_column: int
    end_column: int


class RegexMatcher:
    @staticmethod
    def match_rule(rule: Any, text: str) -> Iterator[MatchHit]:
        """Find all matching occurrences of a rule in the text, extracting the secret group."""
        for m in rule.regex.finditer(text):
            full_match = m.group(0)
            secret_val = full_match

            # Extract designated capture group if defined
            if rule.secret_group > 0 and rule.secret_group <= len(m.groups()):
                secret_val = m.group(rule.secret_group)
            elif len(m.groups()) > 0:
                for grp in m.groups():
                    if grp:
                        secret_val = grp
                        break

            yield MatchHit(
                rule=rule,
                full_match=full_match,
                secret_value=secret_val,
                start_column=m.start() + 1,
                end_column=m.end() + 1,
            )
