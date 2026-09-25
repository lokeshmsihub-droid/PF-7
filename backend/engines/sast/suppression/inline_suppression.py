"""
Inline Suppression Engine.
Supports 'noscan', 'nosec', and 'noqa' comment directives.
"""
import re
from typing import List, Optional

INLINE_SUPPRESSION_REGEX = re.compile(
    r"(?:#|//|/\*)\s*(?:noscan|nosec|noqa|nosemgrep)(?::\s*([a-zA-Z0-9_\-]+))?",
    re.IGNORECASE,
)


class InlineSuppression:
    """Evaluates whether a finding on a given line is suppressed by inline comments."""

    @classmethod
    def is_suppressed(cls, rule_id: str, line_number: int, lines: List[str]) -> bool:
        if not lines or line_number < 1 or line_number > len(lines):
            return False

        # 1. Check current line
        curr_line = lines[line_number - 1]
        if cls._line_suppresses(curr_line, rule_id):
            return True

        # 2. Check previous line (only if previous line is a standalone comment)
        if line_number > 1:
            prev_line = lines[line_number - 2].strip()
            if (prev_line.startswith("#") or prev_line.startswith("//") or prev_line.startswith("/*")) and cls._line_suppresses(prev_line, rule_id):
                return True

        return False

    @classmethod
    def _line_suppresses(cls, line: str, rule_id: str) -> bool:
        match = INLINE_SUPPRESSION_REGEX.search(line)
        if not match:
            return False

        specified_rule = match.group(1)
        # If no specific rule given (e.g. `// noscan` or `# nosec`), suppresses everything
        if not specified_rule:
            return True

        # If specific rule given, check match
        return specified_rule.lower() == rule_id.lower()
