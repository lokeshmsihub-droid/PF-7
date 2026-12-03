"""
Maven / Java Version Evaluator.
Implements Maven ComparableVersion semantics:
- Segments separated by '.' or '-'
- Transitions between digits and characters are treated as segment boundaries
- Known qualifier ordering: alpha < beta < milestone < rc < snapshot < final < sp
"""
import re
from typing import List, Optional, Tuple, Union

from engines.sca.version_evaluators.base import BaseVersionEvaluator


class MavenVersionEvaluator(BaseVersionEvaluator):
    """Ecosystem version evaluator for Java / Maven artifacts."""

    QUALIFIERS = {
        "alpha": 1,
        "a": 1,
        "beta": 2,
        "b": 2,
        "milestone": 3,
        "m": 3,
        "rc": 4,
        "cr": 4,
        "snapshot": 5,
        "": 6,
        "final": 6,
        "ga": 6,
        "release": 6,
        "sp": 7,
    }

    @classmethod
    def _tokenize(cls, v: str) -> List[Union[int, str]]:
        clean = v.strip().lower()
        # Insert delimiter between digit and letter
        tokens_raw = re.findall(r"\d+|[a-zA-Z]+", clean)
        tokens: List[Union[int, str]] = []
        for t in tokens_raw:
            if t.isdigit():
                tokens.append(int(t))
            else:
                tokens.append(t)
        return tokens

    def compare(self, v1: str, v2: str) -> int:
        t1 = self._tokenize(v1)
        t2 = self._tokenize(v2)

        for i in range(max(len(t1), len(t2))):
            part1 = t1[i] if i < len(t1) else 0
            part2 = t2[i] if i < len(t2) else 0

            if isinstance(part1, int) and isinstance(part2, int):
                if part1 < part2:
                    return -1
                elif part1 > part2:
                    return 1
            elif isinstance(part1, str) and isinstance(part2, str):
                q1 = self.QUALIFIERS.get(part1, 100)
                q2 = self.QUALIFIERS.get(part2, 100)
                if q1 != q2:
                    return -1 if q1 < q2 else 1
                if part1 < part2:
                    return -1
                elif part1 > part2:
                    return 1
            elif isinstance(part1, int) and isinstance(part2, str):
                # Number vs qualifier: qualifier is usually pre-release unless it's sp
                q2 = self.QUALIFIERS.get(part2, 100)
                if q2 < 6:
                    return 1
                return -1
            elif isinstance(part1, str) and isinstance(part2, int):
                q1 = self.QUALIFIERS.get(part1, 100)
                if q1 < 6:
                    return -1
                return 1

        return 0

    def satisfies(self, version: str, constraint: str) -> bool:
        constraint = constraint.strip()
        if not constraint or constraint in {"*", "latest"}:
            return True

        # Support Maven range syntax: [1.0, 2.0) or [1.0]
        if (constraint.startswith("[") or constraint.startswith("(")) and (constraint.endswith("]") or constraint.endswith(")")):
            inc_low = constraint.startswith("[")
            inc_high = constraint.endswith("]")
            inner = constraint[1:-1].strip()
            if "," in inner:
                low_s, high_s = [x.strip() for x in inner.split(",", 1)]
                if low_s:
                    cmp_l = self.compare(version, low_s)
                    if inc_low and cmp_l < 0:
                        return False
                    if not inc_low and cmp_l <= 0:
                        return False
                if high_s:
                    cmp_h = self.compare(version, high_s)
                    if inc_high and cmp_h > 0:
                        return False
                    if not inc_high and cmp_h >= 0:
                        return False
                return True
            else:
                # Single exact version in brackets e.g. [1.2.3]
                return self.compare(version, inner) == 0

        # Standard comparator operators
        m = re.match(r"^(<=|>=|<|>|==|=|!=)(.+)$", constraint)
        if not m:
            op = "=="
            target = constraint
        else:
            op = m.group(1)
            if op == "=":
                op = "=="
            target = m.group(2).strip()

        cmp = self.compare(version, target)
        if op == "<=":
            return cmp <= 0
        elif op == "<":
            return cmp < 0
        elif op == ">=":
            return cmp >= 0
        elif op == ">":
            return cmp > 0
        elif op == "==":
            return cmp == 0
        elif op == "!=":
            return cmp != 0
        return False
