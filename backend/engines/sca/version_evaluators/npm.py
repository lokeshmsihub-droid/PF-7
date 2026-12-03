"""
npm SemVer Version Evaluator.
Implements exact SemVer 2.0.0 precedence and npm range specification:
- Major, minor, patch comparisons
- Pre-release precedence (1.0.0-alpha < 1.0.0)
- Ranges: <, <=, >, >=, ==, !=, ~, ^, hyphen (A - B), compound (>=1.0.0 <1.7.4), or-clauses (||)
"""
import re
from typing import List, Optional, Tuple, Union

from engines.sca.version_evaluators.base import BaseVersionEvaluator


class NpmSemVerEvaluator(BaseVersionEvaluator):
    """Ecosystem version evaluator for npm / JavaScript."""

    SEMVER_REGEX = re.compile(
        r"^v?([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?"
        r"(?:-([0-9A-Za-z.-]+))?"
        r"(?:\+([0-9A-Za-z.-]+))?$"
    )

    @classmethod
    def _parse_semver(cls, v: str) -> Tuple[int, int, int, List[Union[int, str]], bool]:
        """
        Parses version string into (major, minor, patch, prerelease_list, is_valid).
        If version cannot be parsed, returns best-effort tuple.
        """
        clean = v.strip().lstrip("v")
        m = cls.SEMVER_REGEX.match(clean)
        if not m:
            # Fallback numeric extraction
            num_match = re.match(r"^([0-9]+(?:\.[0-9]+)*)(.*)$", clean)
            if num_match:
                nums = [int(x) for x in num_match.group(1).split(".")]
                major = nums[0] if len(nums) > 0 else 0
                minor = nums[1] if len(nums) > 1 else 0
                patch = nums[2] if len(nums) > 2 else 0
                tag = num_match.group(2).strip().lstrip("-")
                prerelease = [tag] if tag else []
                return (major, minor, patch, prerelease, True)
            return (0, 0, 0, [clean], False)

        major = int(m.group(1)) if m.group(1) is not None else 0
        minor = int(m.group(2)) if m.group(2) is not None else 0
        patch = int(m.group(3)) if m.group(3) is not None else 0

        raw_pre = m.group(4)
        prerelease: List[Union[int, str]] = []
        if raw_pre:
            for part in raw_pre.split("."):
                if part.isdigit():
                    prerelease.append(int(part))
                else:
                    prerelease.append(part)

        return (major, minor, patch, prerelease, True)

    def compare(self, v1: str, v2: str) -> int:
        """
        Compare two npm versions.
        Returns -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2.
        """
        maj1, min1, pat1, pre1, _ = self._parse_semver(v1)
        maj2, min2, pat2, pre2, _ = self._parse_semver(v2)

        # 1. Compare major, minor, patch
        if (maj1, min1, pat1) < (maj2, min2, pat2):
            return -1
        if (maj1, min1, pat1) > (maj2, min2, pat2):
            return 1

        # 2. Pre-release comparison
        # A normal version has higher precedence than a pre-release version:
        # e.g. 1.0.0 > 1.0.0-alpha
        if not pre1 and pre2:
            return 1
        if pre1 and not pre2:
            return -1
        if not pre1 and not pre2:
            return 0

        # Both have pre-release tags: compare element by element
        for p1, p2 in zip(pre1, pre2):
            if isinstance(p1, int) and isinstance(p2, int):
                if p1 < p2:
                    return -1
                if p1 > p2:
                    return 1
            elif isinstance(p1, str) and isinstance(p2, str):
                if p1 < p2:
                    return -1
                if p1 > p2:
                    return 1
            elif isinstance(p1, int) and isinstance(p2, str):
                # Numeric identifiers have lower precedence than lexical
                return -1
            elif isinstance(p1, str) and isinstance(p2, int):
                return 1

        # If prefixes match, the one with more prerelease parts has higher precedence
        if len(pre1) < len(pre2):
            return -1
        if len(pre1) > len(pre2):
            return 1

        return 0

    def satisfies(self, version: str, constraint: str) -> bool:
        """
        Evaluates npm constraint against installed version.
        Supports:
        - Or clauses: '<1.7.4 || >=2.0.0 <2.0.5'
        - Compound clauses: '>=1.0.0, <1.7.4' or '>=1.0.0 <1.7.4'
        - Range operators: <, <=, >, >=, =, ==, !=
        - Caret: ^1.2.3
        - Tilde: ~1.2.3
        - Hyphen range: 1.0.0 - 2.0.0
        """
        constraint = constraint.strip()
        if not constraint or constraint in {"*", "latest", "x", "X"}:
            return True

        # Handle OR clauses: '||'
        if "||" in constraint:
            return any(self.satisfies(version, or_clause.strip()) for or_clause in constraint.split("||"))

        # Handle comma-separated compound constraints
        if "," in constraint:
            return all(self.satisfies(version, sub.strip()) for sub in constraint.split(",") if sub.strip())

        # Handle space-separated compound constraints (e.g., '>=1.0.0 <1.7.4')
        parts = [p.strip() for p in constraint.split() if p.strip()]
        if len(parts) > 1 and all(any(p.startswith(op) for op in ["<=", ">=", "<", ">", "==", "!=", "^", "~"]) for p in parts):
            return all(self.satisfies(version, p) for p in parts)

        # Handle hyphen ranges: '1.2.3 - 2.3.4'
        if " - " in constraint:
            low, high = constraint.split(" - ", 1)
            return self.satisfies(version, f">={low.strip()}") and self.satisfies(version, f"<={high.strip()}")

        # Handle caret syntax (^)
        if constraint.startswith("^"):
            base_ver = constraint[1:].strip()
            maj, mino, pat, pre, valid = self._parse_semver(base_ver)
            if maj > 0:
                next_major = f"{maj + 1}.0.0"
                return self.satisfies(version, f">={base_ver}") and self.satisfies(version, f"<{next_major}")
            elif mino > 0:
                next_minor = f"0.{mino + 1}.0"
                return self.satisfies(version, f">={base_ver}") and self.satisfies(version, f"<{next_minor}")
            else:
                next_patch = f"0.0.{pat + 1}"
                return self.satisfies(version, f">={base_ver}") and self.satisfies(version, f"<{next_patch}")

        # Handle tilde syntax (~)
        if constraint.startswith("~"):
            base_ver = constraint[1:].strip()
            maj, mino, pat, pre, valid = self._parse_semver(base_ver)
            next_minor = f"{maj}.{mino + 1}.0"
            return self.satisfies(version, f">={base_ver}") and self.satisfies(version, f"<{next_minor}")

        # Basic comparison operator
        m = re.match(r"^(<=|>=|<|>|==|=|!=)(.+)$", constraint)
        if not m:
            # Exact version comparison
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
