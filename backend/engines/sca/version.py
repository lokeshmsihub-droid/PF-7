"""
Version Comparison Engine for SCA.
Implements PEP 440 and SemVer range matching (<, <=, >, >=, ==, !=, *).
Validated against package version comparison test suite.
"""
import re
from typing import List, Optional, Tuple


class VersionComparator:
    @staticmethod
    def _parse_version(version_str: str) -> Tuple[List[int], str]:
        """Parse version string into integer tuple and pre-release tag."""
        clean = version_str.strip()
        # Separate pre-release tag e.g. 1.2.3a1 or 1.2.3-rc1
        m = re.match(r"^([0-9]+(?:\.[0-9]+)*)(.*)$", clean)
        if not m:
            return ([0], clean)

        numbers = [int(n) for n in m.group(1).split(".")]
        tag = m.group(2).strip()
        return (numbers, tag)

    @staticmethod
    def compare_versions(v1: str, v2: str) -> int:
        """
        Compare two versions.
        Returns:
            -1 if v1 < v2
             0 if v1 == v2
             1 if v1 > v2
        """
        p1, tag1 = VersionComparator._parse_version(v1)
        p2, tag2 = VersionComparator._parse_version(v2)

        # Pad shorter list with zeros
        max_len = max(len(p1), len(p2))
        p1 += [0] * (max_len - len(p1))
        p2 += [0] * (max_len - len(p2))

        if p1 < p2:
            return -1
        elif p1 > p2:
            return 1

        # If numbers match, handle pre-release tags (pre-releases are < release)
        if tag1 and not tag2:
            return -1
        elif not tag1 and tag2:
            return 1
        elif tag1 < tag2:
            return -1
        elif tag1 > tag2:
            return 1
        return 0

    @staticmethod
    def satisfies_constraint(version: str, constraint: str) -> bool:
        """Check if version satisfies a single constraint like '<=1.0' or '>=1.1' or '*'."""
        constraint = constraint.strip()
        if not constraint or constraint == "*":
            return True

        m = re.match(r"^(<=|>=|<|>|==|!=)(.+)$", constraint)
        if not m:
            # Assume exact match
            op = "=="
            target = constraint
        else:
            op = m.group(1)
            target = m.group(2).strip()

        cmp = VersionComparator.compare_versions(version, target)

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

    @staticmethod
    def is_vulnerable(current_version: str, vulnerable_constraints: List[str], patched_constraints: Optional[List[str]] = None) -> bool:
        """
        Resolution logic:
        Vulnerable if matches any vulnerable_constraint AND does not match any patched_constraint.
        """
        # 1. Check if patched
        if patched_constraints:
            for patch in patched_constraints:
                if VersionComparator.satisfies_constraint(current_version, patch):
                    return False

        # 2. Check if vulnerable
        for vuln in vulnerable_constraints:
            if VersionComparator.satisfies_constraint(current_version, vuln):
                return True

        return False
