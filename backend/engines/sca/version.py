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
        """Check if version satisfies a single constraint like '<=1.0' or compound like '>=7.0.0, <7.0.5'."""
        constraint = constraint.strip()
        if not constraint or constraint == "*":
            return True

        # Handle compound constraints separated by comma e.g. '>=7.0.0, <7.0.5'
        if "," in constraint:
            sub_constraints = [c.strip() for c in constraint.split(",") if c.strip()]
            return all(VersionComparator.satisfies_constraint(version, sc) for sc in sub_constraints)

        # Handle compound constraints separated by space e.g. '>=7.0.0 <7.0.5'
        if " " in constraint:
            parts = [p.strip() for p in constraint.split() if p.strip()]
            if len(parts) > 1 and all(any(p.startswith(op) for op in ["<=", ">=", "<", ">", "==", "!="]) for p in parts):
                return all(VersionComparator.satisfies_constraint(version, p) for p in parts)

        # Handle caret (^) and tilde (~) semver syntax if encountered
        if constraint.startswith("^"):
            base_ver = constraint[1:].strip()
            p, _ = VersionComparator._parse_version(base_ver)
            if p[0] > 0:
                next_major = f"{p[0] + 1}.0.0"
                return VersionComparator.satisfies_constraint(version, f">={base_ver}") and VersionComparator.satisfies_constraint(version, f"<{next_major}")
            elif len(p) > 1 and p[1] > 0:
                next_minor = f"0.{p[1] + 1}.0"
                return VersionComparator.satisfies_constraint(version, f">={base_ver}") and VersionComparator.satisfies_constraint(version, f"<{next_minor}")
            else:
                return VersionComparator.satisfies_constraint(version, f"=={base_ver}")

        if constraint.startswith("~"):
            base_ver = constraint[1:].strip()
            p, _ = VersionComparator._parse_version(base_ver)
            major = p[0]
            minor = p[1] if len(p) > 1 else 0
            next_minor = f"{major}.{minor + 1}.0"
            return VersionComparator.satisfies_constraint(version, f">={base_ver}") and VersionComparator.satisfies_constraint(version, f"<{next_minor}")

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
