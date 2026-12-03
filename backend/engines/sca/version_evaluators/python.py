"""
Python PEP 440 Version Evaluator.
Implements Python packaging version specifications:
- Epoch, release digits, pre-release (.dev, a, b, rc), post-release (.post)
- Compatible release operator (~=)
- Arbitrary equality (===)
- Standard range operators (<, <=, >, >=, ==, !=)
"""
import re
from typing import List, Optional, Tuple

from engines.sca.version_evaluators.base import BaseVersionEvaluator


class PythonPEP440Evaluator(BaseVersionEvaluator):
    """Ecosystem version evaluator for Python / PyPI packages."""

    PEP440_REGEX = re.compile(
        r"^\s*"
        r"(?:(?P<epoch>\d+)!)?"
        r"(?P<release>\d+(?:\.\d+)*)"
        r"(?P<pre>[-._]?(?P<pre_type>a|alpha|b|beta|rc|c|preview|dev)(?P<pre_num>\d+)?)?"
        r"(?P<post>[-._]?(?P<post_type>post|r|rev)(?P<post_num>\d+)?)?"
        r"(?P<dev>[-._]?dev(?P<dev_num>\d+)?)?"
        r"(?:\+(?P<local>[a-zA-Z0-9._-]+))?"
        r"\s*$"
    )

    @classmethod
    def _parse_version(cls, v: str) -> Tuple[int, List[int], Tuple[int, int], int, int]:
        """
        Parses PEP 440 version into sortable tuple:
        (epoch, release_numbers, (pre_type_order, pre_num), post_num, dev_num)

        Pre-release order:
        - None (final release) = 4
        - rc / c / preview = 3
        - b / beta = 2
        - a / alpha = 1
        - dev = 0
        """
        clean = v.strip()
        m = cls.PEP440_REGEX.match(clean)
        if not m:
            # Fallback numeric parse
            num_match = re.match(r"^(\d+(?:\.\d+)*)", clean)
            if num_match:
                nums = [int(x) for x in num_match.group(1).split(".")]
                return (0, nums, (4, 0), 0, 0)
            return (0, [0], (4, 0), 0, 0)

        epoch = int(m.group("epoch")) if m.group("epoch") else 0
        release = [int(x) for x in m.group("release").split(".")]

        # Determine pre-release
        pre_type = m.group("pre_type")
        pre_num = int(m.group("pre_num")) if m.group("pre_num") else 0
        if not pre_type:
            pre_order = 4  # Final release
        else:
            pre_type = pre_type.lower()
            if pre_type in {"a", "alpha"}:
                pre_order = 1
            elif pre_type in {"b", "beta"}:
                pre_order = 2
            elif pre_type in {"rc", "c", "preview"}:
                pre_order = 3
            elif pre_type == "dev":
                pre_order = 0
            else:
                pre_order = 1

        post_num = int(m.group("post_num")) if m.group("post_num") else 0
        dev_num = int(m.group("dev_num")) if m.group("dev_num") else (0 if m.group("dev") else -1)

        return (epoch, release, (pre_order, pre_num), post_num, dev_num)

    def compare(self, v1: str, v2: str) -> int:
        """
        Compare two PEP 440 versions.
        Returns -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2.
        """
        ep1, rel1, pre1, post1, dev1 = self._parse_version(v1)
        ep2, rel2, pre2, post2, dev2 = self._parse_version(v2)

        # 1. Compare epoch
        if ep1 < ep2:
            return -1
        if ep1 > ep2:
            return 1

        # 2. Compare release numbers padded with zeros
        max_len = max(len(rel1), len(rel2))
        r1 = rel1 + [0] * (max_len - len(rel1))
        r2 = rel2 + [0] * (max_len - len(rel2))
        if r1 < r2:
            return -1
        if r1 > r2:
            return 1

        # 3. Compare pre-release
        if pre1 < pre2:
            return -1
        if pre1 > pre2:
            return 1

        # 4. Compare post-release
        if post1 < post2:
            return -1
        if post1 > post2:
            return 1

        # 5. Compare dev release
        if dev1 < dev2:
            return -1
        if dev1 > dev2:
            return 1

        return 0

    def satisfies(self, version: str, constraint: str) -> bool:
        """
        Evaluate PEP 440 constraint against version.
        Supports comma-separated specifiers (e.g., '>=1.0.0, <2.3.0'),
        tilde-equal (~=), and standard operators.
        """
        constraint = constraint.strip()
        if not constraint or constraint in {"*", "latest"}:
            return True

        if "," in constraint:
            sub_specs = [s.strip() for s in constraint.split(",") if s.strip()]
            return all(self.satisfies(version, s) for s in sub_specs)

        # Space separated
        parts = [p.strip() for p in constraint.split() if p.strip()]
        if len(parts) > 1 and all(any(p.startswith(op) for op in ["<=", ">=", "<", ">", "==", "!=", "~=", "==="]) for p in parts):
            return all(self.satisfies(version, p) for p in parts)

        # Compatible release (~= 2.2.0 is >= 2.2.0, == 2.2.*)
        if constraint.startswith("~="):
            base_ver = constraint[2:].strip()
            _, rel, _, _, _ = self._parse_version(base_ver)
            if len(rel) >= 2:
                prefix = ".".join(str(x) for x in rel[:-1])
                next_part = rel[-2] + 1
                upper = ".".join(str(x) for x in rel[:-2])
                upper = f"{upper}.{next_part}" if upper else str(next_part)
                return self.satisfies(version, f">={base_ver}") and self.satisfies(version, f"<{upper}")
            return self.satisfies(version, f">={base_ver}")

        # Arbitrary equality (===)
        if constraint.startswith("==="):
            target = constraint[3:].strip()
            return version.strip() == target

        m = re.match(r"^(<=|>=|<|>|==|!=)(.+)$", constraint)
        if not m:
            op = "=="
            target = constraint
        else:
            op = m.group(1)
            target = m.group(2).strip()

        # Wildcard equality e.g. == 2.7.*
        if ".*" in target:
            prefix = target.replace(".*", "")
            return version.strip().startswith(prefix)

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
