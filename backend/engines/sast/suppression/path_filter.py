"""
Path Filter for Rules.
Evaluates rule paths.include and paths.exclude glob patterns.
"""
import fnmatch
from typing import List


class PathFilter:
    """Evaluates file paths against rule include/exclude path specifications."""

    @classmethod
    def matches(cls, file_path: str, include_patterns: List[str], exclude_patterns: List[str]) -> bool:
        norm_path = file_path.replace("\\", "/")

        # 1. Check excludes first
        for pat in exclude_patterns:
            if fnmatch.fnmatch(norm_path, pat) or fnmatch.fnmatch(norm_path.split("/")[-1], pat):
                return False

        # 2. If includes specified, path must match at least one
        if include_patterns:
            return any(
                fnmatch.fnmatch(norm_path, pat) or fnmatch.fnmatch(norm_path.split("/")[-1], pat)
                for pat in include_patterns
            )

        return True
