"""
Go Modules Version Evaluator.
Implements Go module semantic versioning rules:
- Format: vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]
- Pseudo-versions: v0.0.0-yyyymmddhhmmss-abcdefabcdef
- Incompatibles: +incompatible
"""
import re
from typing import List, Optional, Tuple, Union

from engines.sca.version_evaluators.npm import NpmSemVerEvaluator


class GolangSemVerEvaluator(NpmSemVerEvaluator):
    """Ecosystem version evaluator for Go modules."""

    def compare(self, v1: str, v2: str) -> int:
        # Normalize Go version prefixes (strip 'v' prefix if present)
        clean1 = v1.strip().lstrip("v")
        clean2 = v2.strip().lstrip("v")

        # Strip '+incompatible'
        clean1 = clean1.split("+incompatible")[0]
        clean2 = clean2.split("+incompatible")[0]

        return super().compare(clean1, clean2)

    def satisfies(self, version: str, constraint: str) -> bool:
        clean_ver = version.strip().lstrip("v").split("+incompatible")[0]
        clean_con = constraint.replace("v", "").replace("+incompatible", "")
        return super().satisfies(clean_ver, clean_con)
