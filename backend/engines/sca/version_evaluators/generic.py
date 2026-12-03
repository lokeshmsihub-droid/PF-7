"""
Generic SemVer and RPM/Debian fallback version evaluator.
"""
import re
from typing import List, Optional, Tuple

from engines.sca.version_evaluators.npm import NpmSemVerEvaluator


class GenericSemVerEvaluator(NpmSemVerEvaluator):
    """Fallback evaluator supporting standard SemVer range syntax."""
    pass
