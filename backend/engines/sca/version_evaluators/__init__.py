"""
Ecosystem-aware Version Evaluators Factory.
Provides ecosystem-specific version comparators for:
- npm (SemVer 2.0.0, caret, tilde, pre-releases, compound ranges)
- PyPI / Python (PEP 440, epoch, compatible release ~=, pre/post/dev)
- Go (module SemVer, v prefix, pseudo-versions)
- Maven / Java (ComparableVersion tokens, qualifiers)
- Cargo / Rust (SemVer)
- RubyGems (SemVer, pessimistic operator ~>)
- Debian / RPM / Alpine (generic packaging SemVer)
"""
from typing import Dict
from engines.sca.version_evaluators.base import BaseVersionEvaluator
from engines.sca.version_evaluators.npm import NpmSemVerEvaluator
from engines.sca.version_evaluators.python import PythonPEP440Evaluator
from engines.sca.version_evaluators.golang import GolangSemVerEvaluator
from engines.sca.version_evaluators.maven import MavenVersionEvaluator
from engines.sca.version_evaluators.generic import GenericSemVerEvaluator

_EVALUATORS: Dict[str, BaseVersionEvaluator] = {
    "npm": NpmSemVerEvaluator(),
    "javascript": NpmSemVerEvaluator(),
    "node": NpmSemVerEvaluator(),
    "pypi": PythonPEP440Evaluator(),
    "python": PythonPEP440Evaluator(),
    "golang": GolangSemVerEvaluator(),
    "go": GolangSemVerEvaluator(),
    "maven": MavenVersionEvaluator(),
    "java": MavenVersionEvaluator(),
    "cargo": GenericSemVerEvaluator(),
    "rust": GenericSemVerEvaluator(),
    "rubygems": GenericSemVerEvaluator(),
    "gem": GenericSemVerEvaluator(),
    "ruby": GenericSemVerEvaluator(),
    "debian": GenericSemVerEvaluator(),
    "deb": GenericSemVerEvaluator(),
    "rpm": GenericSemVerEvaluator(),
    "alpine": GenericSemVerEvaluator(),
    "apk": GenericSemVerEvaluator(),
}

_DEFAULT_EVALUATOR = GenericSemVerEvaluator()


def get_version_evaluator(ecosystem: str) -> BaseVersionEvaluator:
    """Return the ecosystem-specific version evaluator."""
    if not ecosystem:
        return _DEFAULT_EVALUATOR
    key = ecosystem.strip().lower()
    return _EVALUATORS.get(key, _DEFAULT_EVALUATOR)
