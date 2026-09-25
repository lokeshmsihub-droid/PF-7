"""
Suppression & Deduplication Subsystem.
Provides allowlist checks, baseline & .gitleaksignore filters, and specific-vs-generic rule deduplication.
"""
from engines.secrets.suppression.allowlist import AllowlistEvaluator
from engines.secrets.suppression.baseline import BaselineManager
from engines.secrets.suppression.deduplicator import SecretDeduplicator

__all__ = [
    "AllowlistEvaluator",
    "BaselineManager",
    "SecretDeduplicator",
]
