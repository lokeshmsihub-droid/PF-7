"""
Native Secrets Engine Package.
Exports master NativeSecretEngine and core subcomponents.
"""
from engines.secrets.engine import NativeSecretEngine
from engines.secrets.conditions.rule import SecretRule, SecretRuleLoader
from engines.secrets.analysis.entropy import shannon_entropy
from engines.secrets.decoding.codec import SecretDecoder
from engines.secrets.suppression.baseline import BaselineManager

__all__ = [
    "NativeSecretEngine",
    "SecretRule",
    "SecretRuleLoader",
    "shannon_entropy",
    "SecretDecoder",
    "BaselineManager",
]
