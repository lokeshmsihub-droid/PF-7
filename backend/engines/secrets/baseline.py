"""
Baseline Suppression Manager.
Suppresses known historical findings using fingerprint or location matching.
"""
from engines.secrets.suppression.baseline import BaselineManager

__all__ = ["BaselineManager"]
