"""
Hybrid Analysis Sub-Engine.
Coordinates structural candidate matching and semantic taint verification.
"""
from .evaluator import HybridAnalyzer

__all__ = ["HybridAnalyzer"]
