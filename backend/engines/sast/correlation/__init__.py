"""
Finding Correlation Sub-Engine.
Correlates and deduplicates structural pattern hits and semantic dataflow findings.
"""
from .correlator import FindingCorrelator

__all__ = ["FindingCorrelator"]
