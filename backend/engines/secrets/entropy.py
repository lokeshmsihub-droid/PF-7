"""
Shannon Entropy Algorithm for Secret Detection.
Calculates the information entropy (in bits) of candidate secret strings.
"""
from engines.secrets.analysis.entropy import shannon_entropy

__all__ = ["shannon_entropy"]
