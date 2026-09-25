"""
Shannon Entropy Algorithm for Secret Detection.
Calculates the information entropy (in bits) of candidate secret strings.
"""
import math
from collections import Counter


def shannon_entropy(data: str) -> float:
    """
    Computes Shannon Entropy:
    H(X) = -sum(P(x) * log2(P(x)))
    Higher entropy indicates higher randomness (cryptographic keys vs natural language words).
    """
    if not data:
        return 0.0

    length = len(data)
    inv_len = 1.0 / float(length)
    counts = Counter(data)

    entropy = 0.0
    for count in counts.values():
        freq = float(count) * inv_len
        entropy -= freq * math.log2(freq)

    return entropy
