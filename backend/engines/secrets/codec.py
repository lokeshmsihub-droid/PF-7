"""
Recursive Multi-Codec Decoder.
Discovers and extracts Base64, Hexadecimal, URL percent-encoded, and Unicode escaped tokens.
"""
from engines.secrets.decoding.codec import SecretDecoder
from engines.secrets.decoding.segment import EncodedSegment, Range

# Backward compatibility alias
DecodedSegment = EncodedSegment

__all__ = ["SecretDecoder", "EncodedSegment", "DecodedSegment", "Range"]
