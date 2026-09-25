"""
Decoding & Coordinate Translation Subsystem.
Unpacks encoded credentials (Base64, Hex, URL, Unicode) and translates decoded offsets back to original source spans.
"""
from engines.secrets.decoding.segment import EncodedSegment, Range
from engines.secrets.decoding.codec import SecretDecoder

__all__ = ["EncodedSegment", "Range", "SecretDecoder"]
