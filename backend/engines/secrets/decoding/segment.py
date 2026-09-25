"""
Coordinate Translation and Encoded Segment Mapping.
Preserves character offsets between decoded representation and original source files.
"""
from dataclasses import dataclass


@dataclass
class Range:
    start: int
    end: int

    def overlaps(self, other: "Range") -> bool:
        return self.start < other.end and other.start < self.end

    def contains(self, other: "Range") -> bool:
        return self.start <= other.start and other.end <= self.end


@dataclass
class EncodedSegment:
    raw_segment: str
    decoded_text: str
    encoding_type: str  # "base64", "hex", "url_percent", "unicode"
    original_start_col: int
    original_end_col: int
    depth: int = 1

    def translate_column(self, decoded_col_offset: int) -> int:
        """Map character offset within decoded_text back to column in the original line."""
        if self.encoding_type == "base64":
            # 3 bytes of decoded text correspond to 4 characters of Base64
            ratio = 4.0 / 3.0
            return self.original_start_col + int(decoded_col_offset * ratio)
        elif self.encoding_type == "hex":
            # 1 byte of decoded text corresponds to 2 characters of Hex
            return self.original_start_col + (decoded_col_offset * 2)
        elif self.encoding_type == "url_percent":
            # Rough approximation or identity
            return self.original_start_col + decoded_col_offset
        elif self.encoding_type == "unicode":
            return self.original_start_col + (decoded_col_offset * 6)
        return self.original_start_col + decoded_col_offset
