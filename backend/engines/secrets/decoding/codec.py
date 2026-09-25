"""
Recursive Multi-Codec Decoder.
Discovers and extracts Base64, Hexadecimal, URL percent-encoded, and Unicode escaped tokens
while generating EncodedSegment mappings.
"""
import base64
import binascii
import re
import urllib.parse
from typing import List
from engines.secrets.decoding.segment import EncodedSegment

BASE64_REGEX = re.compile(r"(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
HEX_REGEX = re.compile(r"\b[0-9a-fA-F]{16,}\b")
UNICODE_REGEX = re.compile(r"(?:\\u[0-9a-fA-F]{4}){2,}")


class SecretDecoder:
    @staticmethod
    def decode_text(text: str, max_depth: int = 2) -> List[EncodedSegment]:
        """
        Recursively unpacks encoded segments up to max_depth passes,
        recording coordinate spans.
        """
        segments: List[EncodedSegment] = []
        current = text

        for depth in range(1, max_depth + 1):
            found_any = False

            # 1. Base64
            for m in BASE64_REGEX.finditer(current):
                raw = m.group(0)
                try:
                    padded = raw + "=" * (-len(raw) % 4)
                    decoded_bytes = base64.b64decode(padded, validate=True)
                    decoded_str = decoded_bytes.decode("utf-8", errors="ignore")
                    if decoded_str and any(c.isalnum() for c in decoded_str):
                        seg = EncodedSegment(
                            raw_segment=raw,
                            decoded_text=decoded_str,
                            encoding_type="base64",
                            original_start_col=m.start() + 1,
                            original_end_col=m.end() + 1,
                            depth=depth,
                        )
                        segments.append(seg)
                        found_any = True
                except Exception:
                    pass

            # 2. Hexadecimal
            for m in HEX_REGEX.finditer(current):
                raw = m.group(0)
                if len(raw) % 2 == 0:
                    try:
                        decoded_bytes = binascii.unhexlify(raw)
                        decoded_str = decoded_bytes.decode("utf-8", errors="ignore")
                        if decoded_str and any(c.isalnum() for c in decoded_str):
                            seg = EncodedSegment(
                                raw_segment=raw,
                                decoded_text=decoded_str,
                                encoding_type="hex",
                                original_start_col=m.start() + 1,
                                original_end_col=m.end() + 1,
                                depth=depth,
                            )
                            segments.append(seg)
                            found_any = True
                    except Exception:
                        pass

            # 3. URL Percent-Encoding
            if "%" in current:
                try:
                    unquoted = urllib.parse.unquote(current)
                    if unquoted != current:
                        seg = EncodedSegment(
                            raw_segment=current,
                            decoded_text=unquoted,
                            encoding_type="url_percent",
                            original_start_col=1,
                            original_end_col=len(current) + 1,
                            depth=depth,
                        )
                        segments.append(seg)
                        found_any = True
                except Exception:
                    pass

            # 4. Unicode Escapes
            for m in UNICODE_REGEX.finditer(current):
                raw = m.group(0)
                try:
                    decoded_str = raw.encode("utf-8").decode("unicode_escape")
                    seg = EncodedSegment(
                        raw_segment=raw,
                        decoded_text=decoded_str,
                        encoding_type="unicode",
                        original_start_col=m.start() + 1,
                        original_end_col=m.end() + 1,
                        depth=depth,
                    )
                    segments.append(seg)
                    found_any = True
                except Exception:
                    pass

            if not found_any or not segments:
                break
            current = segments[-1].decoded_text

        return segments
