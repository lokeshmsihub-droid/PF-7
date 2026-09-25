"""
Common Platform Enumeration (CPE 2.3) Generator.
Produces standard CPE 2.3 identifiers for software packages.
"""
from typing import Optional


class CPEGenerator:
    """Generates standard CPE 2.3 URI and formatted strings."""

    @classmethod
    def generate(
        cls,
        part: str,  # 'a' for application/library, 'o' for operating system, 'h' for hardware
        vendor: str,
        product: str,
        version: str,
        update: str = "*",
        edition: str = "*",
        language: str = "*",
    ) -> str:
        clean_vendor = cls._clean_cpe_field(vendor)
        clean_product = cls._clean_cpe_field(product)
        clean_version = cls._clean_cpe_field(version)

        return f"cpe:2.3:{part}:{clean_vendor}:{clean_product}:{clean_version}:{update}:{edition}:{language}:*:*:*:*"

    @staticmethod
    def _clean_cpe_field(val: str) -> str:
        if not val or val == "*":
            return "*"
        # Lowercase and replace spaces/hyphens
        return val.lower().strip().replace(" ", "_")
