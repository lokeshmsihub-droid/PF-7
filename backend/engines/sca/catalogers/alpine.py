"""
Alpine Linux (APK) Package Cataloger.
Native Alpine apk package cataloger.
Parses /lib/apk/db/installed package database records.
"""
from pathlib import Path

from ..components.models import CanonicalComponent, PackageLocation
from ..components.purl import PURLGenerator
from ..source.resolver import FileResolver
from .base import CatalogResult


class AlpineCataloger:
    """Discovers Alpine Linux installed packages from apk/db/installed."""
    name = "alpine-cataloger"
    ecosystems = ["alpine", "apk"]

    def applicable(self, resolver: FileResolver) -> bool:
        return bool(resolver.files_by_glob("*apk/db/installed*", "lib/apk/db/installed"))

    def catalog(self, resolver: FileResolver) -> CatalogResult:
        result = CatalogResult()
        apk_files = resolver.files_by_glob("*apk/db/installed*", "lib/apk/db/installed")
        for p in apk_files:
            self._parse_apk_installed(p, resolver, result)
        return result

    def _parse_apk_installed(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return

        rel_path = resolver.get_relative_path(path)
        blocks = text.split("\n\n")

        for block in blocks:
            pkg_info = {}
            for line in block.splitlines():
                if len(line) >= 3 and line[1] == ":":
                    key = line[0]
                    val = line[2:].strip()
                    pkg_info[key] = val

            name = pkg_info.get("P")
            version = pkg_info.get("V")
            if not name or not version:
                continue

            arch = pkg_info.get("A")
            origin = pkg_info.get("o", name)
            license_str = pkg_info.get("L", "")
            licenses = [license_str] if license_str else []

            purl = PURLGenerator.generate("alpine", name, version, qualifiers={"arch": arch} if arch else None)
            loc = PackageLocation(file_path=rel_path, line_number=1)

            comp = CanonicalComponent(
                name=name.lower(),
                version=version,
                ecosystem="alpine",
                package_type="os",
                purl=purl,
                locations=[loc],
                direct=True,
                licenses=licenses,
                found_by=[self.name],
                metadata={
                    "origin": origin,
                    "architecture": arch,
                    "description": pkg_info.get("T", ""),
                },
            )
            result.components.append(comp)
