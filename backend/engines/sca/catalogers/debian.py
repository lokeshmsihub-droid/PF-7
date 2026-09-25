"""
Debian / Ubuntu Package Cataloger.
Native Debian dpkg package cataloger.
Parses /var/lib/dpkg/status package database files.
"""
from pathlib import Path

from ..components.models import CanonicalComponent, PackageLocation
from ..components.purl import PURLGenerator
from ..source.resolver import FileResolver
from .base import CatalogResult


class DebianCataloger:
    """Discovers installed Debian/Ubuntu packages from dpkg status databases."""
    name = "debian-cataloger"
    ecosystems = ["debian", "deb", "ubuntu"]

    def applicable(self, resolver: FileResolver) -> bool:
        return bool(resolver.files_by_glob("*dpkg/status*", "*status.d/*", "var/lib/dpkg/status"))

    def catalog(self, resolver: FileResolver) -> CatalogResult:
        result = CatalogResult()
        dpkg_files = resolver.files_by_glob("*dpkg/status*", "var/lib/dpkg/status")
        for p in dpkg_files:
            self._parse_dpkg_status(p, resolver, result)
        return result

    def _parse_dpkg_status(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return

        rel_path = resolver.get_relative_path(path)
        # Packages are blocks separated by double newlines
        blocks = text.split("\n\n")

        for block in blocks:
            pkg_info = {}
            for line in block.splitlines():
                if ": " in line:
                    k, v = line.split(": ", 1)
                    pkg_info[k.strip().lower()] = v.strip()

            name = pkg_info.get("package")
            version = pkg_info.get("version")
            status = pkg_info.get("status", "")

            # Only catalog installed packages
            if not name or not version or "installed" not in status:
                continue

            arch = pkg_info.get("architecture")
            purl = PURLGenerator.generate("deb", name, version, qualifiers={"arch": arch} if arch else None)
            loc = PackageLocation(file_path=rel_path, line_number=1)

            comp = CanonicalComponent(
                name=name.lower(),
                version=version,
                ecosystem="debian",
                package_type="os",
                purl=purl,
                locations=[loc],
                direct=True,
                found_by=[self.name],
                metadata={
                    "architecture": arch,
                    "source": pkg_info.get("source", name),
                    "maintainer": pkg_info.get("maintainer", ""),
                },
            )
            result.components.append(comp)
