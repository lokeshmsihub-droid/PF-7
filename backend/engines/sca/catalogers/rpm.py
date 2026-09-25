"""
Red Hat / RPM Package Cataloger.
Native RedHat / RPM package cataloger.
Discovers RPM packages from RPM manifests and database text exports.
"""
import re
from pathlib import Path

from ..components.models import CanonicalComponent, PackageLocation
from ..components.purl import PURLGenerator
from ..source.resolver import FileResolver
from .base import CatalogResult


class RpmCataloger:
    """Discovers RPM packages from manifests and package listings."""
    name = "rpm-cataloger"
    ecosystems = ["rpm", "redhat", "centos", "fedora"]

    RPM_LINE_REGEX = re.compile(r"^([a-zA-Z0-9_\-\.\+]+)-([0-9]+[a-zA-Z0-9_\-\.\+]*)-([a-zA-Z0-9_\-\.\+]+)\.([a-zA-Z0-9_]+)")

    def applicable(self, resolver: FileResolver) -> bool:
        return bool(resolver.files_by_glob("*rpm*manifest*", "*rpm*list*", "var/lib/rpm/*", "*.rpm"))

    def catalog(self, resolver: FileResolver) -> CatalogResult:
        result = CatalogResult()
        files = resolver.files_by_glob("*rpm*manifest*", "*rpm*list*", "var/lib/rpm/*manifest*")
        for p in files:
            self._parse_rpm_manifest(p, resolver, result)
        return result

    def _parse_rpm_manifest(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return

        rel_path = resolver.get_relative_path(path)
        for line_no, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            # Format: name-version-release.arch
            m = self.RPM_LINE_REGEX.match(line)
            if m:
                name = m.group(1).lower()
                version = f"{m.group(2)}-{m.group(3)}"
                arch = m.group(4)

                purl = PURLGenerator.generate("rpm", name, version, qualifiers={"arch": arch})
                loc = PackageLocation(file_path=rel_path, line_number=line_no)

                comp = CanonicalComponent(
                    name=name,
                    version=version,
                    ecosystem="rpm",
                    package_type="os",
                    purl=purl,
                    locations=[loc],
                    direct=True,
                    found_by=[self.name],
                    metadata={"architecture": arch},
                )
                result.components.append(comp)
