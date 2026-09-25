"""
Java / Maven & Gradle Ecosystem Cataloger.
Native Java / Maven / Gradle package cataloger.
Parses pom.xml and build.gradle files.
"""
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from ..components.models import CanonicalComponent, PackageLocation
from ..components.purl import PURLGenerator
from ..source.resolver import FileResolver
from .base import CatalogResult


class JavaCataloger:
    """Discovers Java dependencies from pom.xml and Gradle files."""
    name = "java-cataloger"
    ecosystems = ["maven", "java", "gradle"]

    GRADLE_DEP_REGEX = re.compile(
        r"""(?:implementation|api|compile|runtimeOnly|testImplementation)\s*[\('"]+([a-zA-Z0-9_\-\.]+):([a-zA-Z0-9_\-\.]+):([a-zA-Z0-9_\-\.]+)[\)'"]+"""
    )

    def applicable(self, resolver: FileResolver) -> bool:
        return bool(resolver.files_by_glob("pom.xml", "build.gradle*", "gradle.lockfile"))

    def catalog(self, resolver: FileResolver) -> CatalogResult:
        result = CatalogResult()

        for p in resolver.files_by_glob("pom.xml"):
            self._parse_pom(p, resolver, result)

        for p in resolver.files_by_glob("build.gradle*", "gradle.lockfile"):
            self._parse_gradle(p, resolver, result)

        return result

    def _parse_pom(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return

        rel_path = resolver.get_relative_path(path)
        try:
            # Strip default namespace to simplify tag search
            xml_clean = re.sub(r'\sxmlns="[^"]+"', "", text, count=1)
            root = ET.fromstring(xml_clean)
        except Exception:
            return

        for dep in root.findall(".//dependency"):
            group_el = dep.find("groupId")
            art_el = dep.find("artifactId")
            ver_el = dep.find("version")

            if group_el is not None and art_el is not None:
                group_id = (group_el.text or "").strip()
                artifact_id = (art_el.text or "").strip()
                version = (ver_el.text or "").strip() if ver_el is not None else "latest"

                if not group_id or not artifact_id:
                    continue

                full_name = f"{group_id}:{artifact_id}"
                purl = PURLGenerator.generate("maven", full_name, version)
                loc = PackageLocation(file_path=rel_path, line_number=1)

                comp = CanonicalComponent(
                    name=full_name,
                    version=version,
                    ecosystem="maven",
                    package_type="library",
                    purl=purl,
                    locations=[loc],
                    direct=True,
                    found_by=[self.name],
                    metadata={"groupId": group_id, "artifactId": artifact_id},
                )
                result.components.append(comp)

    def _parse_gradle(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return

        rel_path = resolver.get_relative_path(path)
        for line_no, line in enumerate(text.splitlines(), start=1):
            m = self.GRADLE_DEP_REGEX.search(line)
            if m:
                group_id = m.group(1)
                artifact_id = m.group(2)
                version = m.group(3)

                full_name = f"{group_id}:{artifact_id}"
                purl = PURLGenerator.generate("maven", full_name, version)
                loc = PackageLocation(file_path=rel_path, line_number=line_no)

                comp = CanonicalComponent(
                    name=full_name,
                    version=version,
                    ecosystem="maven",
                    package_type="library",
                    purl=purl,
                    locations=[loc],
                    direct=True,
                    found_by=[self.name],
                    metadata={"groupId": group_id, "artifactId": artifact_id},
                )
                result.components.append(comp)
