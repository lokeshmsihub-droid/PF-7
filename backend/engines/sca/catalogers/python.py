"""
Python Ecosystem Cataloger.
Native Python / pip / poetry package cataloger.
Parses requirements.txt, poetry.lock, Pipfile.lock, and pyproject.toml.
"""
import re
import tomllib
from pathlib import Path
from typing import List

from ..components.models import CanonicalComponent, ComponentRelationship, PackageLocation
from ..components.purl import PURLGenerator
from ..source.resolver import FileResolver
from .base import CatalogResult


class PythonCataloger:
    """Discovers Python packages from lockfiles and manifests."""
    name = "python-cataloger"
    ecosystems = ["pypi", "python"]

    REQ_REGEX = re.compile(r"^([a-zA-Z0-9_\-\.]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|>|<)\s*([a-zA-Z0-9_\-\.]+)")

    def applicable(self, resolver: FileResolver) -> bool:
        return bool(
            resolver.files_by_glob(
                "poetry.lock",
                "requirements*.txt",
                "Pipfile.lock",
                "pyproject.toml",
            )
        )

    def catalog(self, resolver: FileResolver) -> CatalogResult:
        result = CatalogResult()

        # 1. poetry.lock
        for p in resolver.files_by_glob("poetry.lock"):
            self._parse_poetry_lock(p, resolver, result)

        # 2. requirements.txt / requirements-*.txt
        for p in resolver.files_by_glob("requirements*.txt"):
            self._parse_requirements(p, resolver, result)

        # 3. Pipfile.lock
        for p in resolver.files_by_glob("Pipfile.lock"):
            self._parse_pipfile_lock(p, resolver, result)

        return result

    def _parse_poetry_lock(self, path: Path, resolver: FileResolver, result: CatalogResult):
        content = resolver.read_bytes(path)
        if not content:
            return
        try:
            data = tomllib.loads(content.decode("utf-8", errors="ignore"))
        except Exception:
            return

        rel_path = resolver.get_relative_path(path)
        packages = data.get("package", [])
        for pkg in packages:
            name = pkg.get("name")
            version = pkg.get("version")
            if not name or not version:
                continue

            deps: List[str] = []
            raw_deps = pkg.get("dependencies", {})
            if isinstance(raw_deps, dict):
                deps.extend(raw_deps.keys())

            clean_name = name.lower()
            purl = PURLGenerator.generate("pypi", clean_name, version)
            loc = PackageLocation(file_path=rel_path, line_number=1)

            comp = CanonicalComponent(
                name=clean_name,
                version=version,
                ecosystem="pypi",
                package_type="library",
                purl=purl,
                locations=[loc],
                direct=True,
                dependencies=deps,
                found_by=[self.name],
                metadata={"description": pkg.get("description", "")},
            )
            result.components.append(comp)

    def _parse_requirements(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return

        rel_path = resolver.get_relative_path(path)
        for line_no, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            m = self.REQ_REGEX.match(line)
            if m:
                clean_name = m.group(1).lower()
                version = m.group(2)
                purl = PURLGenerator.generate("pypi", clean_name, version)
                loc = PackageLocation(file_path=rel_path, line_number=line_no)

                comp = CanonicalComponent(
                    name=clean_name,
                    version=version,
                    ecosystem="pypi",
                    package_type="library",
                    purl=purl,
                    locations=[loc],
                    direct=True,
                    found_by=[self.name],
                )
                result.components.append(comp)

    def _parse_pipfile_lock(self, path: Path, resolver: FileResolver, result: CatalogResult):
        import json
        text = resolver.read_text(path)
        if not text:
            return
        try:
            data = json.loads(text)
        except Exception:
            return

        rel_path = resolver.get_relative_path(path)
        for section in ("default", "develop"):
            pkgs = data.get(section, {})
            for name, details in pkgs.items():
                ver_spec = details.get("version", "")
                version = ver_spec.lstrip("=")
                if not version:
                    continue
                clean_name = name.lower()
                purl = PURLGenerator.generate("pypi", clean_name, version)
                loc = PackageLocation(file_path=rel_path, line_number=1)

                comp = CanonicalComponent(
                    name=clean_name,
                    version=version,
                    ecosystem="pypi",
                    package_type="library",
                    purl=purl,
                    locations=[loc],
                    direct=True,
                    found_by=[self.name],
                )
                result.components.append(comp)
