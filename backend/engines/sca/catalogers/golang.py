"""
Golang Ecosystem Cataloger.
Native Go modules package cataloger.
Parses go.mod and go.sum files without requiring the Go compiler.
"""
import re
from pathlib import Path

from ..components.models import CanonicalComponent, PackageLocation
from ..components.purl import PURLGenerator
from ..source.resolver import FileResolver
from .base import CatalogResult


class GolangCataloger:
    """Discovers Go module dependencies from go.mod and go.sum."""
    name = "golang-cataloger"
    ecosystems = ["golang", "go"]

    GO_SUM_REGEX = re.compile(r"^([^\s]+)\s+([^\s]+)(?:/go\.mod)?\s+h1:[^\s]+")

    def applicable(self, resolver: FileResolver) -> bool:
        return bool(resolver.files_by_glob("go.mod", "go.sum"))

    def catalog(self, resolver: FileResolver) -> CatalogResult:
        result = CatalogResult()

        # Prioritize go.sum for exact locked versions
        go_sums = resolver.files_by_glob("go.sum")
        if go_sums:
            for p in go_sums:
                self._parse_go_sum(p, resolver, result)
        else:
            for p in resolver.files_by_glob("go.mod"):
                self._parse_go_mod(p, resolver, result)

        return result

    def _parse_go_sum(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return

        rel_path = resolver.get_relative_path(path)
        seen_modules = set()

        for line_no, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            m = self.GO_SUM_REGEX.match(line)
            if m:
                mod_name = m.group(1)
                raw_ver = m.group(2)
                if raw_ver.endswith("/go.mod"):
                    raw_ver = raw_ver[:-7]
                version = raw_ver.lstrip("v")
                key = (mod_name, version)
                if key in seen_modules:
                    continue
                seen_modules.add(key)

                purl = PURLGenerator.generate("golang", mod_name, version)
                loc = PackageLocation(file_path=rel_path, line_number=line_no)

                comp = CanonicalComponent(
                    name=mod_name,
                    version=version,
                    ecosystem="golang",
                    package_type="library",
                    purl=purl,
                    locations=[loc],
                    direct=True,
                    found_by=[self.name],
                )
                result.components.append(comp)

    def _parse_go_mod(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return

        rel_path = resolver.get_relative_path(path)
        in_require = False

        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("//"):
                continue

            if stripped.startswith("require ("):
                in_require = True
                continue
            elif in_require and stripped == ")":
                in_require = False
                continue

            if in_require or stripped.startswith("require "):
                parts = stripped.replace("require", "").strip().split()
                if len(parts) >= 2:
                    mod_name = parts[0]
                    version = parts[1].lstrip("v")
                    is_indirect = "// indirect" in stripped

                    purl = PURLGenerator.generate("golang", mod_name, version)
                    loc = PackageLocation(file_path=rel_path, line_number=line_no)

                    comp = CanonicalComponent(
                        name=mod_name,
                        version=version,
                        ecosystem="golang",
                        package_type="library",
                        purl=purl,
                        locations=[loc],
                        direct=not is_indirect,
                        transitive=is_indirect,
                        found_by=[self.name],
                    )
                    result.components.append(comp)
