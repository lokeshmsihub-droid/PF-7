"""
JavaScript / NPM Ecosystem Cataloger.
Native JavaScript / npm package cataloger.
Parses package-lock.json (v1, v2, v3), yarn.lock, and package.json.
"""
import json
import re
from pathlib import Path
from typing import Dict

from engines.sca.components.models import CanonicalComponent, PackageLocation
from engines.sca.components.purl import PURLGenerator
from engines.sca.source.resolver import FileResolver
from .base import CatalogResult


class NpmCataloger:
    """Discovers Node.js and NPM packages from lockfiles and manifests."""
    name = "npm-cataloger"
    ecosystems = ["npm", "javascript"]

    def applicable(self, resolver: FileResolver) -> bool:
        return bool(
            resolver.files_by_glob(
                "package-lock.json",
                "yarn.lock",
                "package.json",
            )
        )

    def catalog(self, resolver: FileResolver) -> CatalogResult:
        result = CatalogResult()

        # 1. package-lock.json
        for p in resolver.files_by_glob("package-lock.json"):
            self._parse_package_lock(p, resolver, result)

        # 2. yarn.lock
        for p in resolver.files_by_glob("yarn.lock"):
            self._parse_yarn_lock(p, resolver, result)

        return result

    def _parse_package_lock(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return
        try:
            data = json.loads(text)
        except Exception:
            return

        rel_path = resolver.get_relative_path(path)

        # Build fast line index for real-time location mapping in lockfiles
        line_map = {}
        for idx, line_str in enumerate(text.splitlines(), start=1):
            s = line_str.strip()
            if '"node_modules/' in s:
                try:
                    p_name = s.split('"node_modules/')[1].split('"')[0]
                    if p_name.lower() not in line_map:
                        line_map[p_name.lower()] = idx
                except Exception:
                    pass
            elif s.startswith('"') and '": {' in s:
                try:
                    p_name = s.split('"')[1]
                    if p_name.lower() not in line_map and p_name != "packages":
                        line_map[p_name.lower()] = idx
                except Exception:
                    pass

        # Handle npm lockfile v2 / v3 (packages dict)
        packages = data.get("packages", {})
        if packages:
            for pkg_path, pkg_info in packages.items():
                if not pkg_path:
                    continue  # Root project entry
                name = pkg_info.get("name") or (pkg_path.split("node_modules/")[-1] if "node_modules/" in pkg_path else pkg_path)
                version = pkg_info.get("version")
                if not name or not version:
                    continue

                is_direct = not pkg_path.startswith("node_modules/") or pkg_path.count("node_modules") == 1
                purl = PURLGenerator.generate("npm", name, version)
                line_no = line_map.get(name.lower(), line_map.get(pkg_path.lower(), 1))
                loc = PackageLocation(file_path=rel_path, line_number=line_no)

                comp = CanonicalComponent(
                    name=name.lower(),
                    version=version,
                    ecosystem="npm",
                    package_type="library",
                    purl=purl,
                    locations=[loc],
                    direct=is_direct,
                    transitive=not is_direct,
                    found_by=[self.name],
                    metadata={"integrity": pkg_info.get("integrity", "")},
                )
                result.components.append(comp)
            return

        # Handle npm lockfile v1 (dependencies dict)
        deps = data.get("dependencies", {})
        self._recurse_v1_deps(deps, rel_path, is_direct=True, result=result, line_map=line_map)

    def _recurse_v1_deps(self, deps: Dict, rel_path: str, is_direct: bool, result: CatalogResult, line_map: Dict = None):
        line_map = line_map or {}
        for name, info in deps.items():
            version = info.get("version")
            if not version:
                continue
            purl = PURLGenerator.generate("npm", name, version)
            line_no = line_map.get(name.lower(), 1)
            loc = PackageLocation(file_path=rel_path, line_number=line_no)

            comp = CanonicalComponent(
                name=name.lower(),
                version=version,
                ecosystem="npm",
                package_type="library",
                purl=purl,
                locations=[loc],
                direct=is_direct,
                transitive=not is_direct,
                found_by=[self.name],
            )
            result.components.append(comp)

            # Recurse child dependencies
            child_deps = info.get("dependencies")
            if isinstance(child_deps, dict):
                self._recurse_v1_deps(child_deps, rel_path, is_direct=False, result=result)

    def _parse_yarn_lock(self, path: Path, resolver: FileResolver, result: CatalogResult):
        text = resolver.read_text(path)
        if not text:
            return

        rel_path = resolver.get_relative_path(path)
        # Parse yarn lock blocks e.g. "lodash@^4.17.0":\n  version "4.17.21"
        current_name = None
        for line in text.splitlines():
            line_str = line.strip()
            if not line_str or line_str.startswith("#"):
                continue

            # Header line e.g. "lodash@^4.17.0":
            if line_str.endswith(":") and "@" in line_str:
                header = line_str.rstrip(":").strip("\"'")
                # Split at first @ if not scoped, or second @ if scoped
                if header.startswith("@"):
                    parts = header[1:].split("@", 1)
                    current_name = "@" + parts[0]
                else:
                    current_name = header.split("@", 1)[0]
            elif current_name and line_str.startswith("version "):
                ver_val = line_str.replace("version", "").strip(" \"'")
                purl = PURLGenerator.generate("npm", current_name, ver_val)
                loc = PackageLocation(file_path=rel_path, line_number=1)

                comp = CanonicalComponent(
                    name=current_name.lower(),
                    version=ver_val,
                    ecosystem="npm",
                    package_type="library",
                    purl=purl,
                    locations=[loc],
                    direct=True,
                    found_by=[self.name],
                )
                result.components.append(comp)
                current_name = None
