"""
Lockfile and Manifest Parsers for Native SBOM Generation.
Extracts normalized software components from Poetry, Pip, NPM, and Go files without executing code.
"""
import json
import re
import tomllib
from pathlib import Path
from typing import List
from engines.sbom.model import SBOMComponent


class PoetryLockParser:
    @staticmethod
    def parse(file_path: str) -> List[SBOMComponent]:
        path = Path(file_path)
        if not path.exists():
            return []

        try:
            with open(path, "rb") as f:
                data = tomllib.load(f)
        except Exception:
            return []

        components: List[SBOMComponent] = []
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

            components.append(
                SBOMComponent(
                    name=name.lower(),
                    version=version,
                    ecosystem="pypi",
                    direct=True,
                    locations=[str(path.name)],
                    dependencies=deps,
                )
            )

        return components


class RequirementsParser:
    REQ_REGEX = re.compile(r"^([a-zA-Z0-9_\-\.]+)\s*(?:==|>=|<=|~=|>|<)\s*([a-zA-Z0-9_\-\.]+)")

    @staticmethod
    def parse(file_path: str) -> List[SBOMComponent]:
        path = Path(file_path)
        if not path.exists():
            return []

        components: List[SBOMComponent] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith("-"):
                        continue
                    m = RequirementsParser.REQ_REGEX.match(line)
                    if m:
                        name, version = m.group(1).lower(), m.group(2)
                        components.append(
                            SBOMComponent(
                                name=name,
                                version=version,
                                ecosystem="pypi",
                                direct=True,
                                locations=[str(path.name)],
                            )
                        )
        except Exception:
            pass

        return components


class PackageJsonLockParser:
    @staticmethod
    def parse(file_path: str) -> List[SBOMComponent]:
        path = Path(file_path)
        if not path.exists():
            return []

        components: List[SBOMComponent] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)

            # Check npm lockfile v2 / v3
            packages = data.get("packages", {})
            for pkg_path, pkg_info in packages.items():
                if not pkg_path:
                    continue  # root project
                name = pkg_info.get("name") or pkg_path.replace("node_modules/", "")
                version = pkg_info.get("version")
                if name and version:
                    components.append(
                        SBOMComponent(
                            name=name.lower(),
                            version=version,
                            ecosystem="npm",
                            direct=not pkg_path.startswith("node_modules/"),
                            locations=[str(path.name)],
                        )
                    )
        except Exception:
            pass

        return components
