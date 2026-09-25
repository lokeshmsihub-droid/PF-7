"""
OS Package Database Parser for Container Images.
Parses Alpine (/lib/apk/db/installed) and Debian (/var/lib/dpkg/status) package databases.
Native vulnerability engine pkg fanal analyzers.
"""
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional


@dataclass
class ContainerOSPackage:
    name: str
    version: str
    distro: str  # alpine, debian, ubuntu
    license: Optional[str] = None
    description: Optional[str] = None


class AlpineAPKParser:
    @staticmethod
    def parse_file(file_path: str) -> List[ContainerOSPackage]:
        path = Path(file_path)
        if not path.exists():
            return []

        packages: List[ContainerOSPackage] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            blocks = content.split("\n\n")
            for block in blocks:
                lines = block.splitlines()
                pkg_name = None
                pkg_ver = None
                pkg_lic = None
                pkg_desc = None

                for line in lines:
                    if line.startswith("P:"):
                        pkg_name = line[2:].strip()
                    elif line.startswith("V:"):
                        pkg_ver = line[2:].strip()
                    elif line.startswith("L:"):
                        pkg_lic = line[2:].strip()
                    elif line.startswith("T:"):
                        pkg_desc = line[2:].strip()

                if pkg_name and pkg_ver:
                    packages.append(
                        ContainerOSPackage(
                            name=pkg_name,
                            version=pkg_ver,
                            distro="alpine",
                            license=pkg_lic,
                            description=pkg_desc,
                        )
                    )
        except Exception:
            pass

        return packages


class DebianDPKGParser:
    @staticmethod
    def parse_file(file_path: str) -> List[ContainerOSPackage]:
        path = Path(file_path)
        if not path.exists():
            return []

        packages: List[ContainerOSPackage] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            blocks = content.split("\n\n")
            for block in blocks:
                lines = block.splitlines()
                pkg_name = None
                pkg_ver = None
                installed = False

                for line in lines:
                    if line.startswith("Package:"):
                        pkg_name = line.split(":", 1)[1].strip()
                    elif line.startswith("Version:"):
                        pkg_ver = line.split(":", 1)[1].strip()
                    elif line.startswith("Status:"):
                        if "installed" in line:
                            installed = True

                if pkg_name and pkg_ver and installed:
                    packages.append(
                        ContainerOSPackage(
                            name=pkg_name,
                            version=pkg_ver,
                            distro="debian",
                        )
                    )
        except Exception:
            pass

        return packages
