"""
Debian and Ubuntu DPKG Package Database Parser.
Native implementation of pkg/fanal/analyzer/pkg/dpkg.
Parses /var/lib/dpkg/status stanzas into normalized ContainerPackage records.
"""
from pathlib import Path
from typing import List, Optional
from ..models import ContainerPackage


class DebianDPKGParser:
    """Parses Debian / Ubuntu DPKG status package database."""

    @classmethod
    def parse_file(
        cls,
        file_path: str,
        distro: str = "debian",
        layer_digest: Optional[str] = None,
        layer_created_by: Optional[str] = None,
    ) -> List[ContainerPackage]:
        path = Path(file_path)
        if not path.exists():
            return []

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
            return cls.parse_content(content, distro, layer_digest, layer_created_by)
        except Exception:
            return []

    @classmethod
    def parse_content(
        cls,
        content: str,
        distro: str = "debian",
        layer_digest: Optional[str] = None,
        layer_created_by: Optional[str] = None,
    ) -> List[ContainerPackage]:
        packages: List[ContainerPackage] = []
        blocks = content.split("\n\n")

        for block in blocks:
            lines = block.splitlines()
            pkg_name = None
            pkg_ver = None
            pkg_arch = ""
            installed = False
            desc_lines = []

            for line in lines:
                if line.startswith("Package:"):
                    pkg_name = line.split(":", 1)[1].strip()
                elif line.startswith("Version:"):
                    pkg_ver = line.split(":", 1)[1].strip()
                elif line.startswith("Architecture:"):
                    pkg_arch = line.split(":", 1)[1].strip()
                elif line.startswith("Status:"):
                    if "installed" in line.lower():
                        installed = True
                elif line.startswith("Description:"):
                    desc_lines.append(line.split(":", 1)[1].strip())

            if pkg_name and pkg_ver and installed:
                packages.append(
                    ContainerPackage(
                        name=pkg_name,
                        version=pkg_ver,
                        distro=distro,
                        architecture=pkg_arch,
                        layer_digest=layer_digest,
                        layer_created_by=layer_created_by,
                        is_os_package=True,
                        description=" ".join(desc_lines) if desc_lines else None,
                    )
                )

        return packages
