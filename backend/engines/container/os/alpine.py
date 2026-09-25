"""
Alpine Linux APK Package Database Parser.
Native implementation of pkg/fanal/analyzer/pkg/apk.
Parses /lib/apk/db/installed into normalized ContainerPackage records.
"""
from pathlib import Path
from typing import List, Optional
from ..models import ContainerPackage


class AlpineAPKParser:
    """Parses Alpine APK installed package database."""

    @classmethod
    def parse_file(
        cls,
        file_path: str,
        layer_digest: Optional[str] = None,
        layer_created_by: Optional[str] = None,
    ) -> List[ContainerPackage]:
        path = Path(file_path)
        if not path.exists():
            return []

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
            return cls.parse_content(content, layer_digest, layer_created_by)
        except Exception:
            return []

    @classmethod
    def parse_content(
        cls,
        content: str,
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
            pkg_lic = None
            pkg_desc = None

            for line in lines:
                if line.startswith("P:"):
                    pkg_name = line[2:].strip()
                elif line.startswith("V:"):
                    pkg_ver = line[2:].strip()
                elif line.startswith("A:"):
                    pkg_arch = line[2:].strip()
                elif line.startswith("L:"):
                    pkg_lic = line[2:].strip()
                elif line.startswith("T:"):
                    pkg_desc = line[2:].strip()

            if pkg_name and pkg_ver:
                packages.append(
                    ContainerPackage(
                        name=pkg_name,
                        version=pkg_ver,
                        distro="alpine",
                        architecture=pkg_arch,
                        layer_digest=layer_digest,
                        layer_created_by=layer_created_by,
                        is_os_package=True,
                        license=pkg_lic,
                        description=pkg_desc,
                    )
                )

        return packages
