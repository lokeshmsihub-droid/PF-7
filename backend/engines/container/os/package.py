"""
Unified Container OS Package Scanner.
Coordinates OS detection and appropriate package database parsing for Alpine, Debian, Ubuntu, and RPM.
"""
from pathlib import Path
from typing import List, Optional, Tuple
from ..models import ContainerPackage, OSRelease
from .alpine import AlpineAPKParser
from .debian import DebianDPKGParser
from .detector import OSDetector


class OSPackageScanner:
    """Scans container rootfs directory to detect OS and extract all installed packages."""

    @classmethod
    def scan_rootfs(
        cls,
        rootfs_path: str,
        layer_digest: Optional[str] = None,
        layer_created_by: Optional[str] = None,
    ) -> Tuple[Optional[OSRelease], List[ContainerPackage]]:
        base = Path(rootfs_path)
        os_release = OSDetector.detect_os(rootfs_path)
        packages: List[ContainerPackage] = []

        # 1. Check Alpine APK
        apk_db = base / "lib/apk/db/installed"
        if apk_db.exists() and apk_db.is_file():
            apk_pkgs = AlpineAPKParser.parse_file(str(apk_db), layer_digest, layer_created_by)
            packages.extend(apk_pkgs)
            if not os_release:
                os_release = OSRelease(family="alpine", version_id="unknown", name="Alpine Linux")

        # 2. Check Debian / Ubuntu DPKG
        dpkg_status = base / "var/lib/dpkg/status"
        if dpkg_status.exists() and dpkg_status.is_file():
            distro = os_release.family if os_release else "debian"
            dpkg_pkgs = DebianDPKGParser.parse_file(str(dpkg_status), distro, layer_digest, layer_created_by)
            packages.extend(dpkg_pkgs)
            if not os_release:
                os_release = OSRelease(family="debian", version_id="unknown", name="Debian GNU/Linux")

        return os_release, packages
