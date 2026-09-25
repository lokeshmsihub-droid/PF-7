"""
Container OS Detection.
Native implementation of pkg/fanal/analyzer/os.
Identifies distribution family (Alpine, Debian, Ubuntu, RedHat, etc.) from rootfs files.
"""
import re
from pathlib import Path
from typing import Optional
from ..models import OSRelease


class OSDetector:
    """Identifies the operating system from container filesystem artifacts."""

    @classmethod
    def detect_os(cls, rootfs_path: str) -> Optional[OSRelease]:
        base = Path(rootfs_path)

        # 1. /etc/os-release or /usr/lib/os-release
        for rel_path in ["etc/os-release", "usr/lib/os-release"]:
            os_rel_file = base / rel_path
            if os_rel_file.exists() and os_rel_file.is_file():
                try:
                    content = os_rel_file.read_text(encoding="utf-8", errors="ignore")
                    return cls._parse_os_release(content)
                except Exception:
                    pass

        # 2. /etc/alpine-release
        alpine_file = base / "etc/alpine-release"
        if alpine_file.exists() and alpine_file.is_file():
            try:
                ver = alpine_file.read_text(encoding="utf-8", errors="ignore").strip()
                return OSRelease(family="alpine", version_id=ver, name="Alpine Linux", pretty_name=f"Alpine Linux {ver}")
            except Exception:
                pass

        # 3. /etc/debian_version
        debian_file = base / "etc/debian_version"
        if debian_file.exists() and debian_file.is_file():
            try:
                ver = debian_file.read_text(encoding="utf-8", errors="ignore").strip()
                return OSRelease(family="debian", version_id=ver, name="Debian GNU/Linux", pretty_name=f"Debian GNU/Linux {ver}")
            except Exception:
                pass

        # 4. /etc/redhat-release
        redhat_file = base / "etc/redhat-release"
        if redhat_file.exists() and redhat_file.is_file():
            try:
                text = redhat_file.read_text(encoding="utf-8", errors="ignore").strip()
                ver_match = re.search(r"(\d+(\.\d+)?)", text)
                ver = ver_match.group(1) if ver_match else "unknown"
                family = "centos" if "centos" in text.lower() else "redhat"
                return OSRelease(family=family, version_id=ver, name=text, pretty_name=text)
            except Exception:
                pass

        return None

    @classmethod
    def _parse_os_release(cls, content: str) -> OSRelease:
        props = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                props[k.strip().upper()] = v.strip().strip('"\'')

        os_id = props.get("ID", "").lower()
        version_id = props.get("VERSION_ID", "")
        name = props.get("NAME", os_id)
        pretty_name = props.get("PRETTY_NAME", name)

        # Normalize family
        if "alpine" in os_id:
            family = "alpine"
        elif "debian" in os_id:
            family = "debian"
        elif "ubuntu" in os_id:
            family = "ubuntu"
        elif "rhel" in os_id or "redhat" in os_id:
            family = "redhat"
        elif "centos" in os_id:
            family = "centos"
        elif "rocky" in os_id:
            family = "rocky"
        elif "alma" in os_id:
            family = "alma"
        elif "amzn" in os_id or "amazon" in os_id:
            family = "amazon"
        else:
            family = os_id or "unknown"

        return OSRelease(
            family=family,
            version_id=version_id,
            name=name,
            pretty_name=pretty_name,
        )
