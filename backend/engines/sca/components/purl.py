"""
Package URL (PURL) Generator.
Compliant with the purl-spec standard (https://github.com/package-url/purl-spec).
"""
import urllib.parse
from typing import Optional


class PURLGenerator:
    """Generates standard Package URLs for open-source and operating system packages."""

    @classmethod
    def generate(
        cls,
        ecosystem: str,
        name: str,
        version: str,
        namespace: Optional[str] = None,
        qualifiers: Optional[dict] = None,
    ) -> str:
        eco = ecosystem.lower().strip()
        clean_name = name.strip()
        clean_version = version.strip()

        # Map internal ecosystem names to purl types
        eco_map = {
            "pypi": "pypi",
            "python": "pypi",
            "npm": "npm",
            "javascript": "npm",
            "node": "npm",
            "golang": "golang",
            "go": "golang",
            "maven": "maven",
            "java": "maven",
            "gradle": "maven",
            "debian": "deb",
            "deb": "deb",
            "ubuntu": "deb",
            "alpine": "alpine",
            "apk": "alpine",
            "rpm": "rpm",
            "redhat": "rpm",
            "centos": "rpm",
        }
        purl_type = eco_map.get(eco, eco)

        # Handle scoped packages (e.g. @types/node)
        if purl_type == "npm" and clean_name.startswith("@") and "/" in clean_name:
            parts = clean_name.split("/", 1)
            namespace = parts[0]
            clean_name = parts[1]

        # Handle Maven groupId/artifactId
        if purl_type == "maven" and ":" in clean_name:
            parts = clean_name.split(":", 1)
            namespace = parts[0]
            clean_name = parts[1]

        # Format base PURL
        safe_chars = "/"
        if namespace:
            purl = f"pkg:{purl_type}/{urllib.parse.quote(namespace, safe=safe_chars)}/{urllib.parse.quote(clean_name, safe=safe_chars)}@{clean_version}"
        else:
            purl = f"pkg:{purl_type}/{urllib.parse.quote(clean_name, safe=safe_chars)}@{clean_version}"

        if qualifiers:
            q_strs = [f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in sorted(qualifiers.items())]
            purl += "?" + "&".join(q_strs)

        return purl
