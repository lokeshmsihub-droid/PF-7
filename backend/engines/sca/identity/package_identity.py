"""
Exact Package Identity and PURL Resolver for Native SCA.
Prevents cross-ecosystem collisions (e.g. npm 'express' vs pypi 'express')
and namespace ambiguities by enforcing canonical package coordinates.
"""
from dataclasses import dataclass
import re
from typing import Optional
from urllib.parse import quote, unquote


@dataclass(frozen=True)
class PackageIdentity:
    """Canonical identity of a software dependency."""
    ecosystem: str
    package_name: str
    installed_version: str
    namespace: Optional[str] = None
    purl: str = ""

    @classmethod
    def create(
        cls,
        ecosystem: str,
        package_name: str,
        installed_version: str,
        namespace: Optional[str] = None,
        purl: Optional[str] = None,
    ) -> "PackageIdentity":
        """Create a normalized PackageIdentity instance."""
        eco = cls.normalize_ecosystem(ecosystem)
        clean_ver = (installed_version or "").strip()

        # Handle namespace inside package_name if not explicitly provided
        ns = namespace
        name = package_name.strip()
        if not ns:
            if eco == "npm" and name.startswith("@") and "/" in name:
                ns, name = name.split("/", 1)
            elif eco == "maven" and ":" in name:
                ns, name = name.split(":", 1)

        name = cls.normalize_package_name(eco, name)
        if ns:
            ns = ns.strip()

        # Generate PURL if missing
        final_purl = purl or cls.build_purl(eco, name, clean_ver, ns)

        return cls(
            ecosystem=eco,
            package_name=name,
            installed_version=clean_ver,
            namespace=ns,
            purl=final_purl,
        )

    @classmethod
    def from_purl(cls, purl_str: str) -> "PackageIdentity":
        """
        Parse PackageIdentity from standard PURL string:
        e.g. pkg:npm/%40angular/core@16.0.0 or pkg:pypi/requests@2.31.0
        """
        clean = (purl_str or "").strip()
        if not clean.startswith("pkg:"):
            raise ValueError(f"Invalid purl string: {purl_str}")

        rest = clean[4:]  # strip 'pkg:'
        # Extract qualifiers/subpath if present
        if "?" in rest:
            rest, _ = rest.split("?", 1)
        if "#" in rest:
            rest, _ = rest.split("#", 1)

        # Split version
        version = ""
        if "@" in rest:
            rest, version = rest.rsplit("@", 1)

        parts = rest.split("/")
        eco_type = parts[0]
        ns = None
        if len(parts) == 2:
            pkg_name = unquote(parts[1])
        elif len(parts) >= 3:
            ns = unquote(parts[1])
            pkg_name = unquote(parts[2])
        else:
            pkg_name = unquote(parts[0])

        return cls.create(
            ecosystem=eco_type,
            package_name=pkg_name,
            installed_version=version,
            namespace=ns,
            purl=clean,
        )

    @staticmethod
    def normalize_ecosystem(ecosystem: str) -> str:
        """Map common synonyms to standard ecosystem names."""
        eco = (ecosystem or "").strip().lower()
        mapping = {
            "node": "npm",
            "javascript": "npm",
            "js": "npm",
            "python": "pypi",
            "pip": "pypi",
            "go": "golang",
            "java": "maven",
            "jvm": "maven",
            "rust": "cargo",
            "ruby": "rubygems",
            "gem": "rubygems",
            "deb": "debian",
            "apk": "alpine",
        }
        return mapping.get(eco, eco)

    @staticmethod
    def normalize_package_name(ecosystem: str, name: str) -> str:
        """Normalizes package name according to ecosystem conventions."""
        clean = name.strip()
        if ecosystem == "npm":
            return clean.lower()
        elif ecosystem == "pypi":
            # PEP 503 normalization: lowercase and replace '.' and '_' with '-'
            return re.sub(r"[-_.]+", "-", clean).lower()
        elif ecosystem in {"debian", "alpine", "rpm"}:
            return clean.lower()
        return clean

    @staticmethod
    def build_purl(ecosystem: str, package_name: str, version: str, namespace: Optional[str] = None) -> str:
        """Construct canonical package-url (PURL)."""
        eco = PackageIdentity.normalize_ecosystem(ecosystem)
        if namespace:
            encoded_ns = quote(namespace, safe="")
            encoded_pkg = quote(package_name, safe="")
            base = f"pkg:{eco}/{encoded_ns}/{encoded_pkg}"
        else:
            encoded_pkg = quote(package_name, safe="")
            base = f"pkg:{eco}/{encoded_pkg}"

        if version:
            return f"{base}@{quote(version, safe='')}"
        return base

    def matches_advisory_package(self, advisory_ecosystem: str, advisory_package: str) -> bool:
        """
        Strict package identity matching:
        Verifies both ecosystem and canonical package name match.
        """
        if self.ecosystem != self.normalize_ecosystem(advisory_ecosystem):
            return False

        norm_adv_name = self.normalize_package_name(self.ecosystem, advisory_package)
        return self.package_name == norm_adv_name or f"{self.namespace}/{self.package_name}" == advisory_package.lower()
