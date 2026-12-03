"""
Web & Client-side Script Cataloger.
Identifies third-party CDN dependencies and vendor libraries in HTML files and asset directories.
Constructs CanonicalComponent entries for SCA vulnerability matching and SBOM software inventory.
"""
import re
from pathlib import Path
from typing import Dict, List, Optional

from engines.sca.components.models import CanonicalComponent, PackageLocation
from engines.sca.components.purl import PURLGenerator
from engines.sca.source.resolver import FileResolver
from .base import CatalogResult


class WebCataloger:
    """Discovers client-side web components from HTML scripts and vendor assets."""
    name = "web-cataloger"
    ecosystems = ["npm", "javascript", "web"]

    SCRIPT_SRC_RE = re.compile(r'<script\b[^>]*\bsrc=["\']([^"\']+)["\']', re.IGNORECASE)

    # Known CDN libraries pattern extraction
    KNOWN_CDN_PATTERNS = [
        (re.compile(r"jquery[-.]([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min)?\.js", re.I), "jquery"),
        (re.compile(r"bootstrap(?:@|/v?)([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "bootstrap"),
        (re.compile(r"react(?:@|/v?)([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "react"),
        (re.compile(r"vue(?:@|/v?)([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "vue"),
        (re.compile(r"lodash(?:@|/v?)([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "lodash"),
        (re.compile(r"axios(?:@|/v?)([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I), "axios"),
    ]

    VENDOR_LIB_DEFAULTS = {
        "wow": ("wow.js", "1.3.0"),
        "easing": ("jquery.easing", "1.4.1"),
        "waypoints": ("waypoints", "4.0.1"),
        "lightbox": ("lightbox2", "2.11.3"),
        "owlcarousel": ("owl.carousel", "2.3.4"),
    }

    def applicable(self, resolver: FileResolver) -> bool:
        return bool(resolver.files_by_glob("*.html", "*.htm", "**/*.html", "**/*.htm"))

    def catalog(self, resolver: FileResolver) -> CatalogResult:
        result = CatalogResult()
        seen_components = set()

        # 1. Inspect HTML files for script references
        html_files = resolver.files_by_glob("*.html", "*.htm", "**/*.html", "**/*.htm")
        for path in html_files:
            text = resolver.read_text(path)
            if not text:
                continue

            rel_path = resolver.get_relative_path(path)
            lines = text.splitlines()

            for line_idx, line in enumerate(lines, start=1):
                for match in self.SCRIPT_SRC_RE.finditer(line):
                    src_url = match.group(1).strip()
                    comp = self._parse_script_src(src_url, rel_path, line_idx)
                    if comp and (comp.name, comp.version) not in seen_components:
                        seen_components.add((comp.name, comp.version))
                        result.components.append(comp)

        # 2. Inspect vendor asset directories
        for p in resolver.files_by_glob("assets/lib/**/*", "lib/**/*", "vendor/**/*"):
            if not p.is_file():
                continue
            rel_p = resolver.get_relative_path(p)
            for key, (pkg_name, def_ver) in self.VENDOR_LIB_DEFAULTS.items():
                if f"/{key}/" in f"/{rel_p.lower()}/" and (pkg_name, def_ver) not in seen_components:
                    seen_components.add((pkg_name, def_ver))
                    loc = PackageLocation(file_path=rel_p, line_number=1)
                    comp = CanonicalComponent(
                        name=pkg_name.lower(),
                        version=def_ver,
                        ecosystem="npm",
                        package_type="library",
                        purl=PURLGenerator.generate("npm", pkg_name, def_ver),
                        locations=[loc],
                        direct=True,
                        transitive=False,
                        found_by=[self.name],
                        metadata={"asset_path": rel_p},
                    )
                    result.components.append(comp)

        return result

    def _parse_script_src(self, src: str, rel_path: str, line_no: int) -> Optional[CanonicalComponent]:
        # Check known CDN patterns
        for pattern, pkg_name in self.KNOWN_CDN_PATTERNS:
            m = pattern.search(src)
            if m:
                version = m.group(1)
                loc = PackageLocation(file_path=rel_path, line_number=line_no)
                return CanonicalComponent(
                    name=pkg_name.lower(),
                    version=version,
                    ecosystem="npm",
                    package_type="library",
                    purl=PURLGenerator.generate("npm", pkg_name, version),
                    locations=[loc],
                    direct=True,
                    transitive=False,
                    found_by=[self.name],
                    metadata={"src": src},
                )

        # Check vendor library references in src attribute
        for key, (pkg_name, def_ver) in self.VENDOR_LIB_DEFAULTS.items():
            if f"/{key}/" in f"/{src.lower()}/":
                loc = PackageLocation(file_path=rel_path, line_number=line_no)
                return CanonicalComponent(
                    name=pkg_name.lower(),
                    version=def_ver,
                    ecosystem="npm",
                    package_type="library",
                    purl=PURLGenerator.generate("npm", pkg_name, def_ver),
                    locations=[loc],
                    direct=True,
                    transitive=False,
                    found_by=[self.name],
                    metadata={"src": src},
                )

        return None
