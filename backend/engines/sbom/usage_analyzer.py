"""
Package Usage and Reachability Analyzer.
Analyzes static imports across repository source files to determine which declared
software dependencies are actively imported (in-use) vs unused (dead weight/zombie dependencies),
and correlates them with security findings to detect failing packages.
"""
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


class PackageUsageAnalyzer:
    """
    Scans project source files for package import signatures across ecosystems (JS/TS, Python, Go, Java).
    Determines package usage, failure status, and produces aggregated telemetry.
    """

    # Skip noise and build directories
    EXCLUDE_DIRS = {
        ".git",
        "node_modules",
        "venv",
        ".venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        "out",
        "coverage",
        ".pytest_cache",
        "vendor",
    }

    # Text source file extensions to parse
    SOURCE_EXTS = {
        ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
        ".py", ".go", ".java", ".rb", ".php"
    }

    # Regex patterns for JavaScript/TypeScript imports
    JS_IMPORT_PATTERNS = [
        re.compile(r"""(?:import|from)\s+['"](@[\w.-]+/[\w.-]+|[\w.-]+)"""),
        re.compile(r"""require\s*\(\s*['"](@[\w.-]+/[\w.-]+|[\w.-]+)['"]\s*\)"""),
        re.compile(r"""import\s*\(\s*['"](@[\w.-]+/[\w.-]+|[\w.-]+)['"]\s*\)"""),
    ]

    # Regex patterns for Python imports
    PY_IMPORT_PATTERNS = [
        re.compile(r"""^\s*import\s+([a-zA-Z0-9_-]+)""", re.MULTILINE),
        re.compile(r"""^\s*from\s+([a-zA-Z0-9_-]+)\s+import""", re.MULTILINE),
    ]

    # Regex pattern for Go imports
    GO_IMPORT_PATTERN = re.compile(r"""['"]([a-zA-Z0-9_.\-/]+)['"]""")

    @classmethod
    def analyze_workspace(
        cls,
        workspace_path: str,
        components: List[Dict[str, Any]],
        findings: Optional[List[Any]] = None,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Analyze components against workspace source code and security findings.
        Returns:
            (enriched_components, package_metrics)
        """
        root = Path(workspace_path)
        imported_packages: Dict[str, List[str]] = {}
        direct_declared_names: Set[str] = set()

        if root.exists() and root.is_dir():
            imported_packages = cls._extract_imports_from_dir(root)
            # Manifest inspection to accurately identify direct dependencies
            pkg_json = root / "package.json"
            if pkg_json.exists():
                try:
                    import json
                    with open(pkg_json, "r", encoding="utf-8", errors="ignore") as f:
                        pj = json.load(f)
                        direct_declared_names.update(k.lower() for k in pj.get("dependencies", {}).keys())
                        direct_declared_names.update(k.lower() for k in pj.get("devDependencies", {}).keys())
                except Exception:
                    pass
            req_file = root / "requirements.txt"
            if req_file.exists():
                try:
                    with open(req_file, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            line = line.strip()
                            if line and not line.startswith("#") and not line.startswith("-"):
                                m = re.match(r"^([a-zA-Z0-9_\-\.]+)", line)
                                if m:
                                    direct_declared_names.add(m.group(1).lower())
                except Exception:
                    pass

        # Build lookup of failing components from findings
        failing_pkg_names: Set[str] = set()
        if findings:
            for f in findings:
                # Extract package name if present
                title = getattr(f, "title", "") or (f.get("title") if isinstance(f, dict) else "")
                desc = getattr(f, "description", "") or (f.get("description") if isinstance(f, dict) else "")
                evidence = getattr(f, "evidence", None)
                matched_val = ""
                if evidence:
                    matched_val = getattr(evidence, "matched_value", "") if hasattr(evidence, "matched_value") else evidence.get("matched_value", "")
                elif isinstance(f, dict):
                    matched_val = f.get("evidence", {}).get("matched_value", "")

                text_corpus = f"{title} {desc} {matched_val}".lower()
                for comp in components:
                    cname = (comp.get("name") or "").lower()
                    if cname and (cname in text_corpus or f"pkg:{cname}" in text_corpus):
                        failing_pkg_names.add(cname)

        enriched: List[Dict[str, Any]] = []
        total = len(components)
        active_count = 0
        failing_count = 0
        direct_count = 0

        # Normalization mapping for common python package names (e.g. pyyaml -> yaml)
        py_mappings = {
            "pyyaml": "yaml",
            "pillow": "pil",
            "beautifulsoup4": "bs4",
            "python-dateutil": "dateutil",
            "typing-extensions": "typing_extensions",
            "opencv-python": "cv2",
            "scikit-learn": "sklearn",
        }

        special_runtime_tools = {
            "next", "vite", "typescript", "tailwindcss", "uvicorn", "fastapi", "pytest",
            "alembic", "react", "react-dom", "prisma", "@prisma/client", "eslint",
            "prettier", "nodemon", "ts-node", "jest", "vitest", "postcss", "autoprefixer",
            "@types/node"
        }

        for comp in components:
            c = dict(comp)
            name = (c.get("name") or "").lower()
            ecosystem = (c.get("ecosystem") or "").lower()

            # Determine usage
            candidate_names = [name, name.replace("-", "_"), name.replace("_", "-")]
            if ecosystem == "pypi" and name in py_mappings:
                candidate_names.append(py_mappings[name])

            # Scoped npm names (@org/pkg -> pkg or @org/pkg)
            if "/" in name:
                candidate_names.append(name.split("/")[-1])

            # Direct vs transitive
            if direct_declared_names:
                is_direct = any(cand in direct_declared_names for cand in candidate_names)
            else:
                is_direct = bool(c.get("direct", False))

            if is_direct:
                direct_count += 1

            matched_files: List[str] = []
            for cand in candidate_names:
                if cand in imported_packages:
                    matched_files = imported_packages[cand]
                    break

            is_in_use = len(matched_files) > 0
            # If it's a runtime framework/builder or direct dev tooling
            if (name in special_runtime_tools or any(cand in special_runtime_tools for cand in candidate_names)) and is_direct:
                is_in_use = True
                if not matched_files:
                    matched_files = ["package.json" if ecosystem == "npm" else "requirements.txt"]

            if is_in_use:
                active_count += 1

            # Determine failure status
            is_failing = name in failing_pkg_names
            if is_failing:
                failing_count += 1

            c["is_in_use"] = is_in_use
            c["usage_count"] = len(matched_files)
            c["usage_locations"] = matched_files[:5]
            c["is_failing"] = is_failing
            c["status"] = "FAILING" if is_failing else ("ACTIVE" if is_in_use else "UNUSED")

            enriched.append(c)

        transitive_count = max(0, total - direct_count)
        unused_count = max(0, total - active_count)
        passing_count = max(0, total - failing_count)
        fail_rate = round((failing_count / total * 100), 1) if total > 0 else 0.0

        package_metrics = {
            "total_packages": total,
            "direct_packages": direct_count,
            "transitive_packages": transitive_count,
            "failing_packages": failing_count,
            "passing_packages": passing_count,
            "active_packages": active_count,
            "unused_packages": unused_count,
            "failure_rate_percentage": fail_rate,
        }

        return enriched, package_metrics

    @classmethod
    def _extract_imports_from_dir(cls, root: Path) -> Dict[str, List[str]]:
        """Walks directory and extracts imports mapped to sample relative file paths."""
        imports_to_files: Dict[str, List[str]] = {}

        for dirpath, dirnames, filenames in os.walk(root):
            # Prune excluded directories in-place
            dirnames[:] = [d for d in dirnames if d not in cls.EXCLUDE_DIRS]

            for fname in filenames:
                ext = os.path.splitext(fname)[1].lower()
                if ext not in cls.SOURCE_EXTS:
                    continue

                full_path = Path(dirpath) / fname
                try:
                    rel_path = str(full_path.relative_to(root))
                except ValueError:
                    rel_path = fname

                try:
                    # Limit file read to 1MB to keep scan blazing fast
                    if full_path.stat().st_size > 1024 * 1024:
                        continue
                    text = full_path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue

                extracted_pkgs: Set[str] = set()

                if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}:
                    for pat in cls.JS_IMPORT_PATTERNS:
                        for m in pat.finditer(text):
                            pkg = m.group(1).strip()
                            if not pkg.startswith(".") and not pkg.startswith("/"):
                                extracted_pkgs.add(pkg.lower())

                elif ext == ".py":
                    for pat in cls.PY_IMPORT_PATTERNS:
                        for m in pat.finditer(text):
                            pkg = m.group(1).strip()
                            if pkg:
                                extracted_pkgs.add(pkg.lower())

                elif ext == ".go":
                    for m in cls.GO_IMPORT_PATTERN.finditer(text):
                        pkg = m.group(1).strip()
                        if "/" in pkg:
                            pkg_name = pkg.split("/")[-1]
                            extracted_pkgs.add(pkg_name.lower())
                            extracted_pkgs.add(pkg.lower())

                for pkg in extracted_pkgs:
                    if pkg not in imports_to_files:
                        imports_to_files[pkg] = []
                    if rel_path not in imports_to_files[pkg]:
                        imports_to_files[pkg].append(rel_path)

        return imports_to_files
