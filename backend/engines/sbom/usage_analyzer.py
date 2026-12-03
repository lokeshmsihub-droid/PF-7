"""
Package Usage and Evidence-Based Reachability Analyzer.
Analyzes static imports, build configurations, script references, and lockfile dependency graphs
to accurately classify declared dependencies into evidence-backed categories:
  - DIRECTLY_USED: Directly imported in source code.
  - TRANSITIVE_REQUIRED: Required by an active direct package via lockfile graph traversal.
  - BUILD_OR_TEST_TOOL: Used in build scripts, test suites, linters, or framework configs.
  - UNREFERENCED_CANDIDATE: Zero references found in source, configs, or active dependency trees.
  - UNKNOWN: Ambiguous or dynamic loading where static certainty is low.

Correlates findings with validated security advisories without conflating usage and vulnerability status.
"""
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

_WORKSPACE_IMPORT_CACHE: Dict[str, Tuple[float, Dict[str, List[str]], Dict[str, Any]]] = {}
_WORKSPACE_IMPORT_LOCK = threading.Lock()


class UsageStatus(str, Enum):
    DIRECTLY_USED = "DIRECTLY_USED"
    TRANSITIVE_REQUIRED = "TRANSITIVE_REQUIRED"
    BUILD_OR_TEST_TOOL = "BUILD_OR_TEST_TOOL"
    UNREFERENCED_CANDIDATE = "UNREFERENCED_CANDIDATE"
    UNKNOWN = "UNKNOWN"


class RecommendedAction(str, Enum):
    KEEP = "KEEP"
    REVIEW = "REVIEW"
    CONSIDER_REMOVAL = "CONSIDER_REMOVAL"


@dataclass
class UsageEvidence:
    """Structured evidence for package usage classification."""
    usage_status: UsageStatus = UsageStatus.UNKNOWN
    recommended_action: RecommendedAction = RecommendedAction.REVIEW
    reason: str = ""
    matching_files: List[str] = field(default_factory=list)
    dependency_paths: List[List[str]] = field(default_factory=list)
    parent_dependencies: List[str] = field(default_factory=list)
    config_references: List[str] = field(default_factory=list)
    associated_vulnerabilities: List[str] = field(default_factory=list)
    is_in_use: bool = False
    usage_count: int = 0
    usage_locations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "usage_status": self.usage_status.value if isinstance(self.usage_status, Enum) else self.usage_status,
            "recommended_action": self.recommended_action.value if isinstance(self.recommended_action, Enum) else self.recommended_action,
            "reason": self.reason,
            "matching_files": self.matching_files,
            "dependency_paths": self.dependency_paths,
            "parent_dependencies": self.parent_dependencies,
            "config_references": self.config_references,
            "associated_vulnerabilities": self.associated_vulnerabilities,
            "is_in_use": self.is_in_use,
            "usage_count": self.usage_count,
            "usage_locations": self.usage_locations,
        }


class PackageUsageAnalyzer:
    """
    Analyzes project source files, configuration files, and lockfile dependency graphs
    to produce evidence-backed usage classifications and granular metrics.
    """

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

    SOURCE_EXTS = {
        ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
        ".py", ".go", ".java", ".rb", ".php"
    }

    # Enhanced Regex patterns for JavaScript/TypeScript imports (including subpaths and scoped packages)
    JS_IMPORT_PATTERNS = [
        re.compile(r"""(?:import|from)\s+['"](@[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+|[a-zA-Z0-9_.-]+)(?:/[^'"]*)?['"]"""),
        re.compile(r"""require\s*\(\s*['"](@[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+|[a-zA-Z0-9_.-]+)(?:/[^'"]*)?['"]\s*\)"""),
        re.compile(r"""import\s*\(\s*['"](@[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+|[a-zA-Z0-9_.-]+)(?:/[^'"]*)?['"]\s*\)"""),
    ]

    # Regex patterns for Python imports
    PY_IMPORT_PATTERNS = [
        re.compile(r"""^\s*import\s+([a-zA-Z0-9_]+)""", re.MULTILINE),
        re.compile(r"""^\s*from\s+([a-zA-Z0-9_]+)\s+import""", re.MULTILINE),
        re.compile(r"""importlib\.import_module\s*\(\s*['"]([a-zA-Z0-9_]+)['"]\s*\)"""),
    ]

    # Regex pattern for Go imports
    GO_IMPORT_PATTERN = re.compile(r"""['"]([a-zA-Z0-9_.\-/]+)['"]""")

    # Normalization mapping for common python package names (pip install name -> import name)
    PY_MAPPINGS = {
        "pyyaml": "yaml",
        "pillow": "pil",
        "beautifulsoup4": "bs4",
        "python-dateutil": "dateutil",
        "typing-extensions": "typing_extensions",
        "opencv-python": "cv2",
        "scikit-learn": "sklearn",
        "psycopg2-binary": "psycopg2",
        "protobuf": "google.protobuf",
        "pydantic-settings": "pydantic_settings",
        "pydantic-core": "pydantic_core",
        "sqlalchemy": "sqlalchemy",
    }

    # Known CLI tools and runtime frameworks that may be invoked via command line or scripts
    SPECIAL_RUNTIME_TOOLS = {
        "next", "vite", "typescript", "tailwindcss", "uvicorn", "fastapi", "pytest",
        "alembic", "react", "react-dom", "prisma", "@prisma/client", "eslint",
        "prettier", "nodemon", "ts-node", "jest", "vitest", "postcss", "autoprefixer",
        "@types/node", "webpack", "rollup", "esbuild", "babel", "@babel/core",
        "rimraf", "cross-env", "dotenv-cli", "concurrently", "chokidar", "tsx"
    }

    @classmethod
    def analyze_workspace(
        cls,
        workspace_path: str,
        components: List[Dict[str, Any]],
        findings: Optional[List[Any]] = None,
        relationships: Optional[List[Any]] = None,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Multi-pass evidence-based package reachability analysis.
        Returns:
            (enriched_components, package_metrics)
        """
        root = Path(workspace_path)
        imported_packages: Dict[str, List[str]] = {}
        direct_declared_names: Set[str] = set()
        dev_declared_names: Set[str] = set()
        config_references: Dict[str, List[str]] = {}
        dep_graph: Dict[str, Set[str]] = {}

        cache_key = str(root.resolve())
        now = time.time()
        cached_entry = None
        with _WORKSPACE_IMPORT_LOCK:
            if cache_key in _WORKSPACE_IMPORT_CACHE:
                cached_time, imp, man = _WORKSPACE_IMPORT_CACHE[cache_key]
                if now - cached_time < 300.0:
                    cached_entry = (imp, man)

        if cached_entry:
            imported_packages, manifest_info = cached_entry
            direct_declared_names = set(manifest_info["direct_declared"])
            dev_declared_names = set(manifest_info["dev_declared"])
            config_references = dict(manifest_info["config_references"])
            dep_graph = {k: set(v) for k, v in manifest_info["dep_graph"].items()}
        elif root.exists() and root.is_dir():
            # 1. Extract static imports from source code
            imported_packages = cls._extract_imports_from_dir(root)

            # 2. Extract manifests, scripts, devDependencies, and build graph
            manifest_info = cls._parse_manifests_and_lockfiles(root)
            direct_declared_names = set(manifest_info["direct_declared"])
            dev_declared_names = set(manifest_info["dev_declared"])
            config_references = dict(manifest_info["config_references"])
            dep_graph = {k: set(v) for k, v in manifest_info["dep_graph"].items()}

            with _WORKSPACE_IMPORT_LOCK:
                _WORKSPACE_IMPORT_CACHE[cache_key] = (now, imported_packages, manifest_info)

        # Incorporate passed cataloger relationships if available
        if relationships:
            for rel in relationships:
                s_id = getattr(rel, "source_id", "") or (rel.get("source_id") if isinstance(rel, dict) else "")
                t_id = getattr(rel, "target_id", "") or (rel.get("target_id") if isinstance(rel, dict) else "")
                rel_type = getattr(rel, "relationship_type", "") or (rel.get("relationship_type") if isinstance(rel, dict) else "")
                if rel_type in ["depends-on", "requires"] and s_id and t_id:
                    s_name = s_id.split(":")[-2].lower() if ":" in s_id else s_id.lower()
                    t_name = t_id.split(":")[-2].lower() if ":" in t_id else t_id.lower()
                    dep_graph.setdefault(s_name, set()).add(t_name)

        # 3. Build lookup of validated vulnerability findings per component
        component_findings_map = cls._correlate_findings(components, findings)

        # Map component names for fast case-insensitive lookup
        comp_lookup: Dict[str, Any] = {}
        for comp in components:
            cname = (getattr(comp, "name", None) or (comp.get("name") if isinstance(comp, dict) else "") or "").lower()
            comp_lookup[cname] = comp

        # 4. Multi-Pass Reachability Resolution
        # Pass 1: Direct Source Imports
        directly_used_packages: Set[str] = set()
        for cname, comp in comp_lookup.items():
            ceco = getattr(comp, "ecosystem", None) or (comp.get("ecosystem") if isinstance(comp, dict) else "")
            candidate_names = cls._get_candidate_names(cname, ceco)
            matched_files: List[str] = []
            for cand in candidate_names:
                if cand in imported_packages:
                    matched_files = imported_packages[cand]
                    break
            if matched_files:
                directly_used_packages.add(cname)

        # Pass 2: Build / Test / Dev Tooling
        build_or_test_tools: Set[str] = set()
        for cname, comp in comp_lookup.items():
            if cname in directly_used_packages:
                continue
            ceco = getattr(comp, "ecosystem", None) or (comp.get("ecosystem") if isinstance(comp, dict) else "")
            candidate_names = cls._get_candidate_names(cname, ceco)
            is_tool = False
            # Check config references
            for cand in candidate_names:
                if cand in config_references:
                    is_tool = True
                    break
            # Check dev_declared or special tooling
            if not is_tool:
                if any(cand in dev_declared_names for cand in candidate_names):
                    is_tool = True
                elif any(cand in cls.SPECIAL_RUNTIME_TOOLS for cand in candidate_names) and any(cand in direct_declared_names for cand in candidate_names):
                    is_tool = True

            if is_tool:
                build_or_test_tools.add(cname)

        # Pass 3: Graph Traversal (BFS) to find Transitive Required Packages
        transitive_required: Set[str] = set()
        dep_paths_map: Dict[str, List[List[str]]] = {}
        parent_deps_map: Dict[str, Set[str]] = {}

        queue = deque()
        # Seed queue with actively used root packages
        for active_root in (directly_used_packages | build_or_test_tools):
            queue.append((active_root, [active_root]))

        visited_nodes: Set[Tuple[str, str]] = set()

        while queue:
            curr_pkg, path = queue.popleft()
            children = dep_graph.get(curr_pkg, set())
            for child in children:
                child_norm = child.lower()
                pair = (curr_pkg, child_norm)
                if pair in visited_nodes:
                    continue
                visited_nodes.add(pair)

                # Record parent and path
                parent_deps_map.setdefault(child_norm, set()).add(curr_pkg)
                new_path = path + [child_norm]
                dep_paths_map.setdefault(child_norm, []).append(new_path)

                if child_norm not in directly_used_packages and child_norm not in build_or_test_tools:
                    transitive_required.add(child_norm)

                # Avoid infinite cycles by limiting depth
                if len(new_path) < 7:
                    queue.append((child_norm, new_path))

        # 5. Enrich Components with Detailed Evidence
        enriched: List[Dict[str, Any]] = []
        total = len(components)

        directly_used_count = 0
        transitive_required_count = 0
        build_tool_count = 0
        unref_direct_count = 0
        unref_trans_count = 0
        unknown_count = 0
        direct_count = 0
        failing_count = 0

        for comp in components:
            if hasattr(comp, "to_dict"):
                c = comp.to_dict()
            elif isinstance(comp, dict):
                c = dict(comp)
            else:
                c = comp.__dict__.copy()

            name = (c.get("name") or "").lower()
            ecosystem = (c.get("ecosystem") or "").lower()
            candidate_names = cls._get_candidate_names(name, ecosystem)

            # Check direct relationship
            if direct_declared_names or dev_declared_names:
                is_direct = any(cand in direct_declared_names or cand in dev_declared_names for cand in candidate_names)
            else:
                is_direct = bool(c.get("direct", False))

            if is_direct:
                direct_count += 1

            # Match files
            matched_files: List[str] = []
            for cand in candidate_names:
                if cand in imported_packages:
                    matched_files = imported_packages[cand]
                    break

            # Config files
            cfg_refs: List[str] = []
            for cand in candidate_names:
                if cand in config_references:
                    cfg_refs.extend(config_references[cand])

            # Associated vulnerabilities
            assoc_vulns = component_findings_map.get(name, [])
            is_failing = len(assoc_vulns) > 0
            if is_failing:
                failing_count += 1

            # Classification assignment
            if name in directly_used_packages or len(matched_files) > 0:
                usage_status = UsageStatus.DIRECTLY_USED.value
                confidence = "HIGH"
                recommended_action = RecommendedAction.KEEP.value
                analysis_method = "STATIC_IMPORT_SCAN"
                reason = f"Actively imported in application source code ({len(matched_files)} reference{'s' if len(matched_files) != 1 else ''})."
                directly_used_count += 1

            elif name in build_or_test_tools:
                usage_status = UsageStatus.BUILD_OR_TEST_TOOL.value
                confidence = "HIGH"
                recommended_action = RecommendedAction.KEEP.value
                analysis_method = "CONFIG_TOOLING_ANALYSIS"
                ref_summary = f" (referenced in {', '.join(cfg_refs[:2])})" if cfg_refs else ""
                reason = f"Required build tool, test framework, or development configuration dependency{ref_summary}."
                build_tool_count += 1

            elif name in transitive_required:
                usage_status = UsageStatus.TRANSITIVE_REQUIRED.value
                confidence = "HIGH"
                recommended_action = RecommendedAction.KEEP.value
                analysis_method = "DEPENDENCY_GRAPH_TRAVERSAL"
                parents = list(parent_deps_map.get(name, set()))[:3]
                p_text = ", ".join(parents) if parents else "active root package"
                reason = f"Transitive dependency required by active parent dependency ({p_text})."
                transitive_required_count += 1

            elif is_direct:
                usage_status = UsageStatus.UNREFERENCED_CANDIDATE.value
                confidence = "HIGH"
                recommended_action = RecommendedAction.REVIEW.value
                analysis_method = "STATIC_REACHABILITY_EXCLUSION"
                reason = "Declared as direct dependency in manifest, but zero imports found in source code and not referenced in build scripts."
                unref_direct_count += 1

            else:
                # Transitive package without any active parent
                usage_status = UsageStatus.UNREFERENCED_CANDIDATE.value
                confidence = "MEDIUM"
                recommended_action = RecommendedAction.CONSIDER_REMOVAL.value
                analysis_method = "GRAPH_DISCONNECTION"
                reason = "Transitive dependency in lockfile with no active parent referencing it in the current dependency graph."
                unref_trans_count += 1

            # Backward-compatible flags
            is_in_use = usage_status in [
                UsageStatus.DIRECTLY_USED.value,
                UsageStatus.TRANSITIVE_REQUIRED.value,
                UsageStatus.BUILD_OR_TEST_TOOL.value
            ]

            paths_for_comp = dep_paths_map.get(name, [])
            parents_for_comp = list(parent_deps_map.get(name, set()))
            assoc_cves = [v.get("cve") or v.get("rule_id") for v in assoc_vulns if (v.get("cve") or v.get("rule_id"))]

            usage_evidence = {
                "usage_status": usage_status,
                "confidence": confidence,
                "matching_files": matched_files,
                "dependency_paths": paths_for_comp[:3],
                "parent_dependencies": parents_for_comp[:5],
                "config_references": cfg_refs,
                "associated_vulnerabilities": assoc_cves,
                "analysis_method": analysis_method,
                "reason": reason,
                "recommended_action": recommended_action,
            }

            c["usage_status"] = usage_status
            c["usage_evidence"] = usage_evidence
            c["recommended_action"] = recommended_action
            c["reason"] = reason
            c["is_in_use"] = is_in_use
            c["is_failing"] = is_failing
            c["usage_count"] = len(matched_files)
            c["usage_locations"] = matched_files[:5]
            c["matching_files"] = matched_files
            c["dependency_paths"] = paths_for_comp[:3]
            c["parent_dependencies"] = parents_for_comp[:5]
            c["config_references"] = cfg_refs
            c["associated_vulnerabilities"] = assoc_cves
            c["status"] = "FAILING" if is_failing else ("ACTIVE" if is_in_use else "UNUSED")

            if not isinstance(comp, dict):
                for k, v in c.items():
                    try:
                        setattr(comp, k, v)
                    except Exception:
                        pass
                enriched.append(comp)
            else:
                enriched.append(c)

        transitive_count = max(0, total - direct_count)
        passing_count = max(0, total - failing_count)
        fail_rate = round((failing_count / total * 100), 1) if total > 0 else 0.0

        # Granular evidence-based metrics
        package_metrics = {
            "total_packages": total,
            "direct_packages": direct_count,
            "transitive_packages": transitive_count,
            "directly_used": directly_used_count,
            "transitive_required": transitive_required_count,
            "build_or_test_tools": build_tool_count,
            "unreferenced_direct_candidates": unref_direct_count,
            "unreferenced_transitive_candidates": unref_trans_count,
            "unknown_usage": unknown_count,
            "failing_packages": failing_count,
            "passing_packages": passing_count,
            "active_packages": directly_used_count + transitive_required_count + build_tool_count,
            "unused_packages": unref_direct_count + unref_trans_count,
            "failure_rate_percentage": fail_rate,
        }

        return enriched, package_metrics

    @classmethod
    def _get_candidate_names(cls, name: str, ecosystem: Optional[str]) -> List[str]:
        """Generates possible aliasing and package name forms."""
        cands = [name, name.replace("-", "_"), name.replace("_", "-")]
        eco = (ecosystem or "").lower()
        if eco == "pypi" and name in cls.PY_MAPPINGS:
            cands.append(cls.PY_MAPPINGS[name])
        if "/" in name:
            cands.append(name.split("/")[-1])
        return list(dict.fromkeys(cands))

    @classmethod
    def _correlate_findings(cls, components: List[Dict[str, Any]], findings: Optional[List[Any]]) -> Dict[str, List[Dict[str, Any]]]:
        """Correlates security findings with software components."""
        comp_vulns: Dict[str, List[Dict[str, Any]]] = {}
        if not findings:
            return comp_vulns

        for f in findings:
            f_title = getattr(f, "title", "") or (f.get("title") if isinstance(f, dict) else "")
            f_desc = getattr(f, "description", "") or (f.get("description") if isinstance(f, dict) else "")
            f_rule = getattr(f, "rule_id", "") or (f.get("rule_id") or f.get("condition_id") if isinstance(f, dict) else "")
            f_sev = str(getattr(f, "severity", "") or (f.get("severity") if isinstance(f, dict) else "")).upper()
            f_cve = getattr(f, "cve", None) or (f.get("cve") if isinstance(f, dict) else None)
            f_status = getattr(f, "status", "RESOLVED") or (f.get("status") if isinstance(f, dict) else "RESOLVED")
            f_id = getattr(f, "finding_id", "") or (f.get("finding_id") if isinstance(f, dict) else "")

            evidence = getattr(f, "evidence", None)
            matched_val = ""
            if evidence:
                matched_val = getattr(evidence, "matched_value", "") if hasattr(evidence, "matched_value") else evidence.get("matched_value", "")
            elif isinstance(f, dict):
                matched_val = f.get("evidence", {}).get("matched_value", "")

            f_pkg = (getattr(f, "package_name", None) or (f.get("package_name") if isinstance(f, dict) else "") or "").lower()
            corpus = f"{f_title} {f_desc} {f_rule} {matched_val} {f_pkg}".lower()

            for comp in components:
                cname = (getattr(comp, "name", None) or (comp.get("name") if isinstance(comp, dict) else "") or "").lower()
                matched = False
                if f_pkg and f_pkg == cname:
                    matched = True
                elif cname and (f": {cname}:" in corpus or f" {cname} " in corpus or f"pkg:{cname}" in corpus or corpus.startswith(f"{cname} ") or f"/{cname}/" in corpus or f"/{cname}:" in corpus):
                    matched = True

                if matched:
                    vuln_item = {
                        "finding_id": f_id,
                        "rule_id": f_rule,
                        "cve": f_cve or f_rule,
                        "severity": f_sev,
                        "title": f_title,
                        "status": f_status,
                    }
                    comp_vulns.setdefault(cname, []).append(vuln_item)

        return comp_vulns

    @classmethod
    def _parse_manifests_and_lockfiles(cls, root: Path) -> Dict[str, Any]:
        """Inspects package.json, package-lock.json, requirements.txt, go.mod for dependency trees & scripts."""
        direct_declared: Set[str] = set()
        dev_declared: Set[str] = set()
        config_references: Dict[str, List[str]] = {}
        dep_graph: Dict[str, Set[str]] = {}

        # 1. Search for package.json files
        for pjson in root.rglob("package.json"):
            if any(part in cls.EXCLUDE_DIRS for part in pjson.parts):
                continue
            try:
                rel = str(pjson.relative_to(root))
                with open(pjson, "r", encoding="utf-8", errors="ignore") as f:
                    pj = json.load(f)

                # Direct dependencies
                deps = pj.get("dependencies", {})
                if isinstance(deps, dict):
                    for d in deps.keys():
                        direct_declared.add(d.lower())

                # Dev dependencies
                dev_deps = pj.get("devDependencies", {})
                if isinstance(dev_deps, dict):
                    for d in dev_deps.keys():
                        dev_declared.add(d.lower())

                # Scripts inspection
                scripts = pj.get("scripts", {})
                if isinstance(scripts, dict):
                    for script_name, cmd in scripts.items():
                        cmd_str = str(cmd).lower()
                        for tool in cls.SPECIAL_RUNTIME_TOOLS:
                            if tool in cmd_str:
                                config_references.setdefault(tool, []).append(f"{rel}:scripts.{script_name}")
            except Exception:
                pass

        # 2. Search for package-lock.json files
        for plock in root.rglob("package-lock.json"):
            if any(part in cls.EXCLUDE_DIRS for part in plock.parts):
                continue
            try:
                with open(plock, "r", encoding="utf-8", errors="ignore") as f:
                    pl = json.load(f)

                # NPM v2 / v3 format with "packages"
                packages = pl.get("packages", {})
                if isinstance(packages, dict):
                    for pkg_path, pkg_info in packages.items():
                        if not pkg_path:
                            # Root package
                            root_deps = pkg_info.get("dependencies", {})
                            if isinstance(root_deps, dict):
                                direct_declared.update(k.lower() for k in root_deps.keys())
                            root_dev = pkg_info.get("devDependencies", {})
                            if isinstance(root_dev, dict):
                                dev_declared.update(k.lower() for k in root_dev.keys())
                            continue

                        # Extract package name from node_modules/xyz
                        p_name = pkg_info.get("name")
                        if not p_name:
                            parts = pkg_path.split("node_modules/")
                            p_name = parts[-1] if parts else ""

                        if p_name:
                            p_name_norm = p_name.lower()
                            sub_deps = pkg_info.get("dependencies", {})
                            if isinstance(sub_deps, dict):
                                for child in sub_deps.keys():
                                    dep_graph.setdefault(p_name_norm, set()).add(child.lower())

                # NPM v1 / v2 fallback format with "dependencies"
                deps = pl.get("dependencies", {})
                if isinstance(deps, dict):
                    cls._parse_npm_v1_deps(deps, dep_graph, direct_declared, dev_declared)

            except Exception:
                pass

        # 3. Search for Python requirements.txt
        for req in root.rglob("*requirements*.txt"):
            if any(part in cls.EXCLUDE_DIRS for part in req.parts):
                continue
            try:
                with open(req, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and not line.startswith("-"):
                            m = re.match(r"^([a-zA-Z0-9_\-\.]+)", line)
                            if m:
                                direct_declared.add(m.group(1).lower())
            except Exception:
                pass

        # 4. Search for Go go.mod
        for gomod in root.rglob("go.mod"):
            if any(part in cls.EXCLUDE_DIRS for part in gomod.parts):
                continue
            try:
                with open(gomod, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("//"):
                            m = re.match(r"^([a-zA-Z0-9_\-\./]+)\s+v[0-9]", line)
                            if m:
                                pkg_g = m.group(1).lower()
                                if "// indirect" in line:
                                    pass
                                else:
                                    direct_declared.add(pkg_g)
                                    if "/" in pkg_g:
                                        direct_declared.add(pkg_g.split("/")[-1])
            except Exception:
                pass

        return {
            "direct_declared": direct_declared,
            "dev_declared": dev_declared,
            "config_references": config_references,
            "dep_graph": dep_graph,
        }

    @classmethod
    def _parse_npm_v1_deps(
        cls,
        deps_dict: Dict[str, Any],
        dep_graph: Dict[str, Set[str]],
        direct_declared: Set[str],
        dev_declared: Set[str]
    ):
        """Recursively parses NPM v1 dependencies dictionary."""
        for name, meta in deps_dict.items():
            name_norm = name.lower()
            if isinstance(meta, dict):
                if meta.get("dev"):
                    dev_declared.add(name_norm)
                requires = meta.get("requires", {})
                if isinstance(requires, dict):
                    for child in requires.keys():
                        dep_graph.setdefault(name_norm, set()).add(child.lower())

                nested = meta.get("dependencies", {})
                if isinstance(nested, dict):
                    cls._parse_npm_v1_deps(nested, dep_graph, direct_declared, dev_declared)

    @classmethod
    def _extract_imports_from_dir(cls, root: Path) -> Dict[str, List[str]]:
        """Walks directory and extracts imports mapped to sample relative file paths."""
        imports_to_files: Dict[str, List[str]] = {}

        for dirpath, dirnames, filenames in os.walk(root):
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
                    imports_to_files.setdefault(pkg, [])
                    if rel_path not in imports_to_files[pkg]:
                        imports_to_files[pkg].append(rel_path)

        return imports_to_files
