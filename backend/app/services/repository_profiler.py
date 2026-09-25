"""
Repository Profiler Service.
Analyzes filesystem structure without executing code to detect languages, frameworks, manifests, and containers.
"""
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Set

EXT_TO_LANG = {
    ".py": "Python",
    ".go": "Go",
    ".js": "JavaScript",
    ".ts": "TypeScript",
    ".java": "Java",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".tf": "Terraform",
    ".hcl": "Terraform",
}

MANIFEST_FILES = {
    "requirements.txt": "pip",
    "poetry.lock": "poetry",
    "Pipfile.lock": "pipenv",
    "Pipfile": "pipenv",
    "package.json": "npm",
    "yarn.lock": "yarn",
    "pnpm-lock.yaml": "pnpm",
    "go.mod": "go",
    "Cargo.lock": "cargo",
    "pom.xml": "maven",
    "build.gradle": "gradle",
}


@dataclass
class RepositoryProfile:
    languages: List[str] = field(default_factory=list)
    frameworks: List[str] = field(default_factory=list)
    package_managers: List[str] = field(default_factory=list)
    manifests: List[str] = field(default_factory=list)
    manifest_paths: List[str] = field(default_factory=list)
    containers: List[str] = field(default_factory=list)
    container_paths: List[str] = field(default_factory=list)
    iac: List[str] = field(default_factory=list)
    iac_paths: List[str] = field(default_factory=list)
    file_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class RepositoryProfiler:
    @staticmethod
    def profile(repo_path: str) -> RepositoryProfile:
        path = Path(repo_path)
        if not path.exists():
            return RepositoryProfile()

        langs: Set[str] = set()
        frameworks: Set[str] = set()
        pkg_managers: Set[str] = set()
        manifests: Set[str] = set()
        manifest_paths: Set[str] = set()
        containers: Set[str] = set()
        container_paths: Set[str] = set()
        iac: Set[str] = set()
        iac_paths: Set[str] = set()
        file_count = 0

        if path.is_file():
            file_count = 1
            file = path.name
            ext = path.suffix.lower()
            rel_p = path.name

            if ext in EXT_TO_LANG:
                langs.add(EXT_TO_LANG[ext])
            if file in MANIFEST_FILES:
                manifests.add(file)
                manifest_paths.add(rel_p)
                pkg_managers.add(MANIFEST_FILES[file])
            if "dockerfile" in file.lower() or file == "docker-compose.yml":
                containers.add(file)
                container_paths.add(rel_p)
                iac.add("Dockerfile")
            if ext in {".tf", ".hcl"}:
                iac.add("Terraform")
                iac_paths.add(rel_p)
            elif ext in {".yaml", ".yml"} and ("k8s" in file.lower() or "deployment" in file.lower()):
                iac.add("Kubernetes")
                iac_paths.add(rel_p)
        else:
            for root, dirs, files in os.walk(path):
                # Skip hidden and cache folders
                dirs[:] = [d for d in dirs if not d.startswith(".") and d not in {"venv", "node_modules", "__pycache__"}]
                for file in files:
                    file_count += 1
                    fp = Path(root) / file
                    try:
                        rel_p = str(fp.relative_to(path))
                    except ValueError:
                        rel_p = file
                    ext = fp.suffix.lower()

                    # Language detection
                    if ext in EXT_TO_LANG:
                        langs.add(EXT_TO_LANG[ext])

                    # Manifest detection
                    if file in MANIFEST_FILES:
                        manifests.add(file)
                        manifest_paths.add(rel_p)
                        pkg_managers.add(MANIFEST_FILES[file])

                    # Container & IaC Dockerfile detection
                    if "dockerfile" in file.lower() or file == "docker-compose.yml":
                        containers.add(file)
                        container_paths.add(rel_p)
                        iac.add("Dockerfile")

                    # IaC detection
                    if ext in {".tf", ".hcl"}:
                        iac.add("Terraform")
                        iac_paths.add(rel_p)
                    elif ext in {".yaml", ".yml"} and ("k8s" in file.lower() or "deployment" in file.lower()):
                        iac.add("Kubernetes")
                        iac_paths.add(rel_p)

                    # Framework quick detection (inspect Python imports)
                    if ext == ".py":
                        try:
                            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                                head = f.read(1024)
                                if "from fastapi" in head or "import fastapi" in head:
                                    frameworks.add("FastAPI")
                                if "from flask" in head or "import flask" in head:
                                    frameworks.add("Flask")
                                if "from django" in head or "import django" in head:
                                    frameworks.add("Django")
                        except Exception:
                            pass

        return RepositoryProfile(
            languages=sorted(list(langs)),
            frameworks=sorted(list(frameworks)),
            package_managers=sorted(list(pkg_managers)),
            manifests=sorted(list(manifests)),
            manifest_paths=sorted(list(manifest_paths)),
            containers=sorted(list(containers)),
            container_paths=sorted(list(container_paths)),
            iac=sorted(list(iac)),
            iac_paths=sorted(list(iac_paths)),
            file_count=file_count,
        )

