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
    ".html": "HTML",
    ".htm": "HTML",
    ".sh": "Shell",
}

MANIFEST_FILES = {
    "requirements.txt": "pip",
    "poetry.lock": "poetry",
    "Pipfile.lock": "pipenv",
    "Pipfile": "pipenv",
    "package.json": "npm",
    "package-lock.json": "npm",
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
    has_ai: bool = False
    has_openapi: bool = False
    has_web_api: bool = False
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
            elif file.lower() == "jenkinsfile" or file.lower().startswith("jenkinsfile") or "jenkins" in file.lower():
                iac.add("Jenkins Pipeline")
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
                    elif file.lower() == "jenkinsfile" or file.lower().startswith("jenkinsfile") or "jenkins" in file.lower():
                        iac.add("Jenkins Pipeline")
                        iac_paths.add(rel_p)
                    elif ".github" in rel_p.lower() and ext in {".yaml", ".yml"}:
                        iac.add("GitHub Actions")
                        iac_paths.add(rel_p)

                    # Framework & Manifest Inspection
                    if file == "package.json":
                        try:
                            import json
                            with open(fp, "r", encoding="utf-8", errors="ignore") as jf:
                                pkg_data = json.load(jf)
                                deps = {**pkg_data.get("dependencies", {}), **pkg_data.get("devDependencies", {})}
                                if "express" in deps:
                                    frameworks.add("Express")
                                if "hono" in deps:
                                    frameworks.add("Hono")
                                if "@nestjs/core" in deps or "nestjs" in deps:
                                    frameworks.add("NestJS")
                                if "next" in deps:
                                    frameworks.add("Next.js")
                                if "fastify" in deps:
                                    frameworks.add("Fastify")
                                if "react" in deps:
                                    frameworks.add("React")
                                if any(k in deps for k in ["langchain", "@langchain/core", "@langchain/community"]):
                                    frameworks.add("LangChain")
                                if "openai" in deps:
                                    frameworks.add("OpenAI")
                                if "@anthropic-ai/sdk" in deps:
                                    frameworks.add("Anthropic")
                                if any("mcp" in k or "@modelcontextprotocol" in k for k in deps):
                                    frameworks.add("MCP")
                                if any(k in deps for k in ["chromadb", "@qdrant/js-client-rest", "@pinecone-database/pinecone"]):
                                    frameworks.add("VectorDB")
                        except Exception:
                            pass

                    # Requirements / Python manifest inspection
                    if file in {"requirements.txt", "Pipfile"}:
                        try:
                            with open(fp, "r", encoding="utf-8", errors="ignore") as rf:
                                req_text = rf.read().lower()
                                if "flask" in req_text:
                                    frameworks.add("Flask")
                                if "fastapi" in req_text:
                                    frameworks.add("FastAPI")
                                if "django" in req_text:
                                    frameworks.add("Django")
                                if "langchain" in req_text:
                                    frameworks.add("LangChain")
                                if "openai" in req_text:
                                    frameworks.add("OpenAI")
                                if "anthropic" in req_text:
                                    frameworks.add("Anthropic")
                                if "llama-index" in req_text or "llamaindex" in req_text:
                                    frameworks.add("LlamaIndex")
                                if "mcp" in req_text:
                                    frameworks.add("MCP")
                                if any(v in req_text for v in ["qdrant", "pinecone", "chromadb"]):
                                    frameworks.add("VectorDB")
                        except Exception:
                            pass

                    # OpenAPI / Swagger detection
                    if file.lower() in {"openapi.json", "openapi.yaml", "openapi.yml", "swagger.json", "swagger.yaml", "swagger.yml"}:
                        manifest_paths.add(rel_p)

                    # Framework quick detection (inspect Python imports)
                    if ext == ".py":
                        try:
                            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                                head = f.read(1024).lower()
                                if "fastapi" in head:
                                    frameworks.add("FastAPI")
                                if "flask" in head:
                                    frameworks.add("Flask")
                                if "django" in head:
                                    frameworks.add("Django")
                                if "langchain" in head:
                                    frameworks.add("LangChain")
                                if "openai" in head:
                                    frameworks.add("OpenAI")
                                if "anthropic" in head:
                                    frameworks.add("Anthropic")
                        except Exception:
                            pass

        web_fws = {"Express", "Hono", "NestJS", "FastAPI", "Flask", "Django", "Fastify", "Next.js"}
        ai_fws = {"LangChain", "OpenAI", "Anthropic", "MCP", "LlamaIndex", "VectorDB"}
        has_web = bool(frameworks.intersection(web_fws))
        has_ai = bool(frameworks.intersection(ai_fws))
        has_openapi = any("openapi" in p.lower() or "swagger" in p.lower() for p in manifest_paths)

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
            has_ai=has_ai,
            has_openapi=has_openapi,
            has_web_api=has_web,
            file_count=file_count,
        )

