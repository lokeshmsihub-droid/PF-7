"""
Security Knowledge Base (SKB) Loader & Runtime Registry.
Loads and caches authoritative models from backend/security_kb:
- Weaknesses, Standards, Cross-Mappings
- Sources, Sinks, Sanitizers, Propagators
- Frameworks, Libraries, Auth Ontology
- Codified Security Rules & Customer Profiles
"""
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import yaml

KB_ROOT = Path(__file__).resolve().parent.parent.parent / "security_kb"

class KnowledgeBaseRegistry:
    _instance: Optional['KnowledgeBaseRegistry'] = None

    def __init__(self, kb_root: Path = KB_ROOT):
        self.kb_root = kb_root
        self.manifest: Dict[str, Any] = {}
        self.weaknesses: Dict[str, Dict[str, Any]] = {}
        self.sources: Dict[str, Dict[str, Any]] = {}
        self.sinks: Dict[str, Dict[str, Any]] = {}
        self.sanitizers: Dict[str, Dict[str, Any]] = {}
        self.propagators: Dict[str, Dict[str, Any]] = {}
        self.frameworks: Dict[str, Dict[str, Any]] = {}
        self.libraries: Dict[str, Dict[str, Any]] = {}
        self.auth_ontology: Dict[str, Any] = {}
        self.rules: Dict[str, Dict[str, Any]] = {}
        self.rule_matrix: Dict[str, Any] = {}
        self.customer_profile: Dict[str, Any] = {}
        self._load_all()

    @classmethod
    def get_instance(cls) -> 'KnowledgeBaseRegistry':
        if cls._instance is None:
            cls._instance = KnowledgeBaseRegistry()
        return cls._instance

    def _load_all(self):
        # Manifest
        m_file = self.kb_root / "manifest.yaml"
        if m_file.exists():
            with open(m_file, "r", encoding="utf-8") as f:
                self.manifest = yaml.safe_load(f) or {}

        # Weaknesses
        w_dir = self.kb_root / "definitions" / "weaknesses"
        if w_dir.exists():
            for f in w_dir.glob("*.yaml"):
                with open(f, "r", encoding="utf-8") as fp:
                    data = yaml.safe_load(fp)
                    if data and "weakness_id" in data:
                        self.weaknesses[data["weakness_id"]] = data

        # Sources
        src_dir = self.kb_root / "semantic_models" / "sources"
        if src_dir.exists():
            for f in src_dir.glob("*.yaml"):
                with open(f, "r", encoding="utf-8") as fp:
                    data = yaml.safe_load(fp)
                    if data and "id" in data:
                        self.sources[data["id"]] = data

        # Sinks
        snk_dir = self.kb_root / "semantic_models" / "sinks"
        if snk_dir.exists():
            for f in snk_dir.glob("*.yaml"):
                with open(f, "r", encoding="utf-8") as fp:
                    data = yaml.safe_load(fp)
                    if data and "id" in data:
                        self.sinks[data["id"]] = data

        # Sanitizers
        san_dir = self.kb_root / "semantic_models" / "sanitizers"
        if san_dir.exists():
            for f in san_dir.glob("*.yaml"):
                with open(f, "r", encoding="utf-8") as fp:
                    data = yaml.safe_load(fp)
                    if data and "id" in data:
                        self.sanitizers[data["id"]] = data

        # Propagators
        prop_dir = self.kb_root / "semantic_models" / "propagators"
        if prop_dir.exists():
            for f in prop_dir.glob("*.yaml"):
                with open(f, "r", encoding="utf-8") as fp:
                    data = yaml.safe_load(fp)
                    if data and "id" in data:
                        self.propagators[data["id"]] = data

        # Frameworks
        fw_dir = self.kb_root / "semantic_models" / "frameworks"
        if fw_dir.exists():
            for f in fw_dir.glob("*.yaml"):
                with open(f, "r", encoding="utf-8") as fp:
                    data = yaml.safe_load(fp)
                    if data and "framework_id" in data:
                        self.frameworks[data["framework_id"]] = data

        # Libraries
        lib_dir = self.kb_root / "semantic_models" / "libraries"
        if lib_dir.exists():
            for f in lib_dir.glob("*.yaml"):
                with open(f, "r", encoding="utf-8") as fp:
                    data = yaml.safe_load(fp)
                    if data and "library_id" in data:
                        self.libraries[data["library_id"]] = data

        # Auth Ontology
        auth_file = self.kb_root / "semantic_models" / "auth" / "auth_concepts.yaml"
        if auth_file.exists():
            with open(auth_file, "r", encoding="utf-8") as fp:
                self.auth_ontology = yaml.safe_load(fp) or {}

        # Codified Rules
        rules_dir = self.kb_root / "rules"
        if rules_dir.exists():
            for f in rules_dir.glob("**/*.yaml"):
                with open(f, "r", encoding="utf-8") as fp:
                    data = yaml.safe_load(fp)
                    if data and "id" in data:
                        self.rules[data["id"]] = data

        # Rule Semantic Matrix
        matrix_file = self.kb_root / "mappings" / "rule_semantic_matrix.yaml"
        if matrix_file.exists():
            with open(matrix_file, "r", encoding="utf-8") as fp:
                self.rule_matrix = yaml.safe_load(fp) or {}

        # Default Customer Profile
        prof_file = self.kb_root / "customer_profiles" / "default_enterprise.yaml"
        if prof_file.exists():
            with open(prof_file, "r", encoding="utf-8") as fp:
                self.customer_profile = yaml.safe_load(fp) or {}
