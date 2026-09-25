"""
Container Image Manifest Parser.
Native implementation of pkg/fanal/artifact/image.
Parses Docker v2 and OCI image manifests and layer pointers.
"""
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


class ImageManifestParser:
    """Parses manifest.json from Docker or OCI archive images."""

    @classmethod
    def parse_manifest_file(cls, manifest_path: str) -> List[Dict[str, Any]]:
        path = Path(manifest_path)
        if not path.exists():
            return []

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
            data = json.loads(content)
            if isinstance(data, list):
                return data
            elif isinstance(data, dict):
                return [data]
        except Exception:
            pass

        return []

    @classmethod
    def extract_config_and_layers(cls, manifest_data: Dict[str, Any]) -> Tuple_Manifest:
        """Extracts config file relative path and ordered list of layer relative paths."""
        config_path = manifest_data.get("Config", "")
        layers = manifest_data.get("Layers", [])
        repo_tags = manifest_data.get("RepoTags", [])
        return config_path, layers, repo_tags


Tuple_Manifest = Any
