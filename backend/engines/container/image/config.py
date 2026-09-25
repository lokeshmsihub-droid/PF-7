"""
Container Image Configuration JSON Parser.
Native implementation of pkg/fanal/image.
Extracts architecture, OS, User, Env, Entrypoint, Cmd, and history entries.
"""
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from ..models import ContainerImageMetadata, ImageHistory


class ImageConfigParser:
    """Parses Docker/OCI image configuration JSON."""

    @classmethod
    def parse_config_file(cls, config_path: str, image_name: str = "") -> Optional[ContainerImageMetadata]:
        path = Path(config_path)
        if not path.exists():
            return None

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
            data = json.loads(content)
            return cls.parse_config_dict(data, image_name, path.stem)
        except Exception:
            return None

    @classmethod
    def parse_config_dict(cls, data: Dict[str, Any], image_name: str = "", image_id: str = "") -> ContainerImageMetadata:
        arch = data.get("architecture", "amd64")
        os_name = data.get("os", "linux")
        created = data.get("created")

        cfg = data.get("config", {})
        user = cfg.get("User", "")
        env = cfg.get("Env", [])
        entrypoint = cfg.get("Entrypoint", [])
        cmd = cfg.get("Cmd", [])
        exposed_ports = list(cfg.get("ExposedPorts", {}).keys())

        # Extract history
        raw_history = data.get("history", [])
        history_entries: List[ImageHistory] = []
        for h in raw_history:
            history_entries.append(
                ImageHistory(
                    created_by=h.get("created_by", ""),
                    empty_layer=h.get("empty_layer", False),
                    created_at=h.get("created"),
                    comment=h.get("comment", ""),
                )
            )

        return ContainerImageMetadata(
            name=image_name,
            image_id=image_id,
            architecture=arch,
            os=os_name,
            created_at=created,
            history=history_entries,
            env=env,
            entrypoint=entrypoint if isinstance(entrypoint, list) else [str(entrypoint)],
            cmd=cmd if isinstance(cmd, list) else [str(cmd)],
            user=user,
            exposed_ports=exposed_ports,
        )
