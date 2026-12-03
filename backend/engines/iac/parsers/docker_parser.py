"""
Native Dockerfile Instruction Parser.
Native implementation of pkg/iac/adapters/dockerfile.
Extracts instructions (FROM, USER, RUN, HEALTHCHECK, etc.) into normalized resource models.
"""
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from ..models import Attribute, Resource


class DockerfileParser:
    """Parses Dockerfiles into normalized Resource instances for policy evaluation."""

    INSTRUCTION_RE = re.compile(r"^\s*([A-Z]+)\s+(.+)$")

    @classmethod
    def parse_source(cls, content: str, file_path: str = "") -> List[Resource]:
        lines = content.splitlines()
        instructions: List[Dict[str, Any]] = []
        base_images: List[Dict[str, Any]] = []
        users: List[Dict[str, Any]] = []
        exposed_ports: List[str] = []
        has_healthcheck = False

        internal_stages = set()

        for idx, line in enumerate(lines, start=1):
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue

            m = cls.INSTRUCTION_RE.match(clean)
            if m:
                inst_cmd = m.group(1).upper()
                inst_val = m.group(2).strip()

                instructions.append({
                    "instruction": inst_cmd,
                    "value": inst_val,
                    "line": idx,
                })

                if inst_cmd == "FROM":
                    # Check if AS <stage> is defined
                    as_match = re.search(r"\s+AS\s+([a-zA-Z0-9_\-]+)", inst_val, re.IGNORECASE)
                    stage_alias = as_match.group(1).lower() if as_match else None

                    img_str = inst_val.split()[0]
                    # If this FROM instruction references an internal stage, skip external image tracking
                    is_internal_stage = img_str.lower() in internal_stages

                    if stage_alias:
                        internal_stages.add(stage_alias)

                    if not is_internal_stage:
                        tag = "latest"
                        digest = None
                        if "@" in img_str:
                            img_name, digest = img_str.split("@", 1)
                            tag = None
                        elif ":" in img_str:
                            img_name, tag = img_str.split(":", 1)
                        else:
                            img_name = img_str
                            tag = "latest"

                        base_images.append({
                            "image": img_name,
                            "tag": tag,
                            "digest": digest,
                            "raw": inst_val,
                            "line": idx,
                        })

                elif inst_cmd == "USER":
                    users.append({
                        "user": inst_val,
                        "line": idx,
                    })

                elif inst_cmd == "HEALTHCHECK":
                    has_healthcheck = True

                elif inst_cmd == "EXPOSE":
                    for p in inst_val.split():
                        exposed_ports.append(p)

        # Construct attributes for the Dockerfile resource
        unpinned = [b for b in base_images if b.get("tag") == "latest" and not b.get("digest")]
        primary_img = unpinned[0] if unpinned else (base_images[-1] if base_images else {})

        def _is_vulnerable_php(img: Dict[str, Any]) -> bool:
            img_name = str(img.get("image", "")).lower().split("/")[-1]
            tag = str(img.get("tag", "")).lower() if img.get("tag") else ""
            if img_name != "php" and not img_name.startswith("php-"):
                return False
            if not tag or tag in {"latest", "cli", "fpm", "apache", "alpine"}:
                return True
            v_match = re.search(r"^(\d+)\.(\d+)(?:\.(\d+))?", tag)
            if not v_match:
                return True
            major = int(v_match.group(1))
            minor = int(v_match.group(2))
            patch = int(v_match.group(3)) if v_match.group(3) else 0
            if major < 8:
                return True
            if major == 8:
                if minor < 2:
                    return True
                if minor == 2 and patch < 35:
                    return True
                if minor == 3 and patch < 36:
                    return True
                if minor == 4 and patch < 27:
                    return True
                if minor == 5 and patch < 12:
                    return True
            return False

        attrs = {
            "instructions": instructions,
            "base_images": base_images,
            "primary_base_image": primary_img,
            "users": users,
            "last_user": users[-1]["user"] if users else None,
            "has_user": len(users) > 0,
            "has_healthcheck": has_healthcheck,
            "exposed_ports": exposed_ports,
            "exposes_port_22": any(p == "22" or p.startswith("22/") for p in exposed_ports),
            "has_vulnerable_php_base": any(_is_vulnerable_php(b) for b in base_images),
        }

        path_name = Path(file_path).name if file_path else "Dockerfile"
        res = Resource(
            id=f"dockerfile.{path_name}",
            type="dockerfile",
            name=path_name,
            format="dockerfile",
            provider="docker",
            service="image",
            file_path=file_path,
            start_line=1,
            end_line=len(lines) if lines else 1,
            attributes=attrs,
            raw_attributes={},
            raw_code=content,
        )

        return [res]

    @classmethod
    def parse_file(cls, file_path: str) -> List[Resource]:
        path = Path(file_path)
        if not path.exists():
            return []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            return cls.parse_source(content, str(path))
        except Exception:
            return []
