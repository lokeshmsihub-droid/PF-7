"""
Container Image History to Synthetic Dockerfile Reconstructor.
Native implementation of pkg/fanal/analyzer/imgconf/dockerfile.
Reconstructs synthetic Dockerfile instructions from image history CreatedBy commands
to execute Native IaC Dockerfile security policies on built container images.
"""
import re
from typing import List, Tuple
from ..models import ContainerImageMetadata, ImageHistory


class HistoryReconstructor:
    """Reconstructs synthetic Dockerfile text from container image metadata history."""

    NOP_PREFIX_RE = re.compile(r"^/bin/sh\s+-c\s+#\(nop\)\s+", re.IGNORECASE)
    SHELL_PREFIX_RE = re.compile(r"^/bin/sh\s+-c\s+", re.IGNORECASE)

    @classmethod
    def reconstruct_dockerfile(cls, metadata: ContainerImageMetadata) -> str:
        lines: List[str] = []

        # Add initial base image guess
        base_img = metadata.name or "unknown"
        lines.append(f"FROM {base_img}")

        for h in metadata.history:
            cmd = h.created_by.strip()
            if not cmd:
                continue

            # Strip /bin/sh -c #(nop)
            if cls.NOP_PREFIX_RE.match(cmd):
                clean_cmd = cls.NOP_PREFIX_RE.sub("", cmd).strip()
            elif cls.SHELL_PREFIX_RE.match(cmd):
                clean_cmd = "RUN " + cls.SHELL_PREFIX_RE.sub("", cmd).strip()
            else:
                clean_cmd = cmd

            lines.append(clean_cmd)

        # Ensure current config User and Expose are included if configured
        if metadata.user:
            lines.append(f"USER {metadata.user}")
        for p in metadata.exposed_ports:
            lines.append(f"EXPOSE {p}")

        return "\n".join(lines)
