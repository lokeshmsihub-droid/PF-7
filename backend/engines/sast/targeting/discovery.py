"""
Target Discovery Engine for Native SAST Analysis.
Native implementation of Find_targets.ml.
Handles filesystem traversal, size limits, binary detection, and language mapping.
"""
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, List, Optional, Set

from .detector import LanguageDetector

DEFAULT_MAX_TARGET_BYTES = 1_000_000  # 1 MB native default

DEFAULT_EXCLUDED_DIRS: Set[str] = {
    ".git", ".svn", ".hg", "node_modules", "venv", ".venv",
    "__pycache__", ".idea", ".vscode", "dist", "build", "migrations",
    ".pytest_cache", ".mypy_cache", "coverage", ".next", ".nuxt",
    "data", "vulnerability_scans", "cached_repos", ".scanner_cache"
}

MINIFIED_EXTENSIONS: Set[str] = {
    ".min.js", ".min.css", ".bundle.js", ".pack.js", ".min.mjs"
}


@dataclass
class TargetFile:
    """Represents a discovered code file ready for SAST analysis."""
    relative_path: str
    absolute_path: str
    language: str
    size_bytes: int


class TargetDiscovery:
    """Discovers and filters valid source targets for SAST scanning."""

    def __init__(
        self,
        max_bytes: int = DEFAULT_MAX_TARGET_BYTES,
        excluded_dirs: Optional[Set[str]] = None,
    ):
        self.max_bytes = max_bytes
        self.excluded_dirs = excluded_dirs or DEFAULT_EXCLUDED_DIRS

    def discover(self, workspace_path: str, languages: Optional[Set[str]] = None) -> List[TargetFile]:
        """Discover all valid code targets matching specified languages."""
        targets: List[TargetFile] = []
        base = Path(workspace_path)

        if not base.exists():
            return targets

        if base.is_file():
            target = self._evaluate_file(base, base.parent)
            if target and (not languages or target.language in languages):
                targets.append(target)
            return targets

        for root, dirs, files in os.walk(base):
            # Prune excluded directories
            dirs[:] = [d for d in dirs if d not in self.excluded_dirs and not d.startswith(".")]

            for fname in files:
                fpath = Path(root) / fname
                target = self._evaluate_file(fpath, base)
                if target and (not languages or target.language in languages):
                    targets.append(target)

        return targets

    def _evaluate_file(self, file_path: Path, base_dir: Path) -> Optional[TargetFile]:
        # 1. Skip minified files
        name_lower = file_path.name.lower()
        for min_ext in MINIFIED_EXTENSIONS:
            if name_lower.endswith(min_ext):
                return None

        # 2. Check file existence & type
        try:
            stat = file_path.stat()
        except OSError:
            return None

        # 3. Size check (native 1MB limit)
        if stat.st_size > self.max_bytes or stat.st_size == 0:
            return None

        # 4. Binary check
        if self._is_binary(file_path):
            return None

        # 5. Language check
        try:
            rel_path = str(file_path.relative_to(base_dir)) if file_path != base_dir else file_path.name
        except ValueError:
            return None

        # Symlink Containment Guard: verify real resolved path is strictly within base_dir
        try:
            resolved = file_path.resolve()
            base_resolved = base_dir.resolve()
            if not (resolved == base_resolved or str(resolved).startswith(str(base_resolved) + os.sep)):
                return None  # Prevent symlink path traversal outside workspace sandbox
        except (OSError, RuntimeError):
            return None

        lang = LanguageDetector.detect(str(file_path))
        if not lang or not LanguageDetector.is_supported(lang):
            return None

        return TargetFile(
            relative_path=rel_path,
            absolute_path=str(resolved),
            language=lang,
            size_bytes=stat.st_size,
        )

    def _is_binary(self, file_path: Path) -> bool:
        """Heuristic check for binary files (null bytes in first 1024 bytes)."""
        try:
            with open(file_path, "rb") as f:
                chunk = f.read(1024)
                return b"\x00" in chunk
        except Exception:
            return True
