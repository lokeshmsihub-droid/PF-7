"""
File Resolver Abstraction for SCA Cataloging.
Native file resolver for package manifests.
Provides unified file access across directories, git repositories, and container rootfs layers.
"""
import fnmatch
import os
from pathlib import Path
from typing import Dict, List, Optional


class FileResolver:
    """Provides path, glob, and content resolution across target filesystems."""

    def __init__(self, root_dir: str):
        self.root_path = Path(root_dir).resolve()
        self._all_files: Optional[List[Path]] = None
        self._rel_paths: Optional[Dict[str, Path]] = None

    def _index(self):
        if self._all_files is not None:
            return

        self._all_files = []
        self._rel_paths = {}

        if not self.root_path.exists():
            return

        if self.root_path.is_file():
            self._all_files.append(self.root_path)
            self._rel_paths[self.root_path.name] = self.root_path
            return

        for root, _, files in os.walk(self.root_path):
            # Skip noise directories
            if any(p in root for p in [".git", "node_modules", "venv", ".venv", "__pycache__"]):
                continue
            for f in files:
                p = Path(root) / f
                try:
                    resolved = p.resolve()
                    if not (resolved == self.root_path or str(resolved).startswith(str(self.root_path) + os.sep)):
                        continue  # Symlink escape guard: skip files pointing outside root
                    rel = str(p.relative_to(self.root_path))
                except (ValueError, OSError):
                    continue
                self._all_files.append(p)
                self._rel_paths[rel] = p
                # Also index basename for convenience
                if f not in self._rel_paths:
                    self._rel_paths[f] = p

    def has_path(self, path_str: str) -> bool:
        self._index()
        return path_str in self._rel_paths or (self.root_path / path_str).exists()

    def files_by_path(self, *paths: str) -> List[Path]:
        self._index()
        found: List[Path] = []
        for p in paths:
            if p in self._rel_paths:
                found.append(self._rel_paths[p])
            else:
                candidate = self.root_path / p
                if candidate.is_file():
                    found.append(candidate)
        return found

    def files_by_glob(self, *patterns: str) -> List[Path]:
        self._index()
        matched: List[Path] = []
        for p in self._all_files:
            rel = str(p.relative_to(self.root_path)) if p.is_relative_to(self.root_path) else p.name
            for pat in patterns:
                if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(p.name, pat):
                    matched.append(p)
                    break
        return matched

    def read_text(self, path: Path) -> str:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read()
        except Exception:
            return ""

    def read_bytes(self, path: Path) -> bytes:
        try:
            with open(path, "rb") as f:
                return f.read()
        except Exception:
            return b""

    def get_relative_path(self, path: Path) -> str:
        try:
            return str(path.relative_to(self.root_path))
        except ValueError:
            return path.name
