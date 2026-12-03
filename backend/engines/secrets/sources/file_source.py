"""
File and Directory Source Streamer.
Recursively enumerates files while respecting exclusions and yields SecretFragment streams.
"""
import os
from pathlib import Path
from typing import Iterator, List, Set
from engines.secrets.sources.fragment import SecretFragment

IGNORED_EXTENSIONS: Set[str] = {
    ".jpg", ".jpeg", ".png", ".gif", ".ico", ".svg", ".webp",
    ".bmp", ".tiff", ".pdf", ".pyc", ".pyd", ".dll", ".so",
    ".dylib", ".exe", ".bin", ".woff", ".woff2", ".ttf", ".eot",
    ".mp3", ".mp4", ".mov", ".avi",
}

IGNORED_DIRS: Set[str] = {
    ".git", ".svn", ".hg", "node_modules", "venv", ".venv",
    "__pycache__", ".idea", ".vscode", "dist", "build",
    "data", "vulnerability_scans", "cached_repos", ".pytest_cache",
    ".scanner_cache", "coverage", ".coverage"
}

IGNORED_FILENAMES: Set[str] = {
    "go.sum",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "cargo.lock",
    "poetry.lock",
    "composer.lock",
    "pipfile.lock",
    "packages.lock.json",
    "flake.lock",
    "mix.lock",
    "rebar.lock",
    "gemfile.lock",
}


class FileSource:
    @staticmethod
    def stream_fragments(
        base_path_str: str,
        max_file_size_bytes: int = 10 * 1024 * 1024,  # 10MB default
    ) -> Iterator[SecretFragment]:
        """Stream lines from workspace files as SecretFragments."""
        base_path = Path(base_path_str)
        if not base_path.exists():
            return

        target_files: List[Path] = []
        if base_path.is_file():
            target_files.append(base_path)
        else:
            for root, dirs, files in os.walk(base_path):
                dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".git")]
                if any(p in root for p in IGNORED_DIRS):
                    continue
                for f in files:
                    if f.lower() in IGNORED_FILENAMES:
                        continue
                    if "scan-" in f and f.endswith(".json"):
                        continue
                    if f.endswith((".min.js", ".min.css", ".bundle.js", ".map")):
                        continue
                    fp = Path(root) / f
                    if fp.suffix.lower() not in IGNORED_EXTENSIONS:
                        target_files.append(fp)

        shard = None
        try:
            from app.services.zoekt_service import zoekt_service
            shard = zoekt_service.get_shard_for_workspace(base_path_str)
        except Exception:
            pass

        for file_path in target_files:
            rel_path = str(file_path.relative_to(base_path)) if base_path.is_dir() else file_path.name

            # Skip oversized files
            try:
                if file_path.stat().st_size > max_file_size_bytes:
                    continue
            except OSError:
                continue

            # Zoekt RAM cache optimization: If already loaded in Zoekt shard, stream directly from RAM
            if shard and rel_path in shard.file_contents:
                for line_idx, line in enumerate(shard.file_contents[rel_path], start=1):
                    yield SecretFragment(
                        content=line,
                        file_path=rel_path,
                        line_number=line_idx,
                        source_type="file",
                        metadata={"abs_path": str(file_path)},
                    )
                continue

            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line_idx, line in enumerate(f, start=1):
                        yield SecretFragment(
                            content=line,
                            file_path=rel_path,
                            line_number=line_idx,
                            source_type="file",
                            metadata={"abs_path": str(file_path)},
                        )
            except Exception:
                continue
