"""
Deterministic Exclusion Service.
Tracks discovered files, excluded files with explicit audit reasons, and calculates scan coverage metrics.
"""
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Set, Tuple


class ExclusionReason(str, Enum):
    VCS_METADATA = "VCS_METADATA"                    # e.g. .git, .svn, .hg
    DEPENDENCY_DIRECTORY = "DEPENDENCY_DIRECTORY"    # e.g. node_modules, venv, vendor
    BUILD_ARTIFACT = "BUILD_ARTIFACT"                # e.g. dist, build, target, bin, obj
    CACHE_DIRECTORY = "CACHE_DIRECTORY"              # e.g. __pycache__, .cache, .pytest_cache
    IDE_METADATA = "IDE_METADATA"                    # e.g. .idea, .vscode
    BINARY_OR_MEDIA = "BINARY_OR_MEDIA"              # e.g. .png, .jpg, .pdf, .so, .exe, .woff
    TEST_FIXTURE_DIR = "TEST_FIXTURE_DIR"            # e.g. mock test data directories if configured
    MINIFIED_CODE = "MINIFIED_CODE"                  # e.g. .min.js, .min.css
    OTHER = "OTHER"


IGNORED_DIRECTORY_NAMES: Dict[str, ExclusionReason] = {
    ".git": ExclusionReason.VCS_METADATA,
    ".svn": ExclusionReason.VCS_METADATA,
    ".hg": ExclusionReason.VCS_METADATA,
    "node_modules": ExclusionReason.DEPENDENCY_DIRECTORY,
    "venv": ExclusionReason.DEPENDENCY_DIRECTORY,
    ".venv": ExclusionReason.DEPENDENCY_DIRECTORY,
    "vendor": ExclusionReason.DEPENDENCY_DIRECTORY,
    "__pycache__": ExclusionReason.CACHE_DIRECTORY,
    ".pytest_cache": ExclusionReason.CACHE_DIRECTORY,
    ".mypy_cache": ExclusionReason.CACHE_DIRECTORY,
    ".cache": ExclusionReason.CACHE_DIRECTORY,
    "dist": ExclusionReason.BUILD_ARTIFACT,
    "build": ExclusionReason.BUILD_ARTIFACT,
    "target": ExclusionReason.BUILD_ARTIFACT,
    ".idea": ExclusionReason.IDE_METADATA,
    ".vscode": ExclusionReason.IDE_METADATA,
}

BINARY_EXTENSIONS: Set[str] = {
    ".jpg", ".jpeg", ".png", ".gif", ".ico", ".svg", ".webp",
    ".bmp", ".tiff", ".pdf", ".pyc", ".pyd", ".dll", ".so",
    ".dylib", ".exe", ".bin", ".woff", ".woff2", ".ttf", ".eot",
    ".zip", ".tar", ".gz", ".xz", ".mp3", ".mp4", ".mov", ".avi",
}


@dataclass
class ExclusionAuditRecord:
    path: str
    reason: ExclusionReason
    is_directory: bool = False


@dataclass
class ScanQualityMetrics:
    files_discovered: int = 0
    files_analyzed: int = 0
    files_excluded: int = 0
    parse_failures: int = 0
    conditions_applicable: int = 0
    conditions_executed: int = 0
    condition_failures: int = 0
    conditions_matched: int = 0
    coverage_percentage: float = 100.0
    exclusion_log: List[ExclusionAuditRecord] = field(default_factory=list)


class ExclusionService:
    @staticmethod
    def inspect_workspace(workspace_dir: str) -> Tuple[List[Path], List[ExclusionAuditRecord], int]:
        """
        Walk workspace path, deterministically record exclusions with reasons,
        and return (analyzable_files, exclusion_log, total_discovered).
        """
        base_path = Path(workspace_dir)
        if not base_path.exists():
            return [], [], 0

        if base_path.is_file():
            return [base_path], [], 1

        analyzable_files: List[Path] = []
        exclusion_log: List[ExclusionAuditRecord] = []
        total_discovered_files = 0

        for root, dirs, files in os.walk(base_path):
            # Filter out ignored directories
            filtered_dirs = []
            for d in dirs:
                if d in IGNORED_DIRECTORY_NAMES:
                    reason = IGNORED_DIRECTORY_NAMES[d]
                    rel_dir = os.path.relpath(os.path.join(root, d), base_path)
                    exclusion_log.append(ExclusionAuditRecord(path=rel_dir, reason=reason, is_directory=True))
                elif d.startswith("."):
                    rel_dir = os.path.relpath(os.path.join(root, d), base_path)
                    exclusion_log.append(ExclusionAuditRecord(path=rel_dir, reason=ExclusionReason.IDE_METADATA, is_directory=True))
                else:
                    filtered_dirs.append(d)
            dirs[:] = filtered_dirs

            for f in files:
                total_discovered_files += 1
                fp = Path(root) / f
                ext = fp.suffix.lower()
                rel_f = str(fp.relative_to(base_path))

                if ext in BINARY_EXTENSIONS:
                    exclusion_log.append(ExclusionAuditRecord(path=rel_f, reason=ExclusionReason.BINARY_OR_MEDIA, is_directory=False))
                    continue

                if f.endswith(".min.js") or f.endswith(".min.css"):
                    exclusion_log.append(ExclusionAuditRecord(path=rel_f, reason=ExclusionReason.MINIFIED_CODE, is_directory=False))
                    continue

                analyzable_files.append(fp)

        return analyzable_files, exclusion_log, total_discovered_files
