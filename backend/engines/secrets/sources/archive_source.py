"""
Archive Source Streamer.
Inspects compressed archives in-memory without extracting them to disk.
"""
import io
import tarfile
import zipfile
from pathlib import Path
from typing import Iterator
from engines.secrets.sources.fragment import SecretFragment

ARCHIVE_EXTENSIONS = {".zip", ".tar", ".gz", ".tgz", ".xz"}


class ArchiveSource:
    @staticmethod
    def is_archive(file_path: str) -> bool:
        lower = file_path.lower()
        return any(lower.endswith(ext) for ext in ARCHIVE_EXTENSIONS)

    @classmethod
    def stream_fragments(cls, archive_path: str) -> Iterator[SecretFragment]:
        p = Path(archive_path)
        if not p.exists() or not cls.is_archive(archive_path):
            return

        # 1. Zip Archives
        if p.suffix.lower() == ".zip":
            try:
                with zipfile.ZipFile(archive_path, "r") as z:
                    for name in z.namelist():
                        if name.endswith("/"):
                            continue
                        try:
                            with z.open(name) as member:
                                text = member.read().decode("utf-8", errors="ignore")
                                for line_idx, line in enumerate(text.splitlines(), start=1):
                                    yield SecretFragment(
                                        content=line,
                                        file_path=f"{p.name}::{name}",
                                        line_number=line_idx,
                                        source_type="archive",
                                        archive_inner_path=name,
                                        metadata={"archive_path": archive_path},
                                    )
                        except Exception:
                            continue
            except Exception:
                pass

        # 2. Tar Archives
        elif any(archive_path.lower().endswith(ext) for ext in [".tar", ".tar.gz", ".tgz", ".tar.xz"]):
            mode = "r:*"
            try:
                with tarfile.open(archive_path, mode) as t:
                    for member in t.getmembers():
                        if not member.isfile():
                            continue
                        f = t.extractfile(member)
                        if f:
                            text = f.read().decode("utf-8", errors="ignore")
                            for line_idx, line in enumerate(text.splitlines(), start=1):
                                yield SecretFragment(
                                    content=line,
                                    file_path=f"{p.name}::{member.name}",
                                    line_number=line_idx,
                                    source_type="archive",
                                    archive_inner_path=member.name,
                                    metadata={"archive_path": archive_path},
                                )
            except Exception:
                pass
