"""
Archive Scanner.
Streams in-memory archive entries without disk extraction.
"""
from engines.secrets.sources.archive_source import ArchiveSource

# Backward compatibility alias
ArchiveScanner = ArchiveSource

__all__ = ["ArchiveSource", "ArchiveScanner"]
