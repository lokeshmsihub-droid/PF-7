"""
Secret Sources Subsystem.
Provides unified fragment models and streaming iterators for files, Git history, and archives.
"""
from engines.secrets.sources.fragment import SecretFragment
from engines.secrets.sources.file_source import FileSource
from engines.secrets.sources.git_source import GitHistorySource
from engines.secrets.sources.archive_source import ArchiveSource

__all__ = ["SecretFragment", "FileSource", "GitHistorySource", "ArchiveSource"]
