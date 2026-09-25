"""
Git History Scanner.
Streams commit diffs to detect historical secret leaks.
"""
from engines.secrets.sources.git_source import GitHistorySource

# Backward compatibility alias
GitHistoryScanner = GitHistorySource

__all__ = ["GitHistorySource", "GitHistoryScanner"]
