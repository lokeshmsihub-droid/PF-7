"""
Secret Fragment Model.
Unified data structure representing any scanned segment of code, text, or commit diff.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class SecretFragment:
    content: str
    file_path: str
    line_number: int
    source_type: str  # "file", "git_diff", "archive", "stdin"
    commit_sha: Optional[str] = None
    commit_author: Optional[str] = None
    archive_inner_path: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
