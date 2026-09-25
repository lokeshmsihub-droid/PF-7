"""
Ephemeral Workspace Manager.
Handles isolated, permission-controlled temporary workspace lifecycles (0700).
Enforces zero source code retention by purging directories upon scan completion or failure.
"""
import os
import shutil
import uuid
from pathlib import Path
from typing import Optional


class EphemeralWorkspace:
    def __init__(self, tenant_id: str = "default-tenant", scan_id: Optional[str] = None, base_dir: str = "/tmp/platform-scans"):
        self.tenant_id = tenant_id
        self.scan_id = scan_id or str(uuid.uuid4())
        self.base_dir = Path(base_dir)
        self.workspace_dir = self.base_dir / self.tenant_id / self.scan_id
        
        # Subdirectories
        self.repo_dir = self.workspace_dir / "repository"
        self.metadata_dir = self.workspace_dir / "metadata"
        self.results_dir = self.workspace_dir / "results"
        self.logs_dir = self.workspace_dir / "logs"
        self.temp_dir = self.workspace_dir / "temporary"

    def __enter__(self):
        self.create()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.cleanup()

    def create(self):
        """Create workspace with strict 0700 permissions."""
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        # Enforce 0700 permission on UNIX
        try:
            os.chmod(self.workspace_dir, 0o700)
        except OSError:
            pass

        for d in [self.repo_dir, self.metadata_dir, self.results_dir, self.logs_dir, self.temp_dir]:
            d.mkdir(parents=True, exist_ok=True)

    def cleanup(self):
        """Purge the complete ephemeral workspace from disk."""
        if self.workspace_dir.exists():
            shutil.rmtree(self.workspace_dir, ignore_errors=True)
