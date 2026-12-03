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
    def __init__(self, tenant_id: str = "default-tenant", scan_id: Optional[str] = None, base_dir: Optional[str] = None):
        self.tenant_id = tenant_id
        self.scan_id = scan_id or str(uuid.uuid4())
        configured_base = base_dir or os.environ.get("SCAN_WORKSPACE_BASE_DIR", "/tmp/platform-scans")
        self.base_dir = Path(configured_base)
        self.workspace_dir = self.base_dir / self.tenant_id / self.scan_id
        
        # Subdirectories
        self.repo_dir = self.workspace_dir / "repository"
        self.metadata_dir = self.workspace_dir / "metadata"
        self.results_dir = self.workspace_dir / "results"
        self.logs_dir = self.workspace_dir / "logs"
        self.temp_dir = self.workspace_dir / "temporary"

    def is_path_contained(self, target_path: Path) -> bool:
        """Verify that a path or symlink resolves strictly within the repository workspace."""
        try:
            resolved_target = target_path.resolve()
            resolved_repo = self.repo_dir.resolve()
            return resolved_target == resolved_repo or str(resolved_target).startswith(str(resolved_repo) + os.sep)
        except (OSError, RuntimeError):
            return False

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


def create_workspace(
    tenant_id: str = "default-tenant",
    scan_id: Optional[str] = None,
    use_e2b: Optional[bool] = None,
):
    """
    Factory that provisions an ephemeral workspace.
    Selects between local POSIX workspace (0700) or Cloud-isolated E2B Firecracker Micro-VM.
    """
    should_use_e2b = use_e2b if use_e2b is not None else os.environ.get("USE_E2B_SANDBOX", "false").lower() == "true"

    if should_use_e2b:
        try:
            from app.services.e2b_workspace_service import E2BWorkspace
            return E2BWorkspace(tenant_id=tenant_id, scan_id=scan_id)
        except Exception:
            # Fall back to local ephemeral workspace if E2B is unavailable
            pass

    return EphemeralWorkspace(tenant_id=tenant_id, scan_id=scan_id)

