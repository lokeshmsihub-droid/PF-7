"""
Git Service.
Handles cloning public/private repositories into isolated ephemeral workspaces
and resolving commit metadata (SHA, author, message, timestamp).
"""
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class GitRepoMetadata:
    url: str
    branch: str
    commit_sha: str
    commit_author: str
    commit_message: str
    commit_date: str


class GitService:
    VALID_URL_REGEX = re.compile(r"^(https?://|git@)[a-zA-Z0-9_\-\./:]+\.git$|^https?://github\.com/[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+/?$")

    @staticmethod
    def is_git_url(target: str) -> bool:
        """Check if target string is a git remote URL or GitHub owner/repo shorthand."""
        target_clean = target.strip()
        if target_clean.startswith("http://") or target_clean.startswith("https://") or target_clean.startswith("git@"):
            return True
        if not Path(target_clean).exists() and re.match(r"^[a-zA-Z0-9_\-\.]+/[a-zA-Z0-9_\-\.]+$", target_clean):
            return True
        return False

    @staticmethod
    def is_git_repo(path_str: str) -> bool:
        """Check if directory is a local git repository."""
        dot_git = Path(path_str) / ".git"
        return dot_git.exists()

    @staticmethod
    def clone_repository(
        repo_url: str,
        target_dir: str,
        branch: Optional[str] = None,
        depth: Optional[int] = None,
        github_token: Optional[str] = None,
    ) -> GitRepoMetadata:
        """
        Clone a git repository into target_dir and resolve commit metadata.
        """
        clean_url = repo_url.strip()
        if not (clean_url.startswith("http://") or clean_url.startswith("https://") or clean_url.startswith("git@")):
            clean_url = f"https://github.com/{clean_url}.git"

        if "/tree/" in clean_url:
            parts = clean_url.split("/tree/")
            clean_url = parts[0]
            if not branch:
                branch = parts[1].strip("/")

        auth_url = clean_url
        if "github.com" in clean_url and "@" not in clean_url:
            tok = github_token
            if not tok:
                try:
                    from app.db.postgres import SessionLocal
                    from app.models.orm import ConnectorAccountORM
                    _db = SessionLocal()
                    _conns = _db.query(ConnectorAccountORM).filter(ConnectorAccountORM.connector_id == "github").all()
                    
                    # Match connector account that explicitly manages this repo
                    repo_shorthand = clean_url.replace("https://github.com/", "").removesuffix(".git").strip("/")
                    for _conn in _conns:
                        _cfg = _conn.config or {}
                        _repos = _cfg.get("repositories", [])
                        if any(
                            r == repo_shorthand or
                            r in clean_url or
                            clean_url.endswith(f"/{r}") or
                            clean_url.endswith(f"/{r}.git")
                            for r in _repos
                        ):
                            tok = _cfg.get("token")
                            if tok:
                                break
                    
                    # Fallback to any account with a valid token
                    if not tok:
                        for _conn in _conns:
                            if _conn.config and _conn.config.get("token"):
                                tok = _conn.config["token"]
                                break
                    _db.close()
                except Exception:
                    pass

            if tok:
                auth_url = clean_url.replace("https://github.com/", f"https://x-access-token:{tok}@github.com/")

        cmd = ["git", "clone"]
        if branch:
            cmd.extend(["--branch", branch])
        if depth:
            cmd.extend(["--depth", str(depth)])

        cmd.extend([auth_url, target_dir])

        import os
        git_env = os.environ.copy()
        git_env["GIT_TERMINAL_PROMPT"] = "0"
        git_env["GIT_ASKPASS"] = "echo"

        clone_error = None
        try:
            res = subprocess.run(
                cmd,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="ignore",
                timeout=45,
                env=git_env,
            )
        except Exception as e:
            # If cloning with explicit branch failed, retry with default branch
            if branch:
                try:
                    fallback_cmd = ["git", "clone"]
                    if depth:
                        fallback_cmd.extend(["--depth", str(depth)])
                    fallback_cmd.extend([auth_url, target_dir])
                    res = subprocess.run(
                        fallback_cmd,
                        check=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        errors="ignore",
                        timeout=45,
                        env=git_env,
                    )
                except Exception as fb_err:
                    clone_error = fb_err
            else:
                clone_error = e

        if clone_error is not None:
            # Check if this repository is already cloned locally on the developer machine
            repo_name = clean_url.rstrip("/").split("/")[-1].replace(".git", "")
            candidate_locations = [
                Path(f"/Users/lokesh/Documents/semgrep/{repo_name}"),
                Path(f"/Users/lokesh/Documents/{repo_name}"),
                Path.home() / "Documents" / "semgrep" / repo_name,
                Path.home() / "Documents" / repo_name,
                Path.home() / repo_name,
                Path(f"/Users/lokesh/{repo_name}"),
            ]
            local_found = None
            for cand in candidate_locations:
                if cand.exists() and (cand / ".git").exists():
                    local_found = cand
                    break

            if local_found:
                import shutil
                print(f"\033[93m[!] Remote git clone failed ({clone_error}). Found local repository at: {local_found}. Using local checkout.\033[0m")
                for item in local_found.iterdir():
                    if item.name in (".git", ".venv", "__pycache__", "node_modules", "dist", "build"):
                        continue
                    dest = Path(target_dir) / item.name
                    if item.is_dir():
                        shutil.copytree(item, dest, dirs_exist_ok=True)
                    else:
                        shutil.copy2(item, dest)
                metadata = GitService.resolve_metadata(str(local_found), repo_url, branch or "HEAD")
                return metadata
            else:
                err_detail = getattr(clone_error, "stderr", str(clone_error))
                raise RuntimeError(
                    f"Failed to clone remote repository '{clean_url}' (branch: '{branch or 'default'}').\n"
                    f"Git error: {err_detail.strip() if err_detail else 'Authentication or network failure'}.\n"
                    f"Please verify your GitHub credentials/token, or scan the local repository directly:\n"
                    f"  ./scan.sh /path/to/{repo_name}"
                )

        # Resolve exact commit metadata
        metadata = GitService.resolve_metadata(target_dir, repo_url, branch or "HEAD")
        return metadata

    @staticmethod
    def resolve_metadata(repo_path: str, repo_url: str = "", branch: str = "") -> GitRepoMetadata:
        """Resolve current commit SHA, author, and date using git log."""
        try:
            sha = subprocess.check_output(
                ["git", "rev-parse", "HEAD"],
                cwd=repo_path,
                text=True,
            ).strip()
        except Exception:
            sha = "UNKNOWN"

        try:
            author = subprocess.check_output(
                ["git", "log", "-1", "--format=%an <%ae>"],
                cwd=repo_path,
                text=True,
            ).strip()
        except Exception:
            author = "UNKNOWN"

        try:
            msg = subprocess.check_output(
                ["git", "log", "-1", "--format=%s"],
                cwd=repo_path,
                text=True,
            ).strip()
        except Exception:
            msg = "UNKNOWN"

        try:
            date = subprocess.check_output(
                ["git", "log", "-1", "--format=%cd", "--date=iso-strict"],
                cwd=repo_path,
                text=True,
            ).strip()
        except Exception:
            date = "UNKNOWN"

        return GitRepoMetadata(
            url=repo_url,
            branch=branch,
            commit_sha=sha,
            commit_author=author,
            commit_message=msg,
            commit_date=date,
        )
