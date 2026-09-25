"""
Git History Source Streamer.
Extracts commit diff lines as SecretFragments to detect secrets deleted or modified across git history.
"""
import subprocess
from pathlib import Path
from typing import Iterator
from engines.secrets.sources.fragment import SecretFragment


class GitHistorySource:
    @staticmethod
    def is_git_repo(repo_path: str) -> bool:
        return (Path(repo_path) / ".git").exists()

    @classmethod
    def stream_fragments(cls, repo_path: str) -> Iterator[SecretFragment]:
        """Stream additions (+) from git log -p as SecretFragments."""
        if not cls.is_git_repo(repo_path):
            return

        cmd = ["git", "log", "-p", "-U0", "--full-history"]
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=repo_path,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="ignore",
            )
        except Exception:
            return

        current_commit = ""
        current_author = ""
        current_file = ""
        current_line_num = 1

        for raw_line in proc.stdout:
            line = raw_line.rstrip("\r\n")

            if line.startswith("commit "):
                current_commit = line.split()[1]
            elif line.startswith("Author: "):
                current_author = line[8:].strip()
            elif line.startswith("+++ b/"):
                current_file = line[6:].strip()
            elif line.startswith("@@ "):
                # Parse diff hunk header: @@ -old,len +new,len @@
                parts = line.split()
                if len(parts) >= 3 and parts[2].startswith("+"):
                    hunk_info = parts[2][1:].split(",")
                    try:
                        current_line_num = int(hunk_info[0])
                    except ValueError:
                        current_line_num = 1
            elif line.startswith("+") and not line.startswith("+++"):
                added_content = line[1:]
                yield SecretFragment(
                    content=added_content,
                    file_path=current_file or "unknown",
                    line_number=current_line_num,
                    source_type="git_diff",
                    commit_sha=current_commit,
                    commit_author=current_author,
                    metadata={"is_diff_addition": True},
                )
                current_line_num += 1

        proc.stdout.close()
        proc.wait()
