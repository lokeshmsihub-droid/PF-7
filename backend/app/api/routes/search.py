"""
Fleet Security Search & Threat Hunting API Router.
Powered by Zoekt Positional Trigrams & Inverted Index.
Enables sub-millisecond multi-repository search, pattern hunting, and security discovery.
"""
from fastapi import APIRouter, Query, HTTPException
from typing import Any, Dict, List, Optional
from app.services.zoekt_service import zoekt_service

router = APIRouter(prefix="/api/search", tags=["Fleet Security Search & Threat Hunter"])


@router.get("/threat-hunt")
def threat_hunt(
    q: str = Query(..., description="Search query (supports Zoekt syntax: repo:, file:, regex:, or raw text)"),
    repo: Optional[str] = Query(None, description="Optional repository name filter"),
    max_results: int = Query(100, ge=1, le=500, description="Maximum matches to return"),
) -> Dict[str, Any]:
    """
    Execute instant cross-repository security pattern search across all indexed repos.
    Sub-millisecond latency powered by Zoekt Trigram Inverted Index.
    """
    if not q.strip():
        raise HTTPException(status_code=400, detail="Search query 'q' cannot be empty.")

    result = zoekt_service.search_fleet(query=q, repo_filter=repo, max_results=max_results)
    return result.to_dict()


@router.get("/status")
def get_fleet_search_status() -> Dict[str, Any]:
    """Returns indexing and engine operational status for the Zoekt fleet search."""
    shards_info = []
    total_files = 0
    total_lines = 0

    for name, shard in zoekt_service.shards.items():
        total_files += shard.files_indexed
        total_lines += shard.total_lines
        shards_info.append({
            "repo_name": name,
            "commit_sha": shard.commit_sha,
            "files_indexed": shard.files_indexed,
            "total_lines": shard.total_lines,
        })

    return {
        "engine": "native_zoekt_go" if zoekt_service.native_zoekt_bin else "in_process_trigram_python",
        "native_binary_path": zoekt_service.native_zoekt_bin,
        "indexed_repositories_count": len(zoekt_service.shards),
        "total_files_indexed": total_files,
        "total_lines_indexed": total_lines,
        "repositories": shards_info,
    }


@router.post("/index-workspace")
def index_workspace(
    workspace_path: str = Query(..., description="Absolute path to workspace or repository"),
    repo_name: str = Query(..., description="Unique repository name/slug"),
    commit_sha: str = Query("HEAD", description="Commit SHA for cache invalidation"),
) -> Dict[str, Any]:
    """Manually triggers indexing or re-indexing of a repository workspace into the Zoekt fleet index."""
    stats = zoekt_service.index_workspace(
        workspace_path=workspace_path,
        repo_name=repo_name,
        commit_sha=commit_sha,
    )
    return {
        "status": "INDEXED",
        "repo_name": stats.repo_name,
        "commit_sha": stats.commit_sha,
        "files_indexed": stats.files_indexed,
        "total_lines": stats.total_lines,
        "duration_ms": stats.duration_ms,
        "cached": stats.cached,
    }
