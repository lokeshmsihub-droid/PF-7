"""
Static Source Code Route Discovery.
Extracts API endpoints, HTTP methods, route handlers, parameters, and auth guards
directly from source files (Express.js, FastAPI, Next.js App Router).
"""
import re
from pathlib import Path
from typing import List, Optional
from engines.dast.models import ApiEndpoint, ApiParameter, AuthRequirement, HttpMethod


class SourceRouteFinder:
    def __init__(self, workspace_root: Path):
        self.workspace_root = workspace_root

    def discover_all_routes(self) -> List[ApiEndpoint]:
        endpoints: List[ApiEndpoint] = []
        for file_path in self.workspace_root.glob("**/*.*"):
            if any(p in file_path.parts for p in ["node_modules", ".venv", ".git", "dist", "build"]):
                continue

            suffix = file_path.suffix.lower()
            if suffix in [".js", ".ts", ".jsx", ".tsx"]:
                endpoints.extend(self._extract_js_ts_routes(file_path))
            elif suffix == ".py":
                endpoints.extend(self._extract_python_routes(file_path))

        return endpoints

    def _extract_js_ts_routes(self, file_path: Path) -> List[ApiEndpoint]:
        endpoints: List[ApiEndpoint] = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return endpoints

        lines = content.splitlines()

        # 1. Express pattern: app.get('/api/users', authMiddleware, handler) or router.post(...)
        express_pattern = re.compile(
            r"""(?:app|router)\.(get|post|put|delete|patch|options)\s*\(\s*['"`]([^'"`]+)['"`](.*?)\)""",
            re.MULTILINE
        )

        for match in express_pattern.finditer(content):
            method_str = match.group(1).upper()
            route_path = match.group(2)
            args_str = match.group(3)

            # Determine line number
            start_pos = match.start()
            line_no = content[:start_pos].count("\n") + 1

            # Auth requirement heuristic
            auth_req = AuthRequirement.NONE
            if any(term in args_str for term in ["auth", "token", "jwt", "protect", "verify", "guard"]):
                auth_req = AuthRequirement.REQUIRED_JWT

            # Extract path parameters (:id)
            params: List[ApiParameter] = []
            for param_match in re.finditer(r":([a-zA-Z0-9_]+)", route_path):
                params.append(ApiParameter(
                    name=param_match.group(1),
                    in_location="path",
                    param_type="string",
                    required=True
                ))

            endpoints.append(ApiEndpoint(
                path=route_path,
                method=HttpMethod(method_str),
                parameters=params,
                auth_requirement=auth_req,
                route_handler=f"Express handler in {file_path.name}:{line_no}",
                source_file=str(file_path.relative_to(self.workspace_root)),
                line_number=line_no,
                tags=["express", "rest"]
            ))

        # 2. Next.js App Router API route pattern: app/api/.../route.ts
        if "app/api" in str(file_path) and file_path.name in ["route.ts", "route.js"]:
            rel = file_path.relative_to(self.workspace_root)
            parts = list(rel.parts)
            # Find index of 'api'
            try:
                api_idx = parts.index("api")
                route_subpath = "/" + "/".join(parts[api_idx:-1])
                # Convert [param] to :param
                normalized_path = re.sub(r"\[([a-zA-Z0-9_]+)\]", r":\1", route_subpath)

                for method_name in ["GET", "POST", "PUT", "DELETE", "PATCH"]:
                    if f"export async function {method_name}" in content or f"export function {method_name}" in content:
                        auth_req = AuthRequirement.NONE
                        if any(term in content for term in ["getServerSession", "auth()", "verifyAuth", "jwt"]):
                            auth_req = AuthRequirement.REQUIRED_JWT

                        endpoints.append(ApiEndpoint(
                            path=normalized_path,
                            method=HttpMethod(method_name),
                            auth_requirement=auth_req,
                            route_handler=f"Next.js App Router {method_name}",
                            source_file=str(rel),
                            line_number=1,
                            tags=["nextjs", "app-router"]
                        ))
            except ValueError:
                pass

        return endpoints

    def _extract_python_routes(self, file_path: Path) -> List[ApiEndpoint]:
        endpoints: List[ApiEndpoint] = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return endpoints

        # FastAPI / Flask decorator pattern: @app.get("/api/users", dependencies=[...])
        fastapi_pattern = re.compile(
            r"""@(?:app|router|api)\.(get|post|put|delete|patch|options)\s*\(\s*["']([^"']+)["'](.*?)\)\s*\n\s*(?:async\s+)?def\s+([a-zA-Z0-9_]+)\s*\((.*?)\)""",
            re.MULTILINE | re.DOTALL
        )

        for match in fastapi_pattern.finditer(content):
            method_str = match.group(1).upper()
            route_path = match.group(2)
            decorator_args = match.group(3)
            func_name = match.group(4)
            func_params = match.group(5)

            start_pos = match.start()
            line_no = content[:start_pos].count("\n") + 1

            # Detect auth dependencies
            auth_req = AuthRequirement.NONE
            if any(term in decorator_args or term in func_params for term in ["current_user", "Depends(get_current_user)", "Security(", "OAuth2", "HTTPBearer"]):
                auth_req = AuthRequirement.REQUIRED_JWT

            # Extract path params {id}
            params: List[ApiParameter] = []
            for param_match in re.finditer(r"\{([a-zA-Z0-9_]+)\}", route_path):
                params.append(ApiParameter(
                    name=param_match.group(1),
                    in_location="path",
                    param_type="string",
                    required=True
                ))

            # Extract query params from func_params
            for p_chunk in func_params.split(","):
                p_chunk = p_chunk.strip()
                if not p_chunk or p_chunk.startswith("*") or p_chunk.startswith("authorization") or "Header(" in p_chunk or "Depends(" in p_chunk:
                    continue
                p_name = p_chunk.split(":")[0].split("=")[0].strip()
                if p_name and not any(p.name == p_name for p in params):
                    params.append(ApiParameter(
                        name=p_name,
                        in_location="query",
                        param_type="string",
                        required=False
                    ))

            endpoints.append(ApiEndpoint(
                path=route_path,
                method=HttpMethod(method_str),
                parameters=params,
                auth_requirement=auth_req,
                route_handler=func_name,
                source_file=str(file_path.relative_to(self.workspace_root)),
                line_number=line_no,
                tags=["fastapi", "rest"]
            ))

        return endpoints
