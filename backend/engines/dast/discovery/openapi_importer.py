"""
OpenAPI / Swagger Specification Importer & Reconciler.
Parses OpenAPI 3.x / Swagger 2.0 schemas and compares documented contracts
with actual source-discovered endpoints to identify undocumented attack surface,
parameter mismatches, and auth divergences.
"""
import json
import yaml
from pathlib import Path
from typing import Any, Dict, List, Tuple
from engines.dast.models import (
    ApiEndpoint,
    ApiInventory,
    ApiParameter,
    AuthRequirement,
    HttpMethod,
)


class OpenAPIImporter:
    def __init__(self):
        pass

    def parse_spec_file(self, spec_path: Path) -> List[ApiEndpoint]:
        """Parses an OpenAPI JSON or YAML file into ApiEndpoint definitions."""
        try:
            content = spec_path.read_text(encoding="utf-8")
            if spec_path.suffix in [".yaml", ".yml"]:
                spec = yaml.safe_load(content)
            else:
                spec = json.loads(content)
        except Exception as e:
            raise ValueError(f"Failed to parse OpenAPI spec at {spec_path}: {e}")

        return self.parse_spec_dict(spec)

    def parse_spec_dict(self, spec: Dict[str, Any]) -> List[ApiEndpoint]:
        endpoints: List[ApiEndpoint] = []
        paths = spec.get("paths", {})

        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            for method_str, op in path_item.items():
                if method_str.upper() not in [m.value for m in HttpMethod]:
                    continue
                if not isinstance(op, dict):
                    continue

                method = HttpMethod(method_str.upper())
                params: List[ApiParameter] = []

                # Operation parameters + path-level parameters
                raw_params = list(op.get("parameters", [])) + list(path_item.get("parameters", []))
                for p in raw_params:
                    if isinstance(p, dict):
                        params.append(ApiParameter(
                            name=p.get("name", ""),
                            in_location=p.get("in", "query"),
                            param_type=p.get("schema", {}).get("type", "string"),
                            required=p.get("required", False),
                            description=p.get("description", "")
                        ))

                # Security / Auth check
                security = op.get("security", spec.get("security", []))
                auth_req = AuthRequirement.REQUIRED_JWT if security else AuthRequirement.NONE

                endpoints.append(ApiEndpoint(
                    path=path,
                    method=method,
                    parameters=params,
                    request_body_schema=op.get("requestBody", {}),
                    response_schema=op.get("responses", {}),
                    auth_requirement=auth_req,
                    route_handler=op.get("operationId", ""),
                    is_documented=True,
                    tags=op.get("tags", [])
                ))

        return endpoints

    def reconcile(
        self,
        source_endpoints: List[ApiEndpoint],
        spec_endpoints: List[ApiEndpoint]
    ) -> ApiInventory:
        """
        Reconciles source-discovered routes against OpenAPI documentation.
        Detects undocumented shadow endpoints and authentication discrepancies.
        """
        inventory = ApiInventory()
        spec_map = {e.key: e for e in spec_endpoints}
        source_map = {e.key: e for e in source_endpoints}

        # 1. Evaluate all source endpoints
        for s_ep in source_endpoints:
            if s_ep.key in spec_map:
                s_ep.is_documented = True
                spec_ep = spec_map[s_ep.key]

                # Check for auth discrepancy
                if s_ep.auth_requirement != spec_ep.auth_requirement:
                    inventory.spec_discrepancies.append({
                        "endpoint": s_ep.key,
                        "type": "AUTH_MISMATCH",
                        "source_auth": s_ep.auth_requirement.value,
                        "spec_auth": spec_ep.auth_requirement.value,
                        "description": (
                            f"Endpoint {s_ep.key} documented with auth={spec_ep.auth_requirement.value} "
                            f"but source code implements auth={s_ep.auth_requirement.value}."
                        )
                    })
                inventory.endpoints.append(s_ep)
            else:
                s_ep.is_documented = False
                inventory.undocumented_endpoints.append(s_ep)
                inventory.endpoints.append(s_ep)
                inventory.spec_discrepancies.append({
                    "endpoint": s_ep.key,
                    "type": "UNDOCUMENTED_SHADOW_ENDPOINT",
                    "source_file": s_ep.source_file,
                    "description": f"Endpoint {s_ep.key} discovered in source code but missing from OpenAPI specification."
                })

        # 2. Endpoints in spec but missing from source code (Zombie endpoints)
        for spec_key, spec_ep in spec_map.items():
            if spec_key not in source_map:
                inventory.spec_discrepancies.append({
                    "endpoint": spec_key,
                    "type": "ORPHANED_SPEC_ENDPOINT",
                    "description": f"Endpoint {spec_key} declared in OpenAPI spec but has no matching route in source code."
                })

        inventory.compute_stats()
        return inventory
