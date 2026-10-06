"""
Phase 4 DAST & API Security Models.
Defines API endpoints, inventory, runtime evidence, and target execution configs.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
import datetime


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    OPTIONS = "OPTIONS"
    HEAD = "HEAD"


class AuthRequirement(str, Enum):
    NONE = "NONE"
    REQUIRED_JWT = "REQUIRED_JWT"
    REQUIRED_SESSION = "REQUIRED_SESSION"
    REQUIRED_API_KEY = "REQUIRED_API_KEY"
    UNKNOWN = "UNKNOWN"


class RuntimeValidationState(str, Enum):
    CONFIRMED = "CONFIRMED"
    RUNTIME_VALIDATED = "RUNTIME_VALIDATED"
    NOT_CONFIRMED = "NOT_CONFIRMED"
    UNKNOWN = "UNKNOWN"
    ERROR = "ERROR"


@dataclass
class ApiParameter:
    name: str
    in_location: str  # "path", "query", "header", "body"
    param_type: str = "string"
    required: bool = False
    description: str = ""


@dataclass
class ApiEndpoint:
    path: str
    method: HttpMethod
    parameters: List[ApiParameter] = field(default_factory=list)
    request_body_schema: Dict[str, Any] = field(default_factory=dict)
    response_schema: Dict[str, Any] = field(default_factory=dict)
    auth_requirement: AuthRequirement = AuthRequirement.UNKNOWN
    route_handler: str = ""
    source_file: Optional[str] = None
    line_number: Optional[int] = None
    is_documented: bool = False
    tags: List[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.method.value} {self.path}"


@dataclass
class ApiInventory:
    endpoints: List[ApiEndpoint] = field(default_factory=list)
    undocumented_endpoints: List[ApiEndpoint] = field(default_factory=list)
    spec_discrepancies: List[Dict[str, Any]] = field(default_factory=list)
    total_routes: int = 0
    protected_routes: int = 0
    public_routes: int = 0

    def compute_stats(self):
        self.total_routes = len(self.endpoints)
        self.protected_routes = sum(
            1 for e in self.endpoints if e.auth_requirement != AuthRequirement.NONE
        )
        self.public_routes = self.total_routes - self.protected_routes


@dataclass
class RuntimeEvidence:
    """Canonical runtime evidence capturing exact HTTP traffic and behavioral observation."""
    endpoint: str
    http_method: str
    test_case_id: str
    request_url: str
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body: Optional[str] = None
    auth_context: str = "anonymous"
    response_status: int = 0
    response_headers: Dict[str, str] = field(default_factory=dict)
    response_body_summary: str = ""
    observed_behavior: str = ""
    timestamp: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    environment: str = "controlled_test"
    validation_state: RuntimeValidationState = RuntimeValidationState.UNKNOWN
    finding_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "http_method": self.http_method,
            "test_case_id": self.test_case_id,
            "request_url": self.request_url,
            "request_headers": self.request_headers,
            "request_body": self.request_body,
            "auth_context": self.auth_context,
            "response_status": self.response_status,
            "response_headers": self.response_headers,
            "response_body_summary": self.response_body_summary,
            "observed_behavior": self.observed_behavior,
            "timestamp": self.timestamp,
            "environment": self.environment,
            "validation_state": self.validation_state.value,
            "finding_id": self.finding_id
        }


@dataclass
class TargetConfig:
    """DAST Target Scope and Safety Authorization Configuration."""
    base_url: str
    is_authorized: bool = False
    rate_limit_per_second: int = 10
    request_budget_max: int = 500
    allowed_hosts: List[str] = field(default_factory=lambda: ["127.0.0.1", "localhost", "testserver"])
    allowed_paths: List[str] = field(default_factory=lambda: ["/api/.*"])
    custom_headers: Dict[str, str] = field(default_factory=dict)
    dry_run: bool = False
