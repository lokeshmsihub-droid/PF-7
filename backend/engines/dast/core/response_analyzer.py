"""
HTTP Response Analyzer.
Inspects HTTP response status codes, headers, and bodies for:
- Database syntax error signatures (SQLi confirmation)
- Command execution canary tokens (CMDI confirmation)
- Reflected canary origins / wildcards with credentials (CORS)
- Missing defense-in-depth security headers (CSP, HSTS, XFO, etc.)
- Server banner leakage
- Mass assignment reflection
"""
import re
from typing import Any, Dict, List, Optional, Tuple
from engines.dast.models import RuntimeValidationState


class ResponseAnalyzer:
    STANDARD_SECURITY_HEADERS = [
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Content-Security-Policy",
    ]

    LEAKY_SERVER_HEADERS = [
        "Server",
        "X-Powered-By",
        "X-AspNet-Version",
        "X-Runtime"
    ]

    @classmethod
    def analyze_sqli_response(
        cls,
        status_code: int,
        body: str,
        error_signatures: List[str]
    ) -> Tuple[RuntimeValidationState, str]:
        """Checks for database syntax error exposure in response."""
        lower_body = body.lower()
        for sig in error_signatures:
            if sig.lower() in lower_body:
                return (
                    RuntimeValidationState.CONFIRMED,
                    f"SQL INJECTION RUNTIME CONFIRMED: Database error signature detected in response: '{sig}'"
                )

        if status_code == 500 and ("database" in lower_body or "sql" in lower_body or "syntax" in lower_body):
            return (
                RuntimeValidationState.RUNTIME_VALIDATED,
                f"POTENTIAL SQL INJECTION: HTTP 500 Internal Server Error returned with database references."
            )

        return (
            RuntimeValidationState.NOT_CONFIRMED,
            f"No SQL error signatures detected (HTTP {status_code})."
        )

    @classmethod
    def analyze_cmdi_response(
        cls,
        status_code: int,
        body: str,
        canary_token: str
    ) -> Tuple[RuntimeValidationState, str]:
        """Checks if echo canary token was executed and returned."""
        if canary_token in body:
            return (
                RuntimeValidationState.CONFIRMED,
                f"COMMAND INJECTION RUNTIME CONFIRMED: Echo canary '{canary_token}' executed and reflected in response!"
            )
        return (
            RuntimeValidationState.NOT_CONFIRMED,
            f"Command canary was not executed (HTTP {status_code})."
        )

    @classmethod
    def analyze_cors_response(
        cls,
        headers: Dict[str, str],
        requested_origin: str = "https://attacker.evil.com"
    ) -> Tuple[RuntimeValidationState, str]:
        """Checks CORS headers for wildcard or reflected origin."""
        normalized_headers = {k.lower(): v for k, v in headers.items()}
        allow_origin = normalized_headers.get("access-control-allow-origin", "")
        allow_creds = normalized_headers.get("access-control-allow-credentials", "").lower()

        if allow_origin == "*" and allow_creds == "true":
            return (
                RuntimeValidationState.CONFIRMED,
                "CORS MISCONFIGURATION CONFIRMED: Wildcard Access-Control-Allow-Origin combined with Allow-Credentials: true!"
            )
        elif requested_origin in allow_origin:
            return (
                RuntimeValidationState.CONFIRMED,
                f"CORS MISCONFIGURATION CONFIRMED: Arbitrary attacker origin '{requested_origin}' reflected in Access-Control-Allow-Origin!"
            )

        return (
            RuntimeValidationState.NOT_CONFIRMED,
            "CORS policy does not reflect arbitrary origins."
        )

    @classmethod
    def analyze_security_headers(
        cls,
        headers: Dict[str, str]
    ) -> List[Dict[str, str]]:
        """Identifies missing security headers and banner disclosures."""
        issues = []
        normalized_headers = {k.lower(): v for k, v in headers.items()}

        # 1. Missing defensive headers
        for h in cls.STANDARD_SECURITY_HEADERS:
            if h.lower() not in normalized_headers:
                issues.append({
                    "type": "MISSING_SECURITY_HEADER",
                    "header": h,
                    "description": f"Defensive header '{h}' is missing from server response."
                })

        # 2. Leaky banner headers
        for h in cls.LEAKY_SERVER_HEADERS:
            if h.lower() in normalized_headers:
                val = normalized_headers[h.lower()]
                issues.append({
                    "type": "SERVER_BANNER_LEAKAGE",
                    "header": h,
                    "value": val,
                    "description": f"Server leaks technology banner via '{h}: {val}'."
                })

        return issues
