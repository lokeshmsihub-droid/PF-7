"""
DAST Safety Guard & Policy Enforcement Engine.
Enforces target authorization, domain allowlists, rate limiting, request budgets,
and non-destructive payload constraints to guarantee zero disruption.
"""
import time
import logging
from typing import Dict, List, Optional
from urllib.parse import urlparse
from engines.dast.models import TargetConfig

logger = logging.getLogger("dast.safety")


class SafetyViolation(Exception):
    """Raised when a DAST probe violates safety policy or authorization bounds."""
    pass


class SafetyGuard:
    def __init__(self, config: TargetConfig):
        self.config = config
        self.request_count = 0
        self.last_request_time = 0.0
        self.audit_log: List[Dict[str, str]] = []

        # Validate target configuration upon initialization
        self.verify_authorization()

    def verify_authorization(self) -> None:
        """Strict authorization assertion."""
        if not self.config.is_authorized:
            raise SafetyViolation(
                f"SAFETY SHUTDOWN: Target '{self.config.base_url}' is NOT authorized for dynamic testing. "
                "Target authorization must be explicitly granted before executing DAST probes."
            )

        parsed = urlparse(self.config.base_url)
        host = parsed.hostname or parsed.netloc.split(":")[0]

        if host not in self.config.allowed_hosts:
            raise SafetyViolation(
                f"SAFETY SHUTDOWN: Target host '{host}' is not in allowed hosts list: {self.config.allowed_hosts}"
            )

    def authorize_request(self, method: str, url: str, payload: Optional[str] = None) -> None:
        """
        Validate single request against budget, rate limit, and non-destructive criteria.
        """
        # 1. Budget check
        if self.request_count >= self.config.request_budget_max:
            raise SafetyViolation(
                f"SAFETY STOP: Maximum request budget ({self.config.request_budget_max}) exceeded. Halting testing."
            )

        # 2. Host check
        parsed = urlparse(url)
        host = parsed.hostname or (parsed.netloc.split(":")[0] if parsed.netloc else "")
        if host and host not in self.config.allowed_hosts:
            raise SafetyViolation(f"SAFETY ERROR: Target host '{host}' is not in allowed hosts list.")

        # 3. Non-destructive safety checks
        if payload:
            destructive_signatures = [
                "DROP TABLE", "DELETE FROM", "TRUNCATE", "rm -rf", "format c:",
                "shutdown", "reboot", "mkfs", ":(){ :|:& };:"
            ]
            upper_payload = str(payload).upper()
            for sig in destructive_signatures:
                if sig.upper() in upper_payload:
                    raise SafetyViolation(
                        f"SAFETY ERROR: Payload contains destructive signature '{sig}'. Probes must be non-destructive."
                    )

        # 4. Rate limiting delay
        min_interval = 1.0 / max(1, self.config.rate_limit_per_second)
        now = time.time()
        elapsed = now - self.last_request_time
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)

        self.last_request_time = time.time()
        self.request_count += 1

        self.audit_log.append({
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "method": method,
            "url": url,
            "request_num": str(self.request_count)
        })
