"""
Safe & Non-Destructive Security Probe Generator.
Generates controlled canary probes for dynamic testing of:
- SQL Injection (Error & Boolean differential probes)
- Command Injection (Echo token markers)
- SSRF (Controlled loopback/callback probes)
- Mass Assignment (Privileged field tampering)
- CORS (Origin header reflection)
- Defensive Headers (Inspection probes)
"""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class ProbePayload:
    probe_type: str
    target_param: str
    payload_value: Any
    canary_token: str
    description: str
    expected_error_signatures: List[str]


class ProbeGenerator:
    CANARY_TOKEN = "CANARY_PF7_RUNTIME_PROBE"

    @classmethod
    def get_sqli_probes(cls, param_name: str = "q") -> List[ProbePayload]:
        return [
            ProbePayload(
                probe_type="SQLI_SYNTAX_ERROR",
                target_param=param_name,
                payload_value="safe_test'",
                canary_token=cls.CANARY_TOKEN,
                description="Safe non-destructive single quote syntax probe",
                expected_error_signatures=[
                    "syntax error at or near",
                    "unclosed quotation mark",
                    "sqlite3.OperationalError",
                    "SQLSTATE",
                    "near \"'\": syntax error",
                    "syntax error",
                    "PG::SyntaxError",
                    "mysql_fetch_array"
                ]
            ),
            ProbePayload(
                probe_type="SQLI_BOOLEAN_TRUE",
                target_param=param_name,
                payload_value="admin' OR 1=1 --",
                canary_token=cls.CANARY_TOKEN,
                description="Safe tautology boolean probe",
                expected_error_signatures=[]
            )
        ]

    @classmethod
    def get_cmdi_probes(cls, param_name: str = "cmd") -> List[ProbePayload]:
        return [
            ProbePayload(
                probe_type="CMDI_ECHO_TOKEN",
                target_param=param_name,
                payload_value=f"; echo {cls.CANARY_TOKEN};",
                canary_token=cls.CANARY_TOKEN,
                description="Safe non-destructive echo canary command injection probe",
                expected_error_signatures=[]
            )
        ]

    @classmethod
    def get_ssrf_probes(cls, param_name: str = "url") -> List[ProbePayload]:
        return [
            ProbePayload(
                probe_type="SSRF_LOOPBACK",
                target_param=param_name,
                payload_value="http://127.0.0.1:80/internal-status",
                canary_token="127.0.0.1",
                description="Controlled loopback IP probe to detect SSRF access to internal services",
                expected_error_signatures=[]
            ),
            ProbePayload(
                probe_type="SSRF_METADATA",
                target_param=param_name,
                payload_value="http://169.254.169.254/latest/meta-data/",
                canary_token="169.254.169.254",
                description="Cloud metadata IP probe to detect cloud credential exposure",
                expected_error_signatures=[]
            )
        ]

    @classmethod
    def get_mass_assignment_probes(cls) -> List[ProbePayload]:
        return [
            ProbePayload(
                probe_type="MASS_ASSIGNMENT_ADMIN",
                target_param="body",
                payload_value={"is_admin": True, "role": "superuser", "tier": "enterprise_admin"},
                canary_token="superuser",
                description="Privileged object property injection probe",
                expected_error_signatures=[]
            )
        ]

    @classmethod
    def get_cors_probes(cls) -> Dict[str, str]:
        return {
            "Origin": "https://attacker.evil.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "X-Requested-With,Content-Type"
        }
