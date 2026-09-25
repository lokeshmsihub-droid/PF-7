"""
Native JavaScript Security Rule Scanner.
Detects common Node.js / Express security flaws such as Command Injection, Code Injection, and Insecure Deserialization.
"""
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class JSSASTHit:
    rule_id: str
    cwe: str
    title: str
    description: str
    severity: str
    line_number: int
    start_column: int
    end_column: int
    sink_call: str
    snippet: str


class JavaScriptScanner:
    PATTERNS = [
        {
            "rule_id": "NODE-CODE-INJECTION-EVAL",
            "cwe": "CWE-094",
            "title": "Use of Dangerous eval() Sink",
            "description": "Dynamic code execution via eval() allows arbitrary code execution if untrusted input is passed.",
            "severity": "CRITICAL",
            "regex": re.compile(r"\beval\s*\(([^)]+)\)"),
        },
        {
            "rule_id": "NODE-CMD-INJECTION-EXEC",
            "cwe": "CWE-078",
            "title": "Command Injection via child_process.exec()",
            "description": "child_process.exec() or execSync() invokes an operating system shell which is vulnerable to command injection.",
            "severity": "CRITICAL",
            "regex": re.compile(r"\b(exec|execSync)\s*\(([^)]+)\)"),
        },
        {
            "rule_id": "NODE-NOSQL-INJECTION-WHERE",
            "cwe": "CWE-943",
            "title": "NoSQL Injection via $where Expression",
            "description": "MongoDB $where clauses execute arbitrary JavaScript on the database engine and are vulnerable to NoSQL injection.",
            "severity": "HIGH",
            "regex": re.compile(r"['\"]\$where['\"]\s*:\s*([^,}]+)"),
        },
        {
            "rule_id": "NODE-INSECURE-DESERIALIZATION",
            "cwe": "CWE-502",
            "title": "Insecure Deserialization via node-serialize",
            "description": "Untrusted deserialization using unserialize() or node-serialize allows arbitrary remote code execution.",
            "severity": "CRITICAL",
            "regex": re.compile(r"\bunserialize\s*\(([^)]+)\)"),
        },
    ]

    @classmethod
    def scan_code(cls, code: str, rel_path: str) -> List[JSSASTHit]:
        hits: List[JSSASTHit] = []
        lines = code.splitlines()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            # Skip comments
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue

            for p in cls.PATTERNS:
                m = p["regex"].search(line)
                if m:
                    # Ignore safe constant/static strings if obviously benign
                    arg = m.group(1).strip() if len(m.groups()) >= 1 else ""
                    # Simple filter to skip literal string with no concat/variables in eval
                    if p["rule_id"] == "NODE-CODE-INJECTION-EVAL" and (arg.startswith('"') and arg.endswith('"') and "+" not in arg):
                        continue

                    hits.append(JSSASTHit(
                        rule_id=p["rule_id"],
                        cwe=p["cwe"],
                        title=p["title"],
                        description=p["description"],
                        severity=p["severity"],
                        line_number=idx,
                        start_column=m.start() + 1,
                        end_column=m.end() + 1,
                        sink_call=m.group(0),
                        snippet=line.strip(),
                    ))

        return hits
