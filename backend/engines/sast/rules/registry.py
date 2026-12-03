"""
Built-in SAST Rule Registry.
Curated security rules for Python and JavaScript / TypeScript reverse-engineered from security rule sets.
"""
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from .schema import SASTRule
from .compiler import RuleCompiler

BUILTIN_RULES_DATA = [
    # ------------------- PYTHON RULES -------------------
    {
        "id": "python-command-injection-shell-true",
        "message": "Found subprocess call with 'shell=True'. Untrusted input can lead to arbitrary command execution.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "category": "Command Injection",
        "remediation": "Replace with subprocess.run(..., shell=False) passing an argument list.",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-78",
            "owasp": "A03:2021-Injection",
            "category": "Command Injection",
        },
        "pattern-either": [
            {"pattern": "subprocess.Popen(..., shell=True, ...)"},
            {"pattern": "subprocess.run(..., shell=True, ...)"},
            {"pattern": "subprocess.call(..., shell=True, ...)"},
            {"pattern": "subprocess.check_call(..., shell=True, ...)"},
            {"pattern": "subprocess.check_output(..., shell=True, ...)"},
        ],
        "fix": "subprocess.run(..., shell=False, ...)",
    },
    {
        "id": "python-eval-code-execution",
        "message": "Dynamic code execution via 'eval()' or 'exec()'. If arguments are user-controlled, this permits RCE.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "category": "Code Execution",
        "remediation": "Avoid dynamic code execution with eval/exec. Use safe parsing or dispatch dictionaries.",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-95",
            "owasp": "A03:2021-Injection",
            "category": "Code Execution",
        },
        "pattern-either": [
            {"pattern": "eval($X, ...)"},
            {"pattern": "exec($X, ...)"},
        ],
    },
    {
        "id": "python-insecure-deserialization-pickle",
        "message": "Deserializing untrusted data with 'pickle.loads' or 'pickle.load' can result in arbitrary code execution.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "category": "Insecure Deserialization",
        "remediation": "Use safe serialization formats like JSON instead of pickle.",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-502",
            "owasp": "A08:2021-Software and Data Integrity Failures",
            "category": "Insecure Deserialization",
        },
        "pattern-either": [
            {"pattern": "pickle.loads($X)"},
            {"pattern": "pickle.load($X)"},
            {"pattern": "_pickle.loads($X)"},
        ],
    },
    {
        "id": "python-insecure-yaml-load",
        "message": "Use of unsafe 'yaml.load()' without SafeLoader allows arbitrary object instantiation.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "category": "Insecure Deserialization",
        "remediation": "Use yaml.safe_load() instead of yaml.load().",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-502",
            "owasp": "A08:2021-Software and Data Integrity Failures",
            "category": "Insecure Deserialization",
        },
        "pattern": "yaml.load($X, ...)",
        "fix": "yaml.safe_load($X)",
    },
    {
        "id": "python-weak-cryptographic-hash-md5",
        "message": "MD5 is a cryptographically broken hash function vulnerable to collision attacks.",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "category": "Weak Cryptography",
        "remediation": "Replace MD5 with SHA-256 or another approved cryptographic hash.",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-327",
            "owasp": "A02:2021-Cryptographic Failures",
            "category": "Weak Cryptography",
        },
        "pattern-either": [
            {"pattern": "hashlib.md5(...)"},
            {"pattern": "hashlib.sha1(...)"},
        ],
        "fix": "hashlib.sha256(...)",
    },
    {
        "id": "python-ssl-disabled-verify",
        "message": "SSL certificate verification is explicitly disabled with 'verify=False', exposing HTTP traffic to MITM eavesdropping and tampering.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "category": "Insecure Transport",
        "remediation": "Remove verify=False or provide a valid CA trust bundle.",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-295",
            "owasp": "A02:2021-Cryptographic Failures",
            "category": "Insecure Transport",
        },
        "pattern-either": [
            {"pattern": "requests.get(..., verify=False, ...)"},
            {"pattern": "requests.post(..., verify=False, ...)"},
            {"pattern": "requests.put(..., verify=False, ...)"},
            {"pattern": "requests.delete(..., verify=False, ...)"},
            {"pattern": "httpx.get(..., verify=False, ...)"},
            {"pattern": "httpx.post(..., verify=False, ...)"},
            {"pattern": "httpx.Client(..., verify=False, ...)"},
        ],
    },
    {
        "id": "python-flask-debug-true",
        "message": "Flask application launched with debug=True. Running debug mode in production enables the interactive PIN debugger and arbitrary code execution.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "category": "Security Misconfiguration",
        "remediation": "Disable debug mode: app.run(..., debug=False).",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-489",
            "owasp": "A05:2021-Security Misconfiguration",
            "category": "Security Misconfiguration",
        },
        "pattern": "app.run(..., debug=True, ...)",
        "fix": "app.run(..., debug=False, ...)",
    },
    {
        "id": "python-insecure-tempfile-mktemp",
        "message": "Use of 'tempfile.mktemp()' is insecure and vulnerable to symlink race conditions. Use 'tempfile.NamedTemporaryFile()' instead.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "category": "Insecure Temporary File",
        "remediation": "Replace tempfile.mktemp() with tempfile.NamedTemporaryFile() or tempfile.mkstemp().",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-377",
            "owasp": "A01:2021-Broken Access Control",
            "category": "Insecure Temporary File",
        },
        "pattern": "tempfile.mktemp(...)",
    },
    {
        "id": "python-tarfile-extractall-traversal",
        "message": "Extracting tar archives with 'tarfile.extractall()' without path validation allows arbitrary file overwrite via path traversal.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "category": "Path Traversal",
        "remediation": "Validate member paths before extraction or pass filter='data' on Python 3.12+.",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-22",
            "owasp": "A01:2021-Broken Access Control",
            "category": "Path Traversal",
        },
        "pattern": "tarfile.extractall(...)",
    },
    {
        "id": "python-bind-all-interfaces",
        "message": "Binding server to all network interfaces ('0.0.0.0') exposes the service externally rather than restricting to localhost.",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "category": "Security Misconfiguration",
        "remediation": "Bind to '127.0.0.1' for local access or use an authenticated reverse proxy.",
        "languages": ["python"],
        "metadata": {
            "cwe": "CWE-1188",
            "owasp": "A05:2021-Security Misconfiguration",
            "category": "Security Misconfiguration",
        },
        "pattern-either": [
            {"pattern": "app.run(..., host='0.0.0.0', ...)"},
            {"pattern": 'app.run(..., host="0.0.0.0", ...)'},
            {"pattern": "uvicorn.run(..., host='0.0.0.0', ...)"},
            {"pattern": 'uvicorn.run(..., host="0.0.0.0", ...)'},
        ],
    },


    # ------------------- JAVASCRIPT / TYPESCRIPT RULES -------------------
    {
        "id": "javascript-eval-code-execution",
        "message": "Use of 'eval()' executes string as JavaScript code. Never pass untrusted input to eval.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "category": "Code Execution",
        "remediation": "Avoid eval(). Use JSON.parse() or dedicated parser logic.",
        "languages": ["javascript", "typescript"],
        "metadata": {
            "cwe": "CWE-95",
            "owasp": "A03:2021-Injection",
            "category": "Code Execution",
        },
        "pattern-either": [
            {"pattern": "eval($X)"},
            {"pattern": "window.eval($X)"},
            {"pattern": "global.eval($X)"},
        ],
    },
    {
        "id": "javascript-command-injection-child-process",
        "message": "Invoking system commands with child_process.exec can lead to command injection.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "category": "Command Injection",
        "remediation": "Use child_process.execFile() or avoid passing concatenated user input to shell.",
        "languages": ["javascript", "typescript"],
        "metadata": {
            "cwe": "CWE-78",
            "owasp": "A03:2021-Injection",
            "category": "Command Injection",
        },
        "pattern-either": [
            {"pattern": "child_process.exec($CMD, ...)"},
            {"pattern": "cp.exec($CMD, ...)"},
            {"pattern": "require('child_process').exec($CMD, ...)"},
        ],
    },
    {
        "id": "javascript-insecure-deserialization",
        "message": "Use of node-serialize or serialize-javascript with unserialize() leads to Remote Code Execution.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "category": "Insecure Deserialization",
        "remediation": "Do not deserialize untrusted data with serialize.unserialize(). Use JSON.parse().",
        "languages": ["javascript", "typescript"],
        "metadata": {
            "cwe": "CWE-502",
            "owasp": "A08:2021-Software and Data Integrity Failures",
            "category": "Insecure Deserialization",
        },
        "pattern-either": [
            {"pattern": "serialize.unserialize($DATA)"},
            {"pattern": "unserialize($DATA)"},
        ],
    },
    {
        "id": "javascript-weak-hash-md5",
        "message": "Creating an MD5 or SHA1 hash with crypto.createHash is insecure.",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "category": "Weak Cryptography",
        "remediation": "Use SHA-256 (crypto.createHash('sha256')) instead of MD5 or SHA-1.",
        "languages": ["javascript", "typescript"],
        "metadata": {
            "cwe": "CWE-327",
            "owasp": "A02:2021-Cryptographic Failures",
            "category": "Weak Cryptography",
        },
        "pattern-either": [
            {"pattern": "crypto.createHash('md5')"},
            {"pattern": "crypto.createHash('sha1')"},
            {"pattern": 'crypto.createHash("md5")'},
            {"pattern": 'crypto.createHash("sha1")'},
        ],
    },
    {
        "id": "javascript-cors-wildcard",
        "message": "CORS header 'Access-Control-Allow-Origin' set to wildcard '*'. This allows any external origin to read sensitive response data.",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "category": "Security Misconfiguration",
        "remediation": "Specify an explicit list of trusted origin domains instead of wildcard '*'.",
        "languages": ["javascript", "typescript"],
        "metadata": {
            "cwe": "CWE-942",
            "owasp": "A05:2021-Security Misconfiguration",
            "category": "Security Misconfiguration",
        },
        "pattern-either": [
            {"pattern": "res.header('Access-Control-Allow-Origin', '*')"},
            {"pattern": 'res.header("Access-Control-Allow-Origin", "*")'},
            {"pattern": "res.setHeader('Access-Control-Allow-Origin', '*')"},
            {"pattern": 'res.setHeader("Access-Control-Allow-Origin", "*")'},
        ],
    },
    {
        "id": "javascript-insecure-cookie-httponly-false",
        "message": "Cookie explicitly configured with 'httpOnly: false', making it accessible to client-side scripts via document.cookie.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "category": "Insecure Cookie",
        "remediation": "Set httpOnly: true to prevent cross-site scripting (XSS) cookie theft.",
        "languages": ["javascript", "typescript"],
        "metadata": {
            "cwe": "CWE-1004",
            "owasp": "A05:2021-Security Misconfiguration",
            "category": "Insecure Cookie",
        },
        "pattern-either": [
            {"pattern": "res.cookie(..., { ..., httpOnly: false, ... })"},
        ],
    },
    {
        "id": "javascript-jwt-none-algorithm",
        "message": "JWT configured with algorithm 'none', disabling cryptographic signature verification.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "category": "Broken Authentication",
        "remediation": "Specify secure algorithms such as HS256, RS256, or ES256.",
        "languages": ["javascript", "typescript"],
        "metadata": {
            "cwe": "CWE-327",
            "owasp": "A02:2021-Cryptographic Failures",
            "category": "Broken Authentication",
        },
        "pattern-either": [
            {"pattern": "jwt.verify(..., { ..., algorithms: ['none'], ... })"},
            {"pattern": 'jwt.verify(..., { ..., algorithms: ["none"], ... })'},
        ],
    },
    # ------------------- PHP & PHP2SHELL RULES -------------------
    {
        "id": "php2shell-session-upload-progress-rce",
        "message": "PHP session upload progress enabled/configured, exposing core runtime to PHP2Shell pre-authentication remote code execution (CVE-2026-109618 / CVE-2026-109619).",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "category": "Remote Code Execution",
        "remediation": "Upgrade PHP runtime to >= 8.2.35, >= 8.3.36, >= 8.4.27, or >= 8.5.12, and set session.upload_progress.enabled = Off in php.ini.",
        "languages": ["php"],
        "metadata": {
            "cwe": "CWE-416",
            "owasp": "A03:2021-Injection",
            "category": "Remote Code Execution",
            "cve": "CVE-2026-109618",
        },
        "pattern-either": [
            {"pattern": "session.upload_progress.enabled = On"},
            {"pattern": "ini_set('session.upload_progress.enabled', ...)"},
            {"pattern": 'ini_set("session.upload_progress.enabled", ...)'},
            {"pattern": "session.upload_progress.cleanup = Off"},
        ],
    },
    {
        "id": "php-arbitrary-command-execution-shell",
        "message": "Dynamic execution primitive invoked with untrusted superglobal parameters, permitting arbitrary remote shell execution (PHP-to-Shell).",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "category": "Command Injection",
        "remediation": "Remove dynamic execution calls. Avoid passing user input to system/eval or use escapeshellarg() with strict command whitelists.",
        "languages": ["php"],
        "metadata": {
            "cwe": "CWE-78",
            "owasp": "A03:2021-Injection",
            "category": "Command Injection",
        },
        "pattern-either": [
            {"pattern": "eval($_GET[...])"},
            {"pattern": "eval($_POST[...])"},
            {"pattern": "system($_GET[...])"},
            {"pattern": "system($_POST[...])"},
            {"pattern": "shell_exec($_GET[...])"},
            {"pattern": "shell_exec($_POST[...])"},
            {"pattern": "passthru($_GET[...])"},
            {"pattern": "passthru($_POST[...])"},
        ],
    },
]


class SASTRuleRegistry:
    """
    SAST Rule Registry.
    Loads declarative declarative YAML rule packs from disk (packs/),
    custom external rule paths, or fallback embedded rule definitions.
    """

    _cached_rules: Optional[List[SASTRule]] = None
    _custom_rule_paths: List[Path] = []

    @classmethod
    def register_custom_path(cls, path: Union[str, Path]) -> None:
        """Register an external rule file or directory to scan."""
        cls._custom_rule_paths.append(Path(path))
        cls.clear_cache()

    @classmethod
    def clear_cache(cls) -> None:
        cls._cached_rules = None

    @classmethod
    def load_from_yaml_file(cls, file_path: Union[str, Path]) -> List[SASTRule]:
        """Load and compile rules from a single declarative YAML rule file."""
        p = Path(file_path)
        if not p.is_file():
            return []
        try:
            import yaml
            with open(p, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            if not isinstance(data, dict):
                return []
            raw_rules = data.get("rules", [])
            compiled: List[SASTRule] = []
            for r_dict in raw_rules:
                if isinstance(r_dict, dict):
                    rule = RuleCompiler.compile_rule(r_dict)
                    if rule:
                        compiled.append(rule)
            return compiled
        except Exception:
            return []

    @classmethod
    def load_from_directory(cls, dir_path: Union[str, Path]) -> List[SASTRule]:
        """Load and compile all .yaml and .yml rules from a directory recursively."""
        p = Path(dir_path)
        if not p.is_dir():
            return []
        rules: List[SASTRule] = []
        for ext in ("*.yaml", "*.yml"):
            for rule_file in p.rglob(ext):
                rules.extend(cls.load_from_yaml_file(rule_file))
        return rules

    @classmethod
    def get_all_rules(cls) -> List[SASTRule]:
        """
        Returns all compiled SAST rules.
        Priority:
        1. Built-in declarative YAML rule packs in `packs/` directory.
        2. Any registered custom rule paths.
        3. Fallback to embedded BUILTIN_RULES_DATA if no YAML rules are found.
        """
        if cls._cached_rules is not None:
            return cls._cached_rules

        rules_by_id: Dict[str, SASTRule] = {}

        # 1. Load from built-in YAML packs directory
        packs_dir = Path(__file__).parent / "packs"
        if packs_dir.is_dir():
            yaml_rules = cls.load_from_directory(packs_dir)
            for r in yaml_rules:
                rules_by_id[r.id] = r

        # 2. Load from custom registered paths
        for path in cls._custom_rule_paths:
            if path.is_file():
                for r in cls.load_from_yaml_file(path):
                    rules_by_id[r.id] = r
            elif path.is_dir():
                for r in cls.load_from_directory(path):
                    rules_by_id[r.id] = r

        # 3. Fallback to embedded BUILTIN_RULES_DATA if nothing was loaded
        if not rules_by_id:
            for r_dict in BUILTIN_RULES_DATA:
                compiled = RuleCompiler.compile_rule(r_dict)
                if compiled:
                    rules_by_id[compiled.id] = compiled

        cls._cached_rules = list(rules_by_id.values())
        return cls._cached_rules

    @classmethod
    def get_rules_for_language(cls, language: str) -> List[SASTRule]:
        lang_lower = language.lower()
        return [r for r in cls.get_all_rules() if lang_lower in r.languages]
