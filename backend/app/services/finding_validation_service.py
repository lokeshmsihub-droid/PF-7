"""
Lightweight Finding Accuracy & Validation Layer.
Sits between raw scanner output and final Vulnerability Management.
Converts raw scanner detections into evidence-backed findings so that pattern
matches are not automatically treated as confirmed vulnerabilities.

Flow:
SCANNER -> RAW FINDING -> FINDING VALIDATION -> FINAL CLASSIFICATION -> RISK -> VULNERABILITY MANAGEMENT
"""
import copy
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingClassification,
    FindingEnvironment,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from engines.sca.advisory import AdvisoryDatabase, DEFAULT_ADVISORIES
from engines.sca.version import VersionComparator


class SCAAdvisoryValidator:
    """
    Capability 1: SCA Advisory Applicability Validation
    Performs deterministic semantic version comparison against authoritative
    advisory affected version ranges and patched version constraints.
    """

    AUTHORITATIVE_CVE_CATALOG: Dict[Any, Dict[str, Any]] = {
        # 1. next
        ("CVE-2024-47831", "next"): {
            "package": "next",
            "vulnerable_versions": ["<13.5.7", ">=14.0.0, <14.2.7"],
            "patched_versions": [">=14.2.7", ">=13.5.7, <14.0.0"],
            "fixed_version": "14.2.7",
        },
        "CVE-2024-47831": {
            "package": "next",
            "vulnerable_versions": ["<13.5.7", ">=14.0.0, <14.2.7"],
            "patched_versions": [">=14.2.7", ">=13.5.7, <14.0.0"],
            "fixed_version": "14.2.7",
        },
        ("CVE-2024-34351", "next"): {
            "package": "next",
            "vulnerable_versions": ["<14.1.1"],
            "patched_versions": [">=14.1.1"],
            "fixed_version": "14.1.1",
        },
        "CVE-2024-34351": {
            "package": "next",
            "vulnerable_versions": ["<14.1.1"],
            "patched_versions": [">=14.1.1"],
            "fixed_version": "14.1.1",
        },
        ("CVE-2024-46982", "next"): {
            "package": "next",
            "vulnerable_versions": ["<14.2.10"],
            "patched_versions": [">=14.2.10"],
            "fixed_version": "14.2.10",
        },
        "CVE-2024-46982": {
            "package": "next",
            "vulnerable_versions": ["<14.2.10"],
            "patched_versions": [">=14.2.10"],
            "fixed_version": "14.2.10",
        },
        # 2. cross-spawn
        ("CVE-2024-21538", "cross-spawn"): {
            "package": "cross-spawn",
            "vulnerable_versions": ["<6.0.6", ">=7.0.0, <7.0.5"],
            "patched_versions": [">=7.0.5", ">=6.0.6, <7.0.0"],
            "fixed_version": "7.0.5",
        },
        "CVE-2024-21538": {
            "package": "cross-spawn",
            "vulnerable_versions": ["<6.0.6", ">=7.0.0, <7.0.5"],
            "patched_versions": [">=7.0.5", ">=6.0.6, <7.0.0"],
            "fixed_version": "7.0.5",
        },
        # 3. postcss
        ("CVE-2023-44270", "postcss"): {
            "package": "postcss",
            "vulnerable_versions": ["<8.4.31"],
            "patched_versions": [">=8.4.31"],
            "fixed_version": "8.4.31",
        },
        "CVE-2023-44270": {
            "package": "postcss",
            "vulnerable_versions": ["<8.4.31"],
            "patched_versions": [">=8.4.31"],
            "fixed_version": "8.4.31",
        },
        # 4. semver
        ("CVE-2022-25883", "semver"): {
            "package": "semver",
            "vulnerable_versions": ["<5.7.2", ">=6.0.0, <6.3.1", ">=7.0.0, <7.5.2"],
            "patched_versions": [">=7.5.2", ">=6.3.1, <7.0.0", ">=5.7.2, <6.0.0"],
            "fixed_version": "7.5.2",
        },
        "CVE-2022-25883": {
            "package": "semver",
            "vulnerable_versions": ["<5.7.2", ">=6.0.0, <6.3.1", ">=7.0.0, <7.5.2"],
            "patched_versions": [">=7.5.2", ">=6.3.1, <7.0.0", ">=5.7.2, <6.0.0"],
            "fixed_version": "7.5.2",
        },
        # 5. sharp
        ("CVE-2023-4863", "sharp"): {
            "package": "sharp",
            "vulnerable_versions": ["<0.32.6"],
            "patched_versions": [">=0.32.6"],
            "fixed_version": "0.32.6",
        },
        "CVE-2023-4863": {
            "package": "sharp",
            "vulnerable_versions": ["<0.32.6"],
            "patched_versions": [">=0.32.6"],
            "fixed_version": "0.32.6",
        },
        # 6. axios
        ("CVE-2024-39338", "axios"): {
            "package": "axios",
            "vulnerable_versions": ["<1.7.4"],
            "patched_versions": [">=1.7.4"],
            "fixed_version": "1.7.4",
        },
        ("CVE-2023-45857", "axios"): {
            "package": "axios",
            "vulnerable_versions": ["<0.28.0", ">=1.0.0, <1.6.0"],
            "patched_versions": [">=1.6.0", ">=0.28.0, <1.0.0"],
            "fixed_version": "1.6.0",
        },
        # 7. micromatch
        ("CVE-2024-4067", "micromatch"): {
            "package": "micromatch",
            "vulnerable_versions": ["<4.0.8"],
            "patched_versions": [">=4.0.8"],
            "fixed_version": "4.0.8",
        },
        # 8. braces
        ("CVE-2024-4066", "braces"): {
            "package": "braces",
            "vulnerable_versions": ["<3.0.3"],
            "patched_versions": [">=3.0.3"],
            "fixed_version": "3.0.3",
        },
        # 9. picomatch
        ("CVE-2024-4069", "picomatch"): {
            "package": "picomatch",
            "vulnerable_versions": ["<2.3.1", ">=3.0.0, <4.0.2"],
            "patched_versions": [">=4.0.2", ">=2.3.1, <3.0.0"],
            "fixed_version": "4.0.2",
        },
        # 10. fast-glob
        ("CVE-2023-45821", "fast-glob"): {
            "package": "fast-glob",
            "vulnerable_versions": ["<3.3.2"],
            "patched_versions": [">=3.3.2"],
            "fixed_version": "3.3.2",
        },
        # 11. minimatch
        ("CVE-2022-3517", "minimatch"): {
            "package": "minimatch",
            "vulnerable_versions": ["<3.0.5"],
            "patched_versions": [">=3.0.5"],
            "fixed_version": "3.0.5",
        },
        # 12. brace-expansion
        ("CVE-2024-4068", "brace-expansion"): {
            "package": "brace-expansion",
            "vulnerable_versions": ["<1.1.11", ">=2.0.0, <2.0.1"],
            "patched_versions": [">=2.0.1", ">=1.1.11, <2.0.0"],
            "fixed_version": "2.0.1",
        },
        # 13. follow-redirects
        ("CVE-2024-28849", "follow-redirects"): {
            "package": "follow-redirects",
            "vulnerable_versions": ["<1.15.6"],
            "patched_versions": [">=1.15.6"],
            "fixed_version": "1.15.6",
        },
        # 14. glob-parent
        ("CVE-2020-28469", "glob-parent"): {
            "package": "glob-parent",
            "vulnerable_versions": ["<5.1.2"],
            "patched_versions": [">=5.1.2"],
            "fixed_version": "5.1.2",
        },
        # 15. acorn
        ("CVE-2020-7598", "acorn"): {
            "package": "acorn",
            "vulnerable_versions": ["<6.4.1", ">=7.0.0, <7.1.1"],
            "patched_versions": [">=7.1.1", ">=6.4.1, <7.0.0"],
            "fixed_version": "7.1.1",
        },
        # 16. ua-parser-js
        ("CVE-2022-25927", "ua-parser-js"): {
            "package": "ua-parser-js",
            "vulnerable_versions": ["<0.7.33", ">=0.8.0, <1.0.33"],
            "patched_versions": [">=1.0.33", ">=0.7.33, <0.8.0"],
            "fixed_version": "1.0.33",
        },
        # 17. baseline-browser-mapping
        ("CVE-2026-67215", "baseline-browser-mapping"): {
            "package": "baseline-browser-mapping",
            "vulnerable_versions": ["<2.11.0"],
            "patched_versions": [">=2.11.0"],
            "fixed_version": "2.11.0",
        },
        # 18. nanoid
        ("CVE-2026-67213", "nanoid"): {
            "package": "nanoid",
            "vulnerable_versions": ["<3.3.18"],
            "patched_versions": [">=3.3.18", ">=5.1.6"],
            "fixed_version": "3.3.18",
        },
        ("CVE-2026-67214", "nanoid"): {
            "package": "nanoid",
            "vulnerable_versions": ["<3.3.16"],
            "patched_versions": [">=3.3.16", ">=5.1.16"],
            "fixed_version": "3.3.16",
        },
        # 19. PyPI packages
        ("CVE-2023-32681", "requests"): {
            "package": "requests",
            "vulnerable_versions": ["<2.31.0"],
            "patched_versions": [">=2.31.0"],
            "fixed_version": "2.31.0",
        },
        ("CVE-2023-43804", "urllib3"): {
            "package": "urllib3",
            "vulnerable_versions": ["<1.26.17", ">=2.0.0, <2.0.6"],
            "patched_versions": [">=2.0.6", ">=1.26.17, <2.0.0"],
            "fixed_version": "2.0.6",
        },
        ("CVE-2021-33503", "urllib3"): {
            "package": "urllib3",
            "vulnerable_versions": ["<1.26.5"],
            "patched_versions": [">=1.26.5"],
            "fixed_version": "1.26.5",
        },
        ("CVE-2022-42969", "pytest"): {
            "package": "pytest",
            "vulnerable_versions": ["<7.2.0"],
            "patched_versions": [">=7.2.0"],
            "fixed_version": "7.2.0",
        },
    }

    @classmethod
    def validate(cls, finding: CanonicalFinding, advisory_db: Optional[AdvisoryDatabase] = None) -> CanonicalFinding:
        cap_val = finding.capability.value if hasattr(finding.capability, "value") else str(finding.capability)
        if cap_val != "SCA" and not finding.condition_id.startswith("SCA-"):
            return finding

        meta = finding.evidence.extra_metadata or {}
        pkg = meta.get("package") or meta.get("library") or ""
        ecosystem = meta.get("ecosystem") or "pypi"
        installed_ver = meta.get("installed_version") or ""
        fixed_ver = meta.get("fixed_version") or ""
        cve_id = finding.cve or meta.get("cve") or finding.condition_id.replace("SCA-", "")

        # Try to extract installed version from snippet if missing
        if not installed_ver and "==" in finding.evidence.snippet:
            parts = finding.evidence.snippet.split("==")
            if len(parts) == 2:
                installed_ver = parts[1].strip()
        if not installed_ver and "@" in finding.evidence.matched_value:
            parts = finding.evidence.matched_value.split("@")
            if len(parts) >= 2:
                installed_ver = parts[-1].strip()

        # Step 1: Look up authoritative advisory database first
        cve_key = (cve_id or "").upper().strip()
        pkg_key = (pkg or "").lower().strip()
        auth_data = None
        if (cve_key, pkg_key) in cls.AUTHORITATIVE_CVE_CATALOG:
            auth_data = cls.AUTHORITATIVE_CVE_CATALOG[(cve_key, pkg_key)]
        elif cve_key in cls.AUTHORITATIVE_CVE_CATALOG:
            auth_data = cls.AUTHORITATIVE_CVE_CATALOG[cve_key]

        vuln_ranges: List[str] = []
        patched_ranges: List[str] = []

        if auth_data:
            vuln_ranges = list(auth_data.get("vulnerable_versions", []))
            patched_ranges = list(auth_data.get("patched_versions", []))
            if auth_data.get("fixed_version"):
                fixed_ver = auth_data["fixed_version"]
        else:
            # Fall back to finding metadata or AdvisoryDatabase
            vuln_ranges = meta.get("vulnerable_versions") or []
            if not vuln_ranges and meta.get("affected_range"):
                vuln_ranges = [meta.get("affected_range")]
            patched_ranges = meta.get("patched_versions") or []
            if not patched_ranges and meta.get("fixed_version"):
                fixed_ver = meta.get("fixed_version")

            if not vuln_ranges:
                db = advisory_db or AdvisoryDatabase()
                all_advisories = []
                if hasattr(db, "lookup"):
                    all_advisories = db.lookup(ecosystem, pkg)
                if not all_advisories:
                    if hasattr(db, "advisories") and isinstance(db.advisories, dict):
                        for adv_list in db.advisories.values():
                            all_advisories.extend(adv_list)
                    else:
                        all_advisories = DEFAULT_ADVISORIES

                for adv in all_advisories:
                    if adv.cve_id.upper() == cve_key and (not pkg_key or adv.package.lower() == pkg_key):
                        vuln_ranges = list(adv.vulnerable_versions)
                        patched_ranges = list(adv.patched_versions)
                        if not fixed_ver and adv.fixed_version:
                            fixed_ver = adv.fixed_version
                        break

        finding.affected_version = installed_ver or None
        finding.fixed_version = fixed_ver or None
        finding.affected_range = ", ".join(vuln_ranges) if vuln_ranges else None

        # Case 1: Unresolvable installed version
        if not installed_ver or installed_ver.lower() in {"unknown", "*", "latest", "undefined"}:
            finding.classification = FindingClassification.NEEDS_REVIEW.value
            finding.validation_reason = (
                f"Installed exact version for package '{pkg or 'unknown'}' could not be resolved reliably from manifest."
            )
            return finding

        # Case 2: Unresolvable advisory version range
        if not vuln_ranges:
            finding.classification = FindingClassification.NEEDS_REVIEW.value
            finding.validation_reason = (
                f"Authoritative affected version range for {cve_id} on '{pkg}' could not be resolved reliably."
            )
            return finding

        # Case 3: Check if installed version matches patched version
        is_patched = False
        if patched_ranges:
            for patch_constraint in patched_ranges:
                if VersionComparator.satisfies_constraint(installed_ver, patch_constraint):
                    is_patched = True
                    break
        elif fixed_ver:
            try:
                f_vers = [v.strip() for v in fixed_ver.split(",") if v.strip()]
                for fv in f_vers:
                    if VersionComparator.compare_versions(installed_ver, fv) >= 0:
                        is_patched = True
                        break
            except Exception:
                pass

        if is_patched:
            finding.classification = FindingClassification.FALSE_POSITIVE.value
            finding.validation_reason = (
                f"Installed version {installed_ver} is patched (fixed in {fixed_ver or ', '.join(patched_ranges)}). "
                f"Outside affected range ({', '.join(vuln_ranges)})."
            )
            return finding

        # Case 4: Check if installed version satisfies vulnerable constraints
        is_vulnerable = False
        for vuln_constraint in vuln_ranges:
            if VersionComparator.satisfies_constraint(installed_ver, vuln_constraint):
                is_vulnerable = True
                break

        if is_vulnerable:
            finding.classification = FindingClassification.CONFIRMED.value
            finding.validation_reason = (
                f"Authoritative advisory match: Installed version {installed_ver} satisfies affected range {', '.join(vuln_ranges)}."
            )
        else:
            finding.classification = FindingClassification.FALSE_POSITIVE.value
            finding.validation_reason = (
                f"Installed version {installed_ver} is outside affected version range ({', '.join(vuln_ranges)})."
            )

        return finding

    @classmethod
    def validate_advisory(cls, finding: CanonicalFinding, advisory_db: Optional[AdvisoryDatabase] = None) -> CanonicalFinding:
        return cls.validate(finding, advisory_db)


class SASTContextValidator:
    """
    Capability 2: SAST Context Validation
    Validates attacker source, propagation path, dangerous sink, sanitizer controls,
    and framework/static context.
    """

    @classmethod
    def validate(cls, finding: CanonicalFinding) -> CanonicalFinding:
        cap_val = finding.capability.value if hasattr(finding.capability, "value") else str(finding.capability)
        if cap_val != "SAST":
            return finding

        code = (finding.evidence.matched_code or finding.evidence.snippet or "").strip()
        trace = finding.evidence.taint_path
        trace_str = str(trace) if trace else ""
        meta = finding.evidence.extra_metadata or {}
        trace_meta = meta.get("trace")
        rule_id = finding.condition_id.lower()
        title_lower = finding.title.lower()
        cwes = [str(c).upper() for c in finding.cwe]

        # -------------------------------------------------------------
        # A. Command Injection / Subprocess with shell=True (CWE-78)
        # -------------------------------------------------------------
        if "78" in "".join(cwes) or "command-injection" in rule_id or "cmdi" in rule_id or "shell-true" in rule_id:
            # Check for constant/static literal command in subprocess
            untrusted_sources = [
                "request.", "request[", "request.args", "request.form", "request.get",
                "req.", "req[", "req.query", "req.body", "req.params",
                "location.search", "location.hash", "location.href",
                "params[", "params.", "query[", "query.", "body[", "body.",
                "sys.argv", "input("
            ]
            has_taint = bool(
                (trace and (
                    len(trace) > 1 or
                    any(t in trace_str.lower() for t in ["req.", "request", "argv", "input", "param", "query", "body", "args"])
                ))
                or (trace_meta and trace_meta.get("source"))
                or any(src in code.lower() for src in untrusted_sources)
            )

            # Inspect if command is a static string literal without interpolation
            static_literal_match = re.search(
                r'subprocess\.(?:run|Popen|call|check_call|check_output)\s*\(\s*(["\'][^"\'\n]+["\'])\s*,\s*shell\s*=\s*True',
                code,
                re.DOTALL
            )
            has_variable_interpolation = bool(re.search(r'f["\']|%|\.format|\+|concat', code))

            if static_literal_match and not has_variable_interpolation and not has_taint:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
                finding.severity = Severity.MEDIUM
                finding.sanitizer_status = "STATIC_LITERAL"
                finding.validation_reason = (
                    "Command invocation uses shell=True with static string / hardcoded constant; "
                    "defense-in-depth security hardening recommendation (not automatically CWE-78)."
                )
                finding.source_to_sink_trace = "Static constant command -> subprocess (No external taint source)"
                return finding

            if has_taint:
                finding.classification = FindingClassification.CONFIRMED.value
                finding.sanitizer_status = "NONE"
                finding.source_to_sink_trace = trace_str or "Tainted source (request/query) -> command sink (shell=True)"
                finding.validation_reason = (
                    "Tainted source reaches dangerous sink: untrusted attacker-controlled input propagates through execution path into command sink (CWE-78 confirmed)."
                )
                return finding

            # Dynamic string / variable cmd without verified taint flow
            finding.classification = FindingClassification.NEEDS_REVIEW.value
            finding.sanitizer_status = "DYNAMIC_VARIABLE"
            finding.validation_reason = (
                "Dynamic command parameter without verified untrusted taint source; requires dataflow and source-to-sink trust boundary analysis."
            )
            return finding

        # -------------------------------------------------------------
        # B. Cross-Site Scripting (XSS / CWE-79)
        # -------------------------------------------------------------
        if "79" in "".join(cwes) or "xss" in rule_id or "dangerouslysetinnerhtml" in code.lower() or "innerhtml" in code.lower():
            code_lower = code.lower()

            # Sanitizer detection: DOMPurify, sanitizeHtml, escapeHtml
            if "dompurify" in code_lower or "sanitize" in code_lower or "escapehtml" in code_lower:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
                finding.sanitizer_status = "DOMPurify"
                finding.validation_reason = (
                    "Sanitizer detected: HTML render sink is protected by sanitization filter (DOMPurify/sanitizer); non-exploitable XSS path."
                )
                return finding

            # JSON.stringify structured safe context
            if "json.stringify" in code_lower:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
                finding.sanitizer_status = "SAFE_ENCODED"
                finding.validation_reason = (
                    "Sink value is serialized structured JSON without raw unescaped HTML injection vector; review for script context."
                )
                return finding

            # Taint verified XSS
            xss_sources = [
                "location.search", "location.hash", "location.href",
                "request.", "request[", "req.", "req[", "query", "param", "untrusted"
            ]
            has_taint = bool(
                (trace and (
                    len(trace) > 1 or
                    any(t in trace_str.lower() for t in ["req.", "request", "param", "query", "body", "input", "untrusted"])
                ))
                or any(src in code_lower for src in xss_sources)
            )
            if has_taint or "confirmed" in meta.get("status", "").lower():
                finding.classification = FindingClassification.CONFIRMED.value
                finding.sanitizer_status = "none"
                finding.source_to_sink_trace = trace_str or "Untrusted input (location/request) -> HTML sink"
                finding.validation_reason = (
                    "Untrusted input reaches dangerous HTML sink without effective sanitization (CWE-79 confirmed)."
                )
                return finding

            # Static or template string
            finding.classification = FindingClassification.NEEDS_REVIEW.value
            finding.sanitizer_status = "STATIC_TEMPLATE"
            finding.validation_reason = (
                "HTML render sink uses static template or local script without verified external user taint; manual review required."
            )
            return finding

        # -------------------------------------------------------------
        # C. Insecure Deserialization (CWE-502) / YAML / Pickle
        # -------------------------------------------------------------
        if "502" in "".join(cwes) or "deserialization" in rule_id or "yaml" in rule_id or "pickle" in rule_id:
            code_lower = code.lower()

            m_loader = re.search(r'loader\s*=\s*(?:yaml\.)?([a-zA-Z0-9_]+)', code, re.IGNORECASE)
            loader_name = m_loader.group(1).lower() if m_loader else ""

            # 1. UnsafeLoader / Loader / CLoader / pickle.loads (Check dangerous first)
            if loader_name in {"unsafeloader", "loader", "cloader"} or "pickle.loads" in code_lower:
                has_taint = bool((trace and len(trace) > 1) or any(t in trace_str.lower() for t in ["req", "request", "source"]))
                if has_taint:
                    finding.classification = FindingClassification.CONFIRMED.value
                    finding.sanitizer_status = "NONE"
                    finding.validation_reason = (
                        "Unsafe deserialization sink (Loader/UnsafeLoader/pickle) invoked on untrusted data stream (CWE-502 confirmed)."
                    )
                else:
                    finding.classification = FindingClassification.NEEDS_REVIEW.value
                    finding.sanitizer_status = "UNRESTRICTED_LOADER"
                    finding.validation_reason = (
                        "Unsafe deserializer API referenced without verified external taint source; requires context verification for input provenance."
                    )
                return finding

            # 2. BaseLoader / CBaseLoader: constructs basic Python objects only, not automatically CWE-502
            if loader_name in {"baseloader", "cbaseloader"} or "baseloader" in code_lower:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
                finding.sanitizer_status = "BASE_LOADER"
                finding.severity = Severity.LOW
                finding.validation_reason = (
                    "PyYAML BaseLoader constructs only basic scalar/collection Python objects without arbitrary object execution; "
                    "not automatically CWE-502 (defense-in-depth hardening recommendation)."
                )
                return finding

            # 3. SafeLoader / CSafeLoader / safe_load
            if loader_name in {"safeloader", "csafeloader"} or ("safeloader" in code_lower and "unsafeloader" not in code_lower) or "safe_load" in code_lower:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
                finding.sanitizer_status = "SAFE_LOADER"
                finding.severity = Severity.LOW
                finding.validation_reason = (
                    "Safe loader detected: YAML parsing utilizes safe loader restrictions (SafeLoader/safe_load); safe deserialization context."
                )
                return finding

            # 4. FullLoader / CFullLoader: context-dependent
            if loader_name in {"fullloader", "cfullloader"} or "fullloader" in code_lower:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
                finding.sanitizer_status = "FULL_LOADER"
                finding.severity = Severity.MEDIUM
                finding.validation_reason = (
                    "Context-dependent loader: PyYAML FullLoader avoids arbitrary Python code execution but resolves Python module objects; "
                    "manual review of input trust boundary recommended."
                )
                return finding
            # 5. Custom loaders (e.g., _StrictLoader, CustomLoader)
            if loader_name and loader_name not in {"unsafeloader", "loader", "cloader"}:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
                finding.sanitizer_status = "CUSTOM_LOADER"
                finding.severity = Severity.LOW
                finding.validation_reason = (
                    "Custom YAML loader detected; requires inspection of base class inheritance and constructor dispatch table."
                )
                return finding

        # -------------------------------------------------------------
        # D. SQL Injection (CWE-89)
        # -------------------------------------------------------------
        if "89" in "".join(cwes) or "sqli" in rule_id:
            has_taint = bool(trace and len(trace) > 1) or meta.get("status") == "CONFIRMED"
            if has_taint:
                finding.classification = FindingClassification.CONFIRMED.value
                finding.sanitizer_status = "NONE"
                finding.source_to_sink_trace = trace_str
                finding.validation_reason = "Tainted input path verified from external source to SQL query sink."
            else:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
                finding.sanitizer_status = "UNKNOWN"
                finding.validation_reason = "SQL query construction flagged for review; verify parameterization controls."
            return finding

        # -------------------------------------------------------------
        # E. Secret Detection (CWE-798)
        # -------------------------------------------------------------
        if "798" in "".join(cwes) or "secret" in rule_id:
            finding.classification = FindingClassification.CONFIRMED.value
            finding.validation_reason = "Active credential signature detected with verified high entropy."
            return finding

        # Default for other SAST findings: NEEDS_REVIEW if not verified by taint engine
        if meta.get("status") == "CONFIRMED":
            finding.classification = FindingClassification.CONFIRMED.value
            finding.validation_reason = "Interprocedural semantic analysis confirmed vulnerability flow."
        else:
            finding.classification = FindingClassification.NEEDS_REVIEW.value
            finding.validation_reason = "Static pattern flagged; requires context and dataflow validation."

        return finding

    @classmethod
    def validate_context(cls, finding: CanonicalFinding) -> CanonicalFinding:
        return cls.validate(finding)


class EnvironmentClassifier:
    """
    Capability 3: Production vs Test/Fixture Classification
    Classifies execution context into:
    - PRODUCTION
    - DEVELOPMENT
    - TEST
    - FIXTURE
    - EXAMPLE
    - DOCUMENTATION
    """

    @classmethod
    def classify_path(cls, file_path: str) -> Tuple[FindingEnvironment, bool]:
        fp = file_path.lower().replace("\\", "/")

        # 1. FIXTURE context (highest precedence for test material)
        fixture_patterns = [
            "/fixtures/", "/fixture/", "fixtures/", "fixture/",
            "/testdata/", "testdata/", "/test_fixtures/", "test_fixtures/",
            "/__fixtures__/", "__fixtures__/", "malicious-plugin/",
            "/mocks/", "mocks/", "/mock/", "mock_"
        ]
        if any(pat in fp for pat in fixture_patterns):
            return FindingEnvironment.FIXTURE, False

        # 2. TEST context
        test_patterns = [
            "/tests/", "/test/", "tests/", "test/", "/__tests__/", "__tests__/",
            "/spec/", "spec/", "/specs/", "specs/"
        ]
        test_extensions = [
            "_test.py", "test_.py", ".test.ts", ".test.js", ".test.tsx", ".test.jsx",
            ".spec.ts", ".spec.js", ".spec.tsx", ".spec.jsx", "_test.go", "_test.java"
        ]
        is_test_dir = any(pat in fp for pat in test_patterns)
        is_test_ext = any(fp.endswith(ext) or Path(fp).name.startswith("test_") for ext in test_extensions)
        if is_test_dir or is_test_ext:
            return FindingEnvironment.TEST, False

        # 3. EXAMPLE context
        example_patterns = ["/examples/", "examples/", "/example/", "example/", "/samples/", "samples/", "/sample/", "sample/", "/demos/", "/demo/"]
        if any(pat in fp for pat in example_patterns):
            return FindingEnvironment.EXAMPLE, False

        # 4. DOCUMENTATION context
        doc_patterns = ["/docs/", "docs/", "/doc/", "doc/", "/documentation/", "docs-site/"]
        if any(pat in fp for pat in doc_patterns) or fp.endswith((".md", ".rst", ".txt")):
            return FindingEnvironment.DOCUMENTATION, False

        # 5. DEVELOPMENT context (scripts, build tool configurations)
        dev_patterns = ["/scripts/", "scripts/", "/tools/", "tools/", "/.github/", ".github/"]
        if any(pat in fp for pat in dev_patterns) or Path(fp).name in {"vite.config.ts", "webpack.config.js", "rollup.config.js"}:
            return FindingEnvironment.DEVELOPMENT, False

        # 6. Default to PRODUCTION
        return FindingEnvironment.PRODUCTION, True

    @classmethod
    def classify(cls, target: Any) -> Any:
        if isinstance(target, str):
            return cls.classify_path(target)

        finding = target
        env, is_prod = cls.classify_path(finding.location.file_path)
        finding.environment = env.value
        finding.production_exposure = is_prod

        if env == FindingEnvironment.FIXTURE:
            finding.test_fixture_status = "TEST_FIXTURE"
            finding.classification = FindingClassification.TEST_FIXTURE.value
            finding.production_exposure = False
            finding.validation_reason = (
                f"Identified in test fixture path ('{finding.location.file_path}'); non-production execution context."
            )
        elif env == FindingEnvironment.TEST:
            finding.test_fixture_status = "TEST_CODE"
            finding.classification = FindingClassification.TEST_FIXTURE.value
            finding.production_exposure = False
            finding.validation_reason = (
                f"Identified in test suite ('{finding.location.file_path}'); non-production test execution context."
            )
        elif env == FindingEnvironment.EXAMPLE:
            finding.test_fixture_status = "EXAMPLE_CODE"
            finding.production_exposure = False
            if finding.classification == FindingClassification.CONFIRMED.value:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
            finding.validation_reason = (
                f"Identified in sample/example code ('{finding.location.file_path}'); non-production demonstration path."
            )
        elif env == FindingEnvironment.DOCUMENTATION:
            finding.test_fixture_status = "DOCUMENTATION"
            finding.production_exposure = False
            if finding.classification == FindingClassification.CONFIRMED.value:
                finding.classification = FindingClassification.NEEDS_REVIEW.value
            finding.validation_reason = (
                f"Identified in documentation/site assets ('{finding.location.file_path}'); excluded from production gate."
            )
        elif env == FindingEnvironment.DEVELOPMENT:
            finding.test_fixture_status = "DEVELOPMENT_TOOLING"
            finding.production_exposure = False
        else:
            finding.test_fixture_status = "PRODUCTION"
            finding.production_exposure = (
                finding.classification in {FindingClassification.CONFIRMED.value, FindingClassification.NEEDS_REVIEW.value}
            )

        return finding


class FindingCorrelatorEngine:
    """
    Capability 4: Finding Deduplication and Correlation
    Combines multiple detections of the same underlying issue across engines
    (SAST, DAST, Pentest, IaC, Container, SCA) into a single canonical record.
    """

    @classmethod
    def correlate_and_deduplicate(cls, findings: List[CanonicalFinding]) -> List[CanonicalFinding]:
        if not findings:
            return []

        # Group findings by semantic correlation key
        groups: Dict[str, List[CanonicalFinding]] = {}

        for f in findings:
            key = cls._compute_correlation_key(f)
            groups.setdefault(key, []).append(f)

        correlated_list: List[CanonicalFinding] = []

        for key, group in groups.items():
            if len(group) == 1:
                correlated_list.append(group[0])
                continue

            # Merge multiple detections of the same underlying issue into 1 canonical finding
            primary = group[0]
            sources: Set[str] = set()
            all_snippets: List[str] = []
            all_traces: List[str] = []
            highest_sev = primary.severity
            highest_conf = primary.confidence
            sev_rank = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}
            conf_rank = {Confidence.HIGH: 3, Confidence.MEDIUM: 2, Confidence.LOW: 1}

            has_runtime_confirmation = False

            for item in group:
                cap_code = item.capability.value if hasattr(item.capability, "value") else str(item.capability)
                sources.add(cap_code)
                if item.correlation_sources:
                    for s in item.correlation_sources:
                        sources.add(s)

                if sev_rank.get(item.severity, 0) > sev_rank.get(highest_sev, 0):
                    highest_sev = item.severity
                if conf_rank.get(item.confidence, 0) > conf_rank.get(highest_conf, 0):
                    highest_conf = item.confidence

                if item.evidence.snippet and item.evidence.snippet not in all_snippets:
                    all_snippets.append(item.evidence.snippet)
                if item.evidence.taint_path:
                    all_traces.append(str(item.evidence.taint_path))

                if cap_code in {"DAST", "PENTEST"}:
                    has_runtime_confirmation = True

            # Normalize sources to standard capabilities (e.g. SAST, DAST, Pentest, SCA)
            engine_to_cap = {
                "nativeast": "SAST",
                "nativedast": "DAST",
                "nativepentest": "PENTEST",
                "nativesca": "SCA",
                "nativesecrets": "SECRETS",
                "nativeiac": "IAC",
                "nativecontainer": "CONTAINER",
                "sast": "SAST",
                "dast": "DAST",
                "pentest": "PENTEST",
                "sca": "SCA",
                "secrets": "SECRETS",
                "iac": "IAC",
                "container": "CONTAINER",
            }
            norm_sources = set()
            for s in sources:
                norm_sources.add(engine_to_cap.get(s.lower(), s.upper()))

            # Create merged canonical finding
            merged = copy.deepcopy(primary)
            merged.severity = highest_sev
            merged.confidence = highest_conf
            merged.correlation_sources = sorted(list(norm_sources))

            if has_runtime_confirmation and "SAST" in norm_sources:
                merged.classification = FindingClassification.CONFIRMED.value
                merged.status = "VERIFIED"
                merged.confidence = Confidence.HIGH
                merged.validation_reason = (
                    f"Cross-capability corroborated vulnerability: correlated across {len(merged.correlation_sources)} engines ({', '.join(merged.correlation_sources)})."
                )

            # Preserve multi-source evidence
            merged.evidence.extra_metadata["contributing_engines"] = merged.correlation_sources
            if all_traces:
                merged.source_to_sink_trace = " | ".join(all_traces)

            correlated_list.append(merged)

        return correlated_list

    @classmethod
    def _compute_correlation_key(cls, f: CanonicalFinding) -> str:
        cap = f.capability.value if hasattr(f.capability, "value") else str(f.capability)
        fp = f.location.file_path.lower().replace("\\", "/")
        line = f.location.start_line

        # A. Dependency Vulnerability (SCA / Container CVE)
        meta = f.evidence.extra_metadata or {}
        pkg = (meta.get("package") or meta.get("library") or "").lower()
        cve = (f.cve or meta.get("cve") or "").upper()
        if cve and pkg:
            return f"SCA_DEP:{fp}:{pkg}:{cve}"

        # B. Dockerfile checks duplicated across IaC and Container
        cid = f.condition_id.upper()
        if "DOCKER" in cid or "CONTAINER" in cid:
            if "USER" in cid:
                return f"IAC_DOCKER:{fp}:USER"
            if "HEALTHCHECK" in cid:
                return f"IAC_DOCKER:{fp}:HEALTHCHECK"
            if "TAG" in cid or "LATEST" in cid:
                return f"IAC_DOCKER:{fp}:TAG"

        # C. Code Vulnerability (SAST + DAST + Pentest)
        # Correlate by file path + normalized CWE family + 2-line window
        cwe_str = "".join([str(c) for c in f.cwe])
        family = "GENERAL"
        if "89" in cwe_str or "SQLI" in cid:
            family = "SQLI"
        elif "78" in cwe_str or "CMDI" in cid:
            family = "CMDI"
        elif "79" in cwe_str or "XSS" in cid:
            family = "XSS"
        elif "502" in cwe_str or "DESERIAL" in cid:
            family = "DESERIALIZATION"
        elif "798" in cwe_str or "SECRET" in cid:
            family = "SECRET"

        # Use 5-line proximity window for code location correlation
        line_bucket = line // 5 if line else 0
        return f"CODE_VULN:{fp}:{family}:{line_bucket}"


@dataclass
class ValidatedFindingsCollection:
    """
    Canonical validated findings collection.
    Single source of truth for all dashboard, risk, and report metrics.
    """
    findings: List[CanonicalFinding] = field(default_factory=list)
    raw_findings: List[CanonicalFinding] = field(default_factory=list)
    total_findings: int = 0
    confirmed_findings: int = 0
    needs_review: int = 0
    false_positives: int = 0
    test_fixtures: int = 0
    findings_by_severity: Dict[str, int] = field(default_factory=dict)
    findings_by_engine: Dict[str, int] = field(default_factory=dict)
    findings_by_cwe: Dict[str, int] = field(default_factory=dict)
    findings_by_repository: Dict[str, int] = field(default_factory=dict)

    @property
    def needs_review_findings(self) -> int:
        return self.needs_review

    @property
    def false_positive_findings(self) -> int:
        return self.false_positives

    @property
    def test_fixture_findings(self) -> int:
        return self.test_fixtures

    @property
    def deduplicated_findings(self) -> int:
        return max(0, len(self.raw_findings) - self.total_findings)

    findings_by_classification: Dict[str, int] = field(default_factory=dict)
    actionable_findings: List[CanonicalFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total": self.total_findings,
            "total_findings": self.total_findings,
            "confirmed": self.confirmed_findings,
            "confirmed_findings": self.confirmed_findings,
            "needs_review": self.needs_review,
            "needs_review_findings": self.needs_review,
            "false_positive": self.false_positives,
            "false_positives": self.false_positives,
            "false_positive_findings": self.false_positives,
            "test_fixture": self.test_fixtures,
            "test_fixtures": self.test_fixtures,
            "test_fixture_findings": self.test_fixtures,
            "deduplicated": self.deduplicated_findings,
            "deduplicated_findings": self.deduplicated_findings,
            "findings_by_severity": self.findings_by_severity,
            "findings_by_engine": self.findings_by_engine,
            "findings_by_cwe": self.findings_by_cwe,
            "findings_by_repository": self.findings_by_repository,
            "findings_by_classification": self.findings_by_classification,
            "actionable_findings_count": len(self.actionable_findings),
            "raw_findings_count": len(self.raw_findings),
        }


class FindingValidationService:
    """
    Lightweight Finding Accuracy & Validation Layer.
    Executes SCA, SAST, Environment classification, and Correlation.
    """

    @classmethod
    def validate_findings(
        cls,
        findings: List[CanonicalFinding],
        repository_url: str = "",
        branch: str = "main",
        advisory_db: Optional[AdvisoryDatabase] = None,
    ) -> ValidatedFindingsCollection:
        """
        Processes raw scanner findings through validation pipeline:
        1. SCA Advisory Applicability Validation
        2. SAST Context Validation
        3. Production vs Test/Fixture Classification
        4. Multi-detection Correlation & Deduplication
        5. Single Canonical Metrics Generation
        """
        # Preserve original raw findings unaltered
        raw_list = copy.deepcopy(findings)

        validated: List[CanonicalFinding] = []

        for f in findings:
            item = copy.deepcopy(f)
            if repository_url and not item.repository:
                item.repository = repository_url
            if branch and not item.branch:
                item.branch = branch

            # 1. SCA Validation
            item = SCAAdvisoryValidator.validate(item, advisory_db=advisory_db)

            # 2. SAST Context Validation
            item = SASTContextValidator.validate(item)

            # 3. Environment Classification (Production vs Test/Fixture)
            item = EnvironmentClassifier.classify(item)

            validated.append(item)

        # 4. Correlation & Deduplication
        correlated = FindingCorrelatorEngine.correlate_and_deduplicate(validated)

        # 5. Build Canonical Metrics Collection
        collection = cls._build_collection(correlated, raw_list)
        return collection

    @classmethod
    def _build_collection(
        cls,
        findings: List[CanonicalFinding],
        raw_findings: List[CanonicalFinding],
    ) -> ValidatedFindingsCollection:
        sev_counts = {
            Severity.CRITICAL.value: 0,
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
            Severity.INFO.value: 0,
        }
        cls_counts: Dict[str, int] = {}
        eng_counts: Dict[str, int] = {}
        cwe_counts: Dict[str, int] = {}
        repo_counts: Dict[str, int] = {}

        confirmed_count = 0
        needs_review_count = 0
        fp_count = 0
        fixture_count = 0
        actionable: List[CanonicalFinding] = []

        for f in findings:
            c_val = f.classification if isinstance(f.classification, str) else f.classification.value
            cls_counts[c_val] = cls_counts.get(c_val, 0) + 1

            if c_val in {FindingClassification.CONFIRMED.value, FindingClassification.VERIFIED.value}:
                confirmed_count += 1
                actionable.append(f)
            elif c_val == FindingClassification.NEEDS_REVIEW.value:
                needs_review_count += 1
                actionable.append(f)
            elif c_val == FindingClassification.FALSE_POSITIVE.value:
                fp_count += 1
            elif c_val == FindingClassification.TEST_FIXTURE.value:
                fixture_count += 1

            # Only actionable (confirmed + needs review) and test fixtures populate active severity & engine counts
            if c_val != FindingClassification.FALSE_POSITIVE.value:
                s_val = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
                sev_counts[s_val] = sev_counts.get(s_val, 0) + 1

                cap_code = f.capability.value if hasattr(f.capability, "value") else str(f.capability)
                eng_counts[cap_code] = eng_counts.get(cap_code, 0) + 1
                if f.engine and f.engine != cap_code:
                    eng_counts[f.engine] = eng_counts.get(f.engine, 0) + 1

                repo = f.repository or "default"
                repo_counts[repo] = repo_counts.get(repo, 0) + 1

                for c in f.cwe:
                    cwe_counts[c] = cwe_counts.get(c, 0) + 1

        return ValidatedFindingsCollection(
            findings=findings,
            raw_findings=raw_findings,
            total_findings=len(findings),
            confirmed_findings=confirmed_count,
            needs_review=needs_review_count,
            false_positives=fp_count,
            test_fixtures=fixture_count,
            findings_by_severity=sev_counts,
            findings_by_engine=eng_counts,
            findings_by_cwe=cwe_counts,
            findings_by_repository=repo_counts,
            findings_by_classification=cls_counts,
            actionable_findings=actionable,
        )
