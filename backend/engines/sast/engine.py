"""
Native SAST Analysis Engine.
Native structural AST analysis and interprocedural semantic dataflow analysis.
Unified platform-owned implementation for Python, JavaScript, and TypeScript.
Generates exact source coordinates (line, column, byte offsets), matched code expressions,
Native line-numbered source snippets, semantic dataflow traces, and code fingerprints.
"""
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from engines.common.base_engine import NativeSecurityEngine
from engines.common.result import RawEngineResult

from .correlation.correlator import FindingCorrelator
from .hybrid.evaluator import HybridAnalyzer
from .models import CanonicalNode, PatternMatch
from .parsing.js_adapter import JavaScriptASTAdapter
from .parsing.normalizer import ASTNormalizer
from .parsing.python_adapter import PythonASTAdapter
from .rules.registry import SASTRuleRegistry
from .rules.schema import SASTRule
from .semantic.analyzer import SemanticAnalyzer
from .structural.analyzer import StructuralAnalyzer
from .evidence.evidence_graph import EvidenceGraphBuilder
from .semantic.interprocedural_engine import InterproceduralAnalysisEngine
from .targeting.discovery import TargetDiscovery, TargetFile


class NativeSASTEngine(NativeSecurityEngine):
    """
    Platform-owned Native SAST Engine coordinating:
    1. Structural Analysis (structural AST model: AST pattern matching, metavariables, ellipsis, formulas, lexical prefiltering).
    2. Semantic Analysis (semantic dataflow model: CFG, symbols, call graph, source->sanitizer->sink dataflow taint tracking).
    3. Hybrid Analysis (Structural candidate detection + semantic taint verification).
    4. Finding Correlation (Deduplication and enrichment with step-by-step dataflow propagation trails).
    """

    @property
    def engine_name(self) -> str:
        return "NativeSASTEngine"

    @property
    def capability(self) -> str:
        return Capability.SAST.value

    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Applicable if repository contains Python, JavaScript, TypeScript, or PHP."""
        languages = repository_profile.get("languages", [])
        lang_set = {l.lower() for l in languages}
        return bool(lang_set.intersection({"python", "javascript", "typescript", "php"}))

    def analyze(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> RawEngineResult:
        """Scan workspace using unified Structural, Semantic, and Hybrid sub-engines."""
        result = RawEngineResult(engine_name=self.engine_name, capability=self.capability, status="RUNNING")
        base_path = Path(workspace_path)

        if not base_path.exists():
            result.errors.append(f"Workspace path does not exist: {workspace_path}")
            result.mark_completed("FAILED")
            return result

        # 1. Target Discovery
        discovery = TargetDiscovery()
        targets: List[TargetFile] = discovery.discover(workspace_path)
        result.items_scanned = len(targets)

        # 2. Collect Applicable Rules
        all_rules: List[SASTRule] = SASTRuleRegistry.get_all_rules()

        # Pre-filter keywords for fast candidate pruning (Russ Cox / Zoekt Trigram Invariant)
        sast_triggers = {
            "subprocess", "popen", "system", "exec", "shell", "child_process", "spawn",
            "eval", "pickle", "unserialize", "serialize", "yaml", "load",
            "execute", "executemany", "raw", "select", "insert", "update", "delete", "cursor", "sql",
            "innerhtml", "dangerouslysetinnerhtml", "document.write", "render_template_string",
            "requests", "httpx", "urllib", "verify", "0.0.0.0", "host",
            "jwt", "crypto", "createhash", "md5", "sha1", "des", "rc4", "access-control-allow-origin", "httponly",
            "tarfile", "extractall", "mktemp", "tempfile", "debug", "cookie",
            # PHP & PHP2Shell triggers
            "session.upload_progress", "upload_progress", "php2shell", "session_start", "passthru", "shell_exec", "proc_open"
        }

        # Zoekt Trigram Acceleration: Pre-filter candidate files in O(1) time before disk I/O
        shard = None
        candidate_rel_paths: Optional[Set[str]] = None
        try:
            from app.services.zoekt_service import zoekt_service
            shard = zoekt_service.get_shard_for_workspace(workspace_path)
            candidate_rel_paths = zoekt_service.get_candidate_files_for_triggers(workspace_path, sast_triggers)
        except Exception:
            pass

        # 3. Target Handler Pipeline
        for target in targets:
            # Zoekt candidate pruning: Skip non-matching candidate files immediately without touching disk
            if candidate_rel_paths is not None and target.relative_path not in candidate_rel_paths:
                continue

            # In-memory RAM cache retrieval: Bypass disk I/O if Zoekt shard contains file
            if shard and target.relative_path in shard.file_contents:
                lines = shard.file_contents[target.relative_path]
                content = "\n".join(lines)
            else:
                try:
                    with open(target.absolute_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                        lines = content.splitlines()
                except Exception as e:
                    result.errors.append(f"Error reading {target.relative_path}: {e}")
                    continue

            # Zoekt-style candidate pruning: Skip heavy AST parsing if no trigger tokens exist
            content_lower = content.lower()
            if not any(k in content_lower for k in sast_triggers):
                continue

            # Compute line byte offsets
            line_starts = [0]
            for l in lines:
                line_starts.append(line_starts[-1] + len(l) + 1)

            # Parse root CanonicalNode AST for structural/semantic analysis
            root_node: Optional[CanonicalNode] = None
            if target.language == "python":
                root_node = PythonASTAdapter.parse_source(content, filename=target.relative_path)
            elif target.language in {"javascript", "typescript"}:
                root_node = JavaScriptASTAdapter.parse_source(content, filename=target.relative_path)

            if root_node:
                root_node = ASTNormalizer.normalize(root_node)

            # --- A. Semantic Analysis Sub-Engine (Semantic Dataflow Model) ---
            semantic_findings = SemanticAnalyzer.analyze_file(
                content=content,
                lines=lines,
                line_starts=line_starts,
                relative_path=target.relative_path,
                language=target.language,
                root_node=root_node,
            )

            # --- B. Structural Analysis Sub-Engine (Structural AST Model) ---
            structural_matches: List[PatternMatch] = []
            if root_node:
                structural_matches = StructuralAnalyzer.analyze_file(
                    root_node=root_node,
                    content=content,
                    lines=lines,
                    line_starts=line_starts,
                    rules=all_rules,
                    relative_path=target.relative_path,
                    language=target.language,
                )

            # --- C. Hybrid Analysis Sub-Engine ---
            hybrid_matches = HybridAnalyzer.evaluate(
                structural_matches=structural_matches,
                semantic_findings=semantic_findings,
                rules=all_rules,
            )

            # --- D. Finding Correlation & Deduplication ---
            file_findings = FindingCorrelator.correlate(
                structural_matches=hybrid_matches,
                semantic_findings=semantic_findings,
                file_lines=lines,
                line_starts=line_starts,
                relative_path=target.relative_path,
                absolute_path=target.absolute_path,
                language=target.language,
            )

            result.raw_findings.extend(file_findings)

            # --- Web Security & DOM Analysis for HTML / JS files ---
            if target.language in {"html", "javascript", "typescript"}:
                for line_idx, line in enumerate(lines, start=1):
                    # 1. Missing Subresource Integrity on external CDN scripts
                    if "<script" in line and ("https://" in line or "http://" in line):
                        if "integrity=" not in line and "src=" in line and "googletagmanager" not in line:
                            s_col = line.find("<script") + 1
                            result.raw_findings.append({
                                "rule_id": "web-missing-subresource-integrity",
                                "language": target.language.capitalize(),
                                "message": "External script loaded from third-party CDN without Subresource Integrity (SRI) hash verification.",
                                "title": "Missing Subresource Integrity (SRI) on External CDN Script",
                                "description": "Third-party CDN script is imported without an integrity checksum, risking code execution if the CDN is compromised or intercepted.",
                                "severity": "MEDIUM",
                                "confidence": "HIGH",
                                "category": "Security Misconfiguration",
                                "cwe": "CWE-353",
                                "owasp": "A08:2021-Software and Data Integrity Failures",
                                "remediation": "Add integrity='sha384-...' and crossorigin='anonymous' attributes to external script tags.",
                                "file_path": target.relative_path,
                                "absolute_path": target.absolute_path,
                                "line_number": line_idx,
                                "start_line": line_idx,
                                "start_column": s_col,
                                "start_col": s_col,
                                "end_line_number": line_idx,
                                "end_line": line_idx,
                                "end_column": len(line),
                                "end_col": len(line),
                                "start_offset": line_starts[line_idx - 1] + (s_col - 1) if line_idx <= len(line_starts) else 0,
                                "end_offset": line_starts[line_idx - 1] + len(line) if line_idx <= len(line_starts) else 0,
                                "matched_value": line.strip(),
                                "matched_code": line.strip(),
                                "snippet": line.strip(),
                                "source_snippet": line.strip(),
                                "fingerprint": f"sri:{target.relative_path}:{line_idx}",
                            })

                    # 2. Unconfined Iframe without sandbox isolation
                    if "<iframe" in line:
                        if ('allow="cross-origin"' in line or "sandbox=" not in line) and "googletagmanager" not in line:
                            s_col = line.find("<iframe") + 1
                            result.raw_findings.append({
                                "rule_id": "web-iframe-unconfined-permissions",
                                "language": target.language.capitalize(),
                                "message": "Iframe element configured without sandbox attribute or with unconfined cross-origin permissions.",
                                "title": "Iframe Element Configured Without Sandbox Isolation",
                                "description": "Embedded iframe lacks strict 'sandbox' isolation attributes, allowing framed documents to execute unconfined scripts and access storage.",
                                "severity": "MEDIUM",
                                "confidence": "HIGH",
                                "category": "Security Misconfiguration",
                                "cwe": "CWE-1021",
                                "owasp": "A05:2021-Security Misconfiguration",
                                "remediation": "Add sandbox='allow-scripts allow-same-origin' to restrict embedded frame capabilities.",
                                "file_path": target.relative_path,
                                "absolute_path": target.absolute_path,
                                "line_number": line_idx,
                                "start_line": line_idx,
                                "start_column": s_col,
                                "start_col": s_col,
                                "end_line_number": line_idx,
                                "end_line": line_idx,
                                "end_column": len(line),
                                "end_col": len(line),
                                "start_offset": line_starts[line_idx - 1] + (s_col - 1) if line_idx <= len(line_starts) else 0,
                                "end_offset": line_starts[line_idx - 1] + len(line) if line_idx <= len(line_starts) else 0,
                                "matched_value": line.strip(),
                                "matched_code": line.strip(),
                                "snippet": line.strip(),
                                "source_snippet": line.strip(),
                                "fingerprint": f"iframe:{target.relative_path}:{line_idx}",
                            })

                    # 3. Dynamic DOM injection sinks (DOM XSS)
                    if "insertAdjacentHTML(" in line:
                        s_col = line.find("insertAdjacentHTML") + 1
                        result.raw_findings.append({
                            "rule_id": "javascript-dom-xss-injection",
                            "language": target.language.capitalize(),
                            "message": "Dynamic HTML injection via insertAdjacentHTML without sanitization can lead to DOM XSS.",
                            "title": "Potential DOM-based Cross-Site Scripting (DOM XSS) via Dynamic HTML Injection",
                            "description": "Unescaped markup inserted directly into the document tree via insertAdjacentHTML. Untrusted input in template variables can execute arbitrary JavaScript.",
                            "severity": "HIGH",
                            "confidence": "HIGH",
                            "category": "Cross-Site Scripting",
                            "cwe": "CWE-79",
                            "owasp": "A03:2021-Injection",
                            "remediation": "Sanitize dynamic HTML using DOMPurify before inserting into document, or use textContent/createElement.",
                            "file_path": target.relative_path,
                            "absolute_path": target.absolute_path,
                            "line_number": line_idx,
                            "start_line": line_idx,
                            "start_column": s_col,
                            "start_col": s_col,
                            "end_line_number": line_idx,
                            "end_line": line_idx,
                            "end_column": len(line),
                            "end_col": len(line),
                            "start_offset": line_starts[line_idx - 1] + (s_col - 1) if line_idx <= len(line_starts) else 0,
                            "end_offset": line_starts[line_idx - 1] + len(line) if line_idx <= len(line_starts) else 0,
                            "matched_value": line.strip(),
                            "matched_code": line.strip(),
                            "snippet": line.strip(),
                            "source_snippet": line.strip(),
                            "fingerprint": f"dom_xss:{target.relative_path}:{line_idx}",
                        })

            # --- PHP & PHP2Shell (CVE-2026-109618 / CVE-2026-109619) & WebShell Analysis ---
            is_php_target = (
                target.language == "php"
                or target.relative_path.lower().endswith((".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".php8", ".inc"))
                or target.relative_path.lower().endswith((".ini", ".conf", ".htaccess"))
            )
            if is_php_target:
                for line_idx, line in enumerate(lines, start=1):
                    line_clean = line.strip()
                    if not line_clean or line_clean.startswith(("#", "//", "/*", "*")):
                        continue

                    # 1. PHP2Shell Pre-Authentication RCE: Insecure Session Upload Progress Vector
                    has_progress_enabled = (
                        "session.upload_progress.enabled" in line_clean
                        and ("1" in line_clean or "on" in line_clean.lower() or "true" in line_clean.lower())
                    )
                    has_progress_cleanup_disabled = (
                        "session.upload_progress.cleanup" in line_clean
                        and ("0" in line_clean or "off" in line_clean.lower() or "false" in line_clean.lower())
                    )
                    has_progress_hook = (
                        "session.upload_progress.name" in line_clean
                        or "PHP_SESSION_UPLOAD_PROGRESS" in line_clean
                    )

                    if has_progress_enabled or has_progress_cleanup_disabled or has_progress_hook:
                        s_col = max(1, line.find("session.upload_progress") + 1 if "session.upload_progress" in line else line.find("PHP_SESSION_UPLOAD_PROGRESS") + 1)
                        result.raw_findings.append({
                            "rule_id": "php2shell-session-upload-progress-rce",
                            "language": "PHP",
                            "message": "PHP session upload progress feature enabled/configured, exposing core runtime to PHP2Shell pre-authentication remote code execution (CVE-2026-109618 / CVE-2026-109619).",
                            "title": "PHP2Shell (CVE-2026-109618 / CVE-2026-109619) - Pre-Auth RCE Exposure in PHP Upload Handling",
                            "description": "The application enables or configures PHP session upload progress. In unpatched PHP runtimes (<8.2.35, <8.3.36, <8.4.27, <8.5.12), an unauthenticated attacker can exploit use-after-free and memory corruption during early multipart upload parsing to execute arbitrary commands with web-server privileges (PHP2Shell).",
                            "severity": "CRITICAL",
                            "confidence": "HIGH",
                            "category": "Remote Code Execution",
                            "cwe": "CWE-416",
                            "owasp": "A03:2021-Injection",
                            "remediation": "Upgrade PHP runtime to >= 8.2.35, >= 8.3.36, >= 8.4.27, or >= 8.5.12, and set session.upload_progress.enabled = Off in php.ini.",
                            "file_path": target.relative_path,
                            "absolute_path": target.absolute_path,
                            "line_number": line_idx,
                            "start_line": line_idx,
                            "start_column": s_col,
                            "start_col": s_col,
                            "end_line_number": line_idx,
                            "end_line": line_idx,
                            "end_column": len(line),
                            "end_col": len(line),
                            "start_offset": line_starts[line_idx - 1] + (s_col - 1) if line_idx <= len(line_starts) else 0,
                            "end_offset": line_starts[line_idx - 1] + len(line) if line_idx <= len(line_starts) else 0,
                            "matched_value": line_clean,
                            "matched_code": line_clean,
                            "snippet": line_clean,
                            "source_snippet": line_clean,
                            "fingerprint": f"php2shell:{target.relative_path}:{line_idx}",
                        })

                    # 2. PHP Remote Shell Execution (PHP-to-Shell) via Unsanitized Execution Sink
                    exec_sinks = ["eval", "system", "shell_exec", "passthru", "popen", "proc_open", "assert"]
                    superglobals = ["$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER"]
                    for sink in exec_sinks:
                        sink_pattern = f"{sink}("
                        if sink_pattern in line_clean.replace(" ", ""):
                            for sg in superglobals:
                                if sg in line_clean:
                                    s_col = max(1, line.find(sink) + 1)
                                    result.raw_findings.append({
                                        "rule_id": "php-arbitrary-command-execution-shell",
                                        "language": "PHP",
                                        "message": f"Dynamic execution sink '{sink}()' directly invokes untrusted input from '{sg}', permitting arbitrary remote shell execution.",
                                        "title": "PHP Remote Shell Execution (PHP-to-Shell) via Unsanitized Dynamic Sink",
                                        "description": f"Dynamic execution primitive '{sink}()' called with unsanitized user-controlled superglobal '{sg}'. Attackers can inject arbitrary shell commands or execute webshell payloads on the host server.",
                                        "severity": "CRITICAL",
                                        "confidence": "HIGH",
                                        "category": "Command Injection",
                                        "cwe": "CWE-78",
                                        "owasp": "A03:2021-Injection",
                                        "remediation": f"Remove dynamic '{sink}()' call. Avoid executing shell commands from user input or enforce a strict whitelist with escapeshellarg()/escapeshellcmd().",
                                        "file_path": target.relative_path,
                                        "absolute_path": target.absolute_path,
                                        "line_number": line_idx,
                                        "start_line": line_idx,
                                        "start_column": s_col,
                                        "start_col": s_col,
                                        "end_line_number": line_idx,
                                        "end_line": line_idx,
                                        "end_column": len(line),
                                        "end_col": len(line),
                                        "start_offset": line_starts[line_idx - 1] + (s_col - 1) if line_idx <= len(line_starts) else 0,
                                        "end_offset": line_starts[line_idx - 1] + len(line) if line_idx <= len(line_starts) else 0,
                                        "matched_value": line_clean,
                                        "matched_code": line_clean,
                                        "snippet": line_clean,
                                        "source_snippet": line_clean,
                                        "fingerprint": f"php_shell:{target.relative_path}:{line_idx}",
                                    })
                                    break

        # --- E. Native Inter-Procedural Taint & Security Knowledge Engine ---
        try:
            inter_engine = InterproceduralAnalysisEngine(workspace_root=base_path)
            target_paths = [Path(t.absolute_path) for t in targets]
            kb_findings = inter_engine.analyze_workspace(target_paths)
            for fnd in kb_findings:
                graph = EvidenceGraphBuilder.build(fnd)
                raw_dict = {
                    "rule_id": fnd.rule_id,
                    "title": fnd.rule_name,
                    "description": fnd.remediation_guidance,
                    "severity": fnd.severity,
                    "confidence": fnd.confidence,
                    "file_path": fnd.file_path,
                    "line_number": fnd.start_line,
                    "end_line_number": fnd.end_line,
                    "start_column": fnd.start_col,
                    "end_column": fnd.end_col,
                    "matched_code": fnd.snippet,
                    "source_snippet": fnd.snippet,
                    "snippet": fnd.snippet,
                    "cwe": fnd.cwe,
                    "owasp": fnd.owasp,
                    "category": fnd.category,
                    "remediation": fnd.remediation_guidance,
                    "fingerprint": fnd.fingerprint,
                    "language": "javascript" if any(fnd.file_path.endswith(ext) for ext in [".js", ".ts", ".jsx", ".tsx"]) else "python",
                    "evidence_graph": graph.to_dict(),
                    "taint_path": graph.to_ascii_tree(),
                    "status": fnd.status,
                }
                result.raw_findings.append(raw_dict)
        except Exception as e:
            result.errors.append(f"Interprocedural analysis error: {e}")

        result.mark_completed("SUCCESS")
        return result

    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Convert raw SAST matches into canonical platform findings."""
        findings: List[CanonicalFinding] = []

        for raw in raw_result.raw_findings:
            sev_str = raw.get("severity", "MEDIUM").upper()
            try:
                severity = Severity(sev_str)
            except ValueError:
                severity = Severity.MEDIUM

            conf_str = raw.get("confidence", "HIGH").upper()
            try:
                confidence = Confidence(conf_str)
            except ValueError:
                confidence = Confidence.HIGH

            trace_data = raw.get("trace")
            taint_path = ""
            if trace_data and trace_data.get("source") and trace_data.get("sink"):
                src_sym = trace_data["source"]["symbol"]
                sink_sym = trace_data["sink"]["symbol"]
                taint_path = f"Source ({src_sym}) -> Sink ({sink_sym})"
            elif raw.get("taint_path"):
                taint_path = str(raw["taint_path"])

            cwe_val = raw.get("cwe", "CWE-Unknown")
            cwe_list = [cwe_val] if isinstance(cwe_val, str) else list(cwe_val)
            category = raw.get("category", "General")
            remediation = raw.get("remediation") or (
                f"Suggested remediation: {raw.get('fix')}"
                if raw.get("fix")
                else "Use parameterized APIs or avoid passing untrusted data to execution sinks."
            )

            matched_code = raw.get("matched_code") or raw.get("matched_value", "")
            source_snippet = raw.get("source_snippet") or raw.get("snippet", "")

            finding = CanonicalFinding(
                condition_id=raw["rule_id"],
                capability=Capability.SAST,
                title=raw.get("title", raw.get("message", "Security issue")),
                description=raw.get("description", raw.get("message", "Security issue")),
                severity=severity,
                confidence=confidence,
                location=FindingLocation(
                    file_path=raw["file_path"],
                    start_line=raw["line_number"],
                    end_line=raw.get("end_line_number", raw.get("end_line", raw["line_number"])),
                    start_column=raw.get("start_column", raw.get("start_col", 1)),
                    end_column=raw.get("end_column", raw.get("end_col", 1)),
                    start_offset=raw.get("start_offset", 0),
                    end_offset=raw.get("end_offset", 0),
                ),
                evidence=FindingEvidence(
                    snippet=raw.get("snippet", ""),
                    matched_value=matched_code,
                    matched_code=matched_code,
                    source_snippet=source_snippet,
                    context_before=raw.get("context_before", []),
                    context_after=raw.get("context_after", []),
                    taint_path=taint_path,
                    extra_metadata={
                        "language": raw["language"],
                        "category": category,
                        "cwe": cwe_val,
                        "owasp": raw.get("owasp"),
                        "metavariables": raw.get("metavariables", {}),
                        "trace": trace_data,
                        "suggested_fix": raw.get("fix"),
                    },
                ),
                cwe=cwe_list,
                remediation=remediation,
                category=category,
                tags=["SAST", raw["language"], cwe_val, category],
                fingerprint=raw.get("fingerprint"),
            )
            findings.append(finding)

        return findings
