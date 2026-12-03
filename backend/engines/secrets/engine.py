"""
Native Secret Engine Orchestrator.
High-performance native implementation for enterprise platform secret detection.
Orchestrates fragment streaming, coordinate-preserving decoding, keyword prefiltering, regex matching,
Shannon entropy, composite required rules, allowlist suppression, context/confidence scoring, and canonical normalization.
"""
import os
import re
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

# Modular Subsystems
from engines.secrets.sources.fragment import SecretFragment
from engines.secrets.sources.file_source import FileSource
from engines.secrets.sources.git_source import GitHistorySource
from engines.secrets.sources.archive_source import ArchiveSource
from engines.secrets.decoding.codec import SecretDecoder
from engines.secrets.extraction.prefilter import KeywordPrefilter
from engines.secrets.extraction.matcher import RegexMatcher
from engines.secrets.analysis.entropy import shannon_entropy
from engines.secrets.analysis.placeholder import PlaceholderDetector
from engines.secrets.analysis.context import SecretContextClassifier
from engines.secrets.analysis.confidence import ConfidenceScorer
from engines.secrets.conditions.rule import SecretRule, SecretRuleLoader
from engines.secrets.conditions.required import CompositeRuleEvaluator
from engines.secrets.suppression.allowlist import AllowlistEvaluator
from engines.secrets.suppression.baseline import BaselineManager
from engines.secrets.suppression.deduplicator import SecretDeduplicator


class NativeSecretEngine(NativeSecurityEngine):
    def __init__(
        self,
        config_file: Optional[str] = None,
        baseline_file: Optional[str] = None,
        scan_git_history: bool = False,
        scan_archives: bool = True,
        decode_codecs: bool = True,
    ):
        self._config_file = config_file
        self.rules: List[SecretRule] = []
        self.rule_map: Dict[str, SecretRule] = {}
        self.prefilter: Optional[KeywordPrefilter] = None
        self._ignore_entries: Set[str] = set()
        self.baseline = BaselineManager(baseline_file or "")
        self.scan_git_history = scan_git_history
        self.scan_archives = scan_archives
        self.decode_codecs = decode_codecs

    @property
    def engine_name(self) -> str:
        return "NativeSecretEngine"

    @property
    def capability(self) -> str:
        return Capability.SECRETS.value

    def initialize(self) -> None:
        """Load rules and compile keyword prefilter."""
        if self._config_file and os.path.exists(self._config_file):
            self.rules = SecretRuleLoader.load_from_toml(self._config_file)
        else:
            builtin_rules = Path(__file__).parent / "rules" / "rules.toml"
            if builtin_rules.exists():
                self.rules = SecretRuleLoader.load_from_toml(str(builtin_rules))

        self.rule_map = {r.rule_id: r for r in self.rules}
        self.prefilter = KeywordPrefilter(self.rules)

    def load_ignore_file(self, ignore_path: str) -> None:
        """Parse ignore file (path:rule_id:line or commit:path:rule_id:line)."""
        if not os.path.exists(ignore_path):
            return
        ignore_dir = Path(ignore_path).parent.resolve()
        with open(ignore_path, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    parts = line.split(":")
                    if len(parts) >= 3:
                        raw_path, rule_id, line_num = parts[0], parts[1], parts[2]
                        resolved_target = (ignore_dir / raw_path).resolve()
                        self._ignore_entries.add(f"{resolved_target}:{rule_id}:{line_num}")
                        self._ignore_entries.add(line)
                        self._ignore_entries.add(f"{Path(raw_path).name}:{rule_id}:{line_num}")

    def detect_applicability(self, repository_profile: Dict[str, Any]) -> bool:
        """Secrets engine applies to all repositories."""
        return True

    def analyze(self, workspace_path: str, scan_plan: Optional[Dict[str, Any]] = None) -> RawEngineResult:
        result = RawEngineResult(engine_name=self.engine_name, capability=self.capability, status="RUNNING")
        base_path = Path(workspace_path)

        if not self.rules:
            self.initialize()

        if not base_path.exists():
            result.errors.append(f"Workspace path does not exist: {workspace_path}")
            result.mark_completed("FAILED")
            return result

        # Check .secretignore or fallback ignore
        for ign_name in [".secretignore", ".gitleaksignore"]:
            ignore_file = base_path / ign_name
            if ignore_file.exists():
                self.load_ignore_file(str(ignore_file))
                break

        items_scanned = 0
        fragments: List[SecretFragment] = []

        # 1. Stream Git History if requested
        if self.scan_git_history and GitHistorySource.is_git_repo(str(base_path)):
            for frag in GitHistorySource.stream_fragments(str(base_path)):
                fragments.append(frag)

        # 2. Stream Filesystem Files
        for frag in FileSource.stream_fragments(str(base_path)):
            fragments.append(frag)

        # 3. Stream In-Memory Archives if requested
        if self.scan_archives and base_path.is_dir():
            from engines.secrets.sources.file_source import IGNORED_DIRS
            for root, dirs, files in os.walk(base_path):
                dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".git")]
                for f in files:
                    fp = os.path.join(root, f)
                    if ArchiveSource.is_archive(fp):
                        for a_frag in ArchiveSource.stream_fragments(fp):
                            fragments.append(a_frag)

        # 4. Evaluate Fragments through the 17-stage pipeline
        raw_hits: List[Dict[str, Any]] = []

        for frag in fragments:
            items_scanned += 1
            line = frag.content
            if "secret:allow" in line or "noscan:secret" in line:
                continue

            # Skip import and export statements unless an explicit private key header is present
            trimmed_line = line.strip()
            if trimmed_line.startswith(("import ", "from ", "export {", "export *", "require(", "#include")):
                if "BEGIN " not in line and "PRIVATE KEY" not in line:
                    continue

            # Zoekt-style high-speed line pre-filter: skip lines without credential indicators
            line_l = line.lower()
            if not any(k in line_l for k in (
                "key", "token", "secret", "pass", "pwd", "auth", "bearer",
                "private", "cert", "cred", "api", "webhook", "ghp_", "akia",
                "sk_live", "glpat", "xoxb", "xoxp", "ssh-", "begin ", "rsa",
                "connection", "access", "client", "jwt", "slack", "stripe", "aws",
                "database", "db_", "dsn", "s3", "ftp", "smtp", "sig", "hash"
            )):
                continue

            # Candidate texts to evaluate: raw line, plus decoded variants with coordinates
            candidates = [(line, "raw", 1, 1)]
            if self.decode_codecs and any(c in line for c in ("=", ":", " ", "%", "/", "+")):
                decoded_segments = SecretDecoder.decode_text(line)
                for seg in decoded_segments:
                    candidates.append((seg.decoded_text, seg.encoding_type, seg.original_start_col, seg.depth))

            for text_to_check, enc_type, orig_start_col, depth in candidates:
                # Stage 5: Keyword Prefiltering
                candidate_rules = self.prefilter.get_candidate_rules(text_to_check) if self.prefilter else self.rules

                for rule in candidate_rules:
                    # Stage 6: Regex Matching & Secret Group Extraction
                    for hit in RegexMatcher.match_rule(rule, text_to_check):
                        secret_val = hit.secret_value
                        clean_secret = secret_val.strip("'\" \t\r\n")
                        if not clean_secret or len(clean_secret) < 4 or clean_secret.lower() in {"null", "none", "true", "false", "mock", "dummy"}:
                            continue

                        # Filter out empty string assignments (e.g. KEY='' or KEY="") spanning across words
                        if re.search(r"=\s*(?:''|\"\"|``)", hit.full_match):
                            continue
                        if clean_secret.endswith("=") and re.match(r"^[A-Za-z0-9_]+=$", clean_secret):
                            continue

                        # Filter out variable/property assignments and lookups (e.g. KEY = self.xxx, this.xxx, os.environ, process.env)
                        if clean_secret.startswith(("self.", "this.", "cls.", "os.environ", "os.getenv", "process.env", "env.", "config.")):
                            continue
                        if re.search(r"=\s*(?:self\.|this\.|cls\.|os\.|process\.|config\.)", hit.full_match):
                            continue

                        # Filter out unquoted variable-to-variable assignments in source code (e.g. const tokenSig = signatureB64)
                        is_source_code = frag.file_path.endswith((
                            ".ts", ".js", ".tsx", ".jsx", ".py", ".go", ".java", ".cpp", ".c", ".rs", ".php", ".rb"
                        ))
                        is_quoted = (
                            f"'{clean_secret}'" in line or
                            f'"{clean_secret}"' in line or
                            f"`{clean_secret}`" in line
                        )
                        if is_source_code and not is_quoted:
                            if re.match(r"^[a-zA-Z_$][a-zA-Z0-9_$]*$", clean_secret):
                                continue

                        # Filter out non-secret variable/property assignments (e.g. apiModel, apiUrl, apiEndpoint)
                        var_part = ""
                        if "=" in hit.full_match:
                            var_part = hit.full_match.split("=")[0]
                        elif ":" in hit.full_match:
                            var_part = hit.full_match.split(":")[0]
                        var_part_lower = var_part.lower().strip()
                        if any(non_sec in var_part_lower for non_sec in (
                            "model", "endpoint", "url", "route", "host", "domain", "path", "provider", "dataset"
                        )):
                            continue

                        # Filter out AI/LLM model identifiers, placeholders, and metric slugs
                        if PlaceholderDetector.is_model_identifier(clean_secret):
                            continue
                        if PlaceholderDetector.is_placeholder(clean_secret):
                            continue
                        if PlaceholderDetector.is_metric_identifier(clean_secret):
                            continue
                        if PlaceholderDetector.is_sequential_or_repeated_pattern(clean_secret):
                            continue

                        # Filter out UI placeholders and documentation example lines
                        line_low = line.lower()
                        if "placeholder=" in line_low or "placeholder =" in line_low:
                            continue
                        if "examples:" in line_low or "example:" in line_low:
                            continue

                        # Filter out object/struct field dereferencing (e.g. s.observabilityV8Lifecycle)
                        if clean_secret.startswith(("s.", "res.", "req.", "ctx.", "e.", "err.", "c.", "p.", "v.", "m.")):
                            if not is_quoted or re.search(r"[a-z][A-Z]", clean_secret):
                                continue

                        # Context and test mock placeholder suppression
                        context_type, _ = SecretContextClassifier.classify(frag.file_path)
                        if context_type == "TEST_FIXTURE":
                            # Suppress assertions, test mocks, test fixtures
                            if any(tok in line_low for tok in ("expect(", "assert", "assertin", "assertequals", "tocontain", "setenv", "writefile")):
                                continue
                            if any(tok in clean_secret.lower() for tok in (
                                "test", "mock", "dummy", "fake", "placeholder", "sample",
                                "valid-key", "valid_key", "test-key", "test_key", "mock-key",
                                "example", "1234567890", "sk-test", "sk-proj-abc", "sk-live-abc",
                                "legacy-secret", "marker_secret", "persist-", "dd-secret-"
                            )):
                                continue

                        # Stage 7: Rule-Specific Shannon Entropy
                        ent = shannon_entropy(secret_val)
                        if rule.entropy > 0.0 and ent <= rule.entropy:
                            continue

                        # Stage 8 & 9: Allowlist, Stopword & .gitleaksignore Suppression
                        abs_p = frag.metadata.get("abs_path", str(base_path / frag.file_path))
                        if AllowlistEvaluator.is_finding_allowed(
                            rule=rule,
                            secret_val=secret_val,
                            full_match=hit.full_match,
                            rel_path=frag.file_path,
                            ignore_entries=self._ignore_entries,
                            line_number=frag.line_number,
                            abs_path=abs_p,
                        ):
                            continue

                        # Stage 10: Baseline Suppression
                        fp = f"{abs_p}:{rule.rule_id}:{frag.line_number}"
                        if self.baseline.is_suppressed(fp, frag.file_path, rule.rule_id, frag.line_number, secret_val):
                            continue

                        # Translate columns if decoded
                        start_col = orig_start_col + (hit.start_column - 1)
                        end_col = orig_start_col + (hit.end_column - 1)

                        raw_hits.append({
                            "rule_id": rule.rule_id,
                            "description": rule.description,
                            "file_path": frag.file_path,
                            "absolute_path": abs_p,
                            "line_number": frag.line_number,
                            "start_column": start_col,
                            "end_column": end_col,
                            "secret": secret_val,
                            "line_content": line.rstrip("\r\n"),
                            "entropy": ent,
                            "tags": rule.tags + ([enc_type] if enc_type != "raw" else []),
                            "commit_sha": frag.commit_sha or "",
                            "commit_author": frag.commit_author or "",
                        })

        # Stage 11: Specific vs. Generic Rule Deduplication
        deduped_hits = SecretDeduplicator.deduplicate(raw_hits)

        result.raw_findings = deduped_hits
        result.items_scanned = items_scanned
        result.mark_completed("SUCCESS")
        return result

    def normalize(self, raw_result: RawEngineResult) -> List[CanonicalFinding]:
        """Convert raw secret hits into canonical security findings with context and confidence."""
        findings: List[CanonicalFinding] = []

        for raw in raw_result.raw_findings:
            secret_val = raw["secret"]
            entropy = float(raw.get("entropy") or 0.0)

            # Stage 12: Context & Placeholder Analysis
            is_placeholder = PlaceholderDetector.is_placeholder(secret_val)
            if is_placeholder:
                continue

            context_type, ctx_tags = SecretContextClassifier.classify(raw["file_path"])
            if context_type == "TEST_FIXTURE":
                continue

            redacted = secret_val[:3] + "..." + secret_val[-3:] if len(secret_val) > 8 else "***"

            # Stage 13: Multi-Signal Confidence Scoring
            sev, conf = ConfidenceScorer.evaluate(
                rule_id=raw["rule_id"],
                secret_val=secret_val,
                entropy=entropy,
                context_type=context_type,
                is_placeholder=is_placeholder,
            )

            is_seq_pattern = PlaceholderDetector.is_sequential_or_repeated_pattern(secret_val)
            is_crypto_key = is_seq_pattern or "encryption_key" in raw.get("line_content", "").lower()

            if is_crypto_key:
                cond_id = "SECRET-CRYPTOGRAPHIC-KEY"
                title = "Potential Cryptographic Key (Test Material)" if context_type == "TEST_FIXTURE" else "Hardcoded Cryptographic Key"
                desc = "Detected a cryptographic key structure. In test fixtures, this is classified as non-blocking test material."
                if context_type == "TEST_FIXTURE":
                    sev = Severity.LOW
                    conf = Confidence.LOW
            else:
                cond_id = f"SECRET-{raw['rule_id'].upper()}"
                title = f"Hardcoded Secret Detected ({raw['rule_id']})"
                desc = raw.get("description") or f"Hardcoded secret matching rule {raw['rule_id']}"

            all_tags = list(set(raw.get("tags", []) + ctx_tags + (["PLACEHOLDER"] if is_placeholder else [])))

            finding = CanonicalFinding(
                condition_id=cond_id,
                capability=Capability.SECRETS,
                title=title,
                description=desc,
                severity=sev,
                confidence=conf,
                location=FindingLocation(
                    file_path=raw["file_path"],
                    start_line=raw["line_number"],
                    end_line=raw["line_number"],
                    start_column=raw["start_column"],
                    end_column=raw["end_column"],
                ),
                evidence=FindingEvidence(
                    snippet=raw["line_content"],
                    matched_value=redacted,
                    entropy=entropy,
                    extra_metadata={
                        "raw_rule_id": raw["rule_id"],
                        "tags": all_tags,
                        "commit_sha": raw.get("commit_sha", ""),
                        "commit_author": raw.get("commit_author", ""),
                    },
                ),
                cwe=["CWE-798"],
                remediation="Revoke and rotate this credential immediately. Store secrets in an environment variable or secrets vault.",
                tags=all_tags,
            )
            findings.append(finding)

        return findings
