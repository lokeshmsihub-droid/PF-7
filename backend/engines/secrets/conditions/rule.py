"""
Secret Rule Definition & TOML Loader.
Parses native TOML rule files into compiled SecretRule instances.
"""
import re
import tomllib
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern

warnings.filterwarnings("ignore", category=FutureWarning)


@dataclass
class SecretRule:
    rule_id: str
    description: str
    regex: Pattern
    secret_group: int = 0
    entropy: float = 0.0
    keywords: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    path_regex: Optional[Pattern] = None
    allowlist_paths: List[Pattern] = field(default_factory=list)
    allowlist_stopwords: List[str] = field(default_factory=list)
    allowlist_regexes: List[Pattern] = field(default_factory=list)
    allowlist_match_regexes: List[Pattern] = field(default_factory=list)
    required_rules: List[str] = field(default_factory=list)
    required_proximity_lines: int = 5

    def __hash__(self) -> int:
        return hash(self.rule_id)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, SecretRule):
            return self.rule_id == other.rule_id
        return False

    def is_path_allowed(self, file_path: str) -> bool:
        """Check if file path matches any path allowlist."""
        for pat in self.allowlist_paths:
            if pat.search(file_path):
                return True
        return False

    def is_secret_allowed(self, secret: str, full_match: str = "") -> bool:
        """Check if secret or match meets allowlist criteria."""
        upper = secret.upper()
        # Fast stopword lookup
        for sw in self.allowlist_stopwords:
            sw_u = sw.upper()
            if sw_u == upper or (len(sw_u) >= 4 and sw_u in upper):
                return True

        for pat in self.allowlist_regexes:
            if pat.search(secret):
                return True

        if full_match:
            for pat in self.allowlist_match_regexes:
                if pat.search(full_match):
                    return True

        return False


class SecretRuleLoader:
    @staticmethod
    def load_from_toml(file_path: str) -> List[SecretRule]:
        """Parse TOML configuration file into SecretRule list."""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {file_path}")

        with open(path, "rb") as f:
            data = tomllib.load(f)

        rules: List[SecretRule] = []
        raw_rules = data.get("rules", [])

        for r in raw_rules:
            rule_id = r.get("id") or r.get("RuleID")
            desc = r.get("description", "")
            raw_regex = r.get("regex")
            if not rule_id or not raw_regex:
                continue

            try:
                compiled_regex = re.compile(raw_regex)
            except re.error:
                continue

            secret_group = r.get("secretGroup", 0)
            entropy = float(r.get("entropy", 0.0))
            keywords = r.get("keywords", [])
            tags = r.get("tags", [])
            required_rules = r.get("requiredRules", [])

            path_regex = None
            if r.get("path"):
                try:
                    path_regex = re.compile(r.get("path"))
                except re.error:
                    pass

            # Parse rule allowlists (both singular dict and plural list of tables)
            allowlist_paths: List[Pattern] = []
            allowlist_stopwords: List[str] = []
            allowlist_regexes: List[Pattern] = []
            allowlist_match_regexes: List[Pattern] = []

            al_entries = []
            if isinstance(r.get("allowlist"), dict):
                al_entries.append(r.get("allowlist"))
            if isinstance(r.get("allowlists"), list):
                al_entries.extend(r.get("allowlists"))

            for al in al_entries:
                if not isinstance(al, dict):
                    continue

                for p in al.get("paths", []):
                    try:
                        allowlist_paths.append(re.compile(p))
                    except re.error:
                        pass

                allowlist_stopwords.extend(al.get("stopwords", []))

                is_match_target = (al.get("regexTarget") == "match")
                for reg in al.get("regexes", []):
                    try:
                        c_reg = re.compile(reg)
                        if is_match_target:
                            allowlist_match_regexes.append(c_reg)
                        else:
                            allowlist_regexes.append(c_reg)
                    except re.error:
                        pass

            rules.append(
                SecretRule(
                    rule_id=rule_id,
                    description=desc,
                    regex=compiled_regex,
                    secret_group=secret_group,
                    entropy=entropy,
                    keywords=keywords,
                    tags=tags,
                    path_regex=path_regex,
                    allowlist_paths=allowlist_paths,
                    allowlist_stopwords=allowlist_stopwords,
                    allowlist_regexes=allowlist_regexes,
                    allowlist_match_regexes=allowlist_match_regexes,
                    required_rules=required_rules,
                )
            )

        return rules
