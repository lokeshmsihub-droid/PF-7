"""
Rule Compiler for SAST Rules.
Compiles raw dictionaries or YAML rule specifications into validated SASTRule instances.
"""
from typing import Any, Dict, List, Optional
from .schema import FormulaCondition, RuleMode, SASTRule
from ..parsing.pattern_parser import PatternParser


class RuleCompiler:
    """Compiles rule definitions into executable SASTRule objects."""

    @classmethod
    def compile_rule(cls, raw: Dict[str, Any]) -> Optional[SASTRule]:
        rule_id = raw.get("id")
        if not rule_id:
            return None

        message = raw.get("message", "Security issue detected")
        severity_raw = raw.get("severity", "WARNING").upper()
        severity_map = {
            "ERROR": "HIGH",
            "WARNING": "MEDIUM",
            "INFO": "LOW",
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
        }
        severity = severity_map.get(severity_raw, "MEDIUM")

        languages = [lang.lower() for lang in raw.get("languages", ["python"])]
        mode = RuleMode.TAINT if raw.get("mode") == "taint" or "pattern-sources" in raw else RuleMode.SEARCH

        metadata = raw.get("metadata", {})
        cwe = metadata.get("cwe")
        owasp = metadata.get("owasp")

        # Compile formula or taint specs
        formula: Optional[FormulaCondition] = None
        sources: List[FormulaCondition] = []
        sinks: List[FormulaCondition] = []
        sanitizers: List[FormulaCondition] = []

        if mode == RuleMode.SEARCH:
            formula = cls._compile_formula(raw)
        else:
            for s in raw.get("pattern-sources", []):
                cond = cls._compile_formula(s if isinstance(s, dict) else {"pattern": s})
                if cond:
                    sources.append(cond)
            for sk in raw.get("pattern-sinks", []):
                cond = cls._compile_formula(sk if isinstance(sk, dict) else {"pattern": sk})
                if cond:
                    sinks.append(cond)
            for sn in raw.get("pattern-sanitizers", []):
                cond = cls._compile_formula(sn if isinstance(sn, dict) else {"pattern": sn})
                if cond:
                    sanitizers.append(cond)

        paths = raw.get("paths", {})
        paths_include = paths.get("include", [])
        paths_exclude = paths.get("exclude", [])
        category = metadata.get("category") or raw.get("category") or "General"
        confidence = raw.get("confidence", "HIGH").upper()
        remediation = raw.get("remediation") or raw.get("remedy")

        return SASTRule(
            id=rule_id,
            message=message,
            severity=severity,
            languages=languages,
            mode=mode,
            confidence=confidence,
            category=category,
            cwe=cwe,
            owasp=owasp,
            remediation=remediation,
            formula=formula,
            sources=sources,
            sinks=sinks,
            sanitizers=sanitizers,
            fix=raw.get("fix"),
            paths_include=paths_include,
            paths_exclude=paths_exclude,
            metadata=metadata,
        )

    @classmethod
    def _compile_formula(cls, data: Dict[str, Any]) -> Optional[FormulaCondition]:
        if not isinstance(data, dict):
            return None

        # 1. Simple 'pattern: ...'
        if "pattern" in data:
            pat_str = str(data["pattern"]).strip()
            compiled = PatternParser.parse(pat_str)
            return FormulaCondition(
                type="pattern",
                pattern_str=pat_str,
                compiled_pattern=compiled,
            )

        # 2. 'pattern-inside: ...'
        if "pattern-inside" in data:
            pat_str = str(data["pattern-inside"]).strip()
            compiled = PatternParser.parse(pat_str)
            return FormulaCondition(
                type="pattern-inside",
                pattern_str=pat_str,
                compiled_pattern=compiled,
            )

        # 3. 'pattern-not: ...'
        if "pattern-not" in data:
            pat_str = str(data["pattern-not"]).strip()
            compiled = PatternParser.parse(pat_str)
            return FormulaCondition(
                type="pattern-not",
                pattern_str=pat_str,
                compiled_pattern=compiled,
            )

        # 4. 'pattern-not-inside: ...'
        if "pattern-not-inside" in data:
            pat_str = str(data["pattern-not-inside"]).strip()
            compiled = PatternParser.parse(pat_str)
            return FormulaCondition(
                type="pattern-not-inside",
                pattern_str=pat_str,
                compiled_pattern=compiled,
            )

        # 5. 'pattern-regex: ...'
        if "pattern-regex" in data:
            return FormulaCondition(
                type="pattern-regex",
                regex=str(data["pattern-regex"]).strip(),
            )

        # 6. 'patterns: [...]' (Logical AND)
        if "patterns" in data:
            sub = [cls._compile_formula(item) for item in data["patterns"]]
            valid_sub = [s for s in sub if s is not None]
            return FormulaCondition(type="patterns", sub_conditions=valid_sub)

        # 7. 'pattern-either: [...]' (Logical OR)
        if "pattern-either" in data:
            sub = [cls._compile_formula(item) for item in data["pattern-either"]]
            valid_sub = [s for s in sub if s is not None]
            return FormulaCondition(type="pattern-either", sub_conditions=valid_sub)

        return None
