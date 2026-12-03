"""
Unit & Integration Tests for Trigram Search Engine & Prefiltering Algorithm.
Verifies trigram extraction, regex token compilation, inverted index candidate pruning,
Jaccard fuzzy similarity, and integration with SAST and Secret scanners.
"""
import pytest
from engines.common.trigram import (
    extract_trigrams,
    extract_trigram_multiset,
    trigram_jaccard_similarity,
    extract_mandatory_regex_trigrams,
    TrigramInvertedIndex
)
from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Severity,
    Confidence,
    FindingLocation,
    FindingEvidence
)
from engines.sast.rules.schema import SASTRule, FormulaCondition, RuleMode
from engines.sast.prefiltering.prefilter import LexicalPrefilter
from engines.secrets.extraction.prefilter import KeywordPrefilter


def test_extract_trigrams_and_edge_cases():
    """Verifies trigram generation, short string handling, and casing."""
    tgs = extract_trigrams("password")
    assert tgs == {"pas", "ass", "ssw", "swo", "wor", "ord"}

    # Case insensitive by default
    assert extract_trigrams("Password") == extract_trigrams("password")

    # Short strings
    assert extract_trigrams("ab") == {"ab"}
    assert extract_trigrams("a") == {"a"}
    assert extract_trigrams("") == set()

    # Multiset counts
    multiset = extract_trigram_multiset("banana")
    # "ban", "ana", "nan", "ana" -> "ana" count is 2
    assert multiset["ana"] == 2
    assert multiset["ban"] == 1


def test_extract_mandatory_regex_trigrams():
    """Verifies extraction of literal anchor trigrams from regular expressions."""
    # AWS Access Key Pattern
    aws_tgs = extract_mandatory_regex_trigrams(r"AKIA[0-9A-Z]{16}")
    assert "aki" in aws_tgs
    assert "kia" in aws_tgs

    # GitHub Token Pattern
    gh_tgs = extract_mandatory_regex_trigrams(r"ghp_[a-zA-Z0-9]{36}")
    assert "ghp" in gh_tgs
    assert "hp_" in gh_tgs

    # Exec function call
    exec_tgs = extract_mandatory_regex_trigrams(r"child_process\.exec\(")
    assert "chi" in exec_tgs
    assert "exe" in exec_tgs


def test_trigram_inverted_index_candidate_pruning():
    """Verifies that TrigramInvertedIndex eliminates non-matching files with high pruning efficiency."""
    index = TrigramInvertedIndex()

    file_auth = "def authenticate(user, password):\n    return check_hash(password)\n"
    file_db = "import psycopg2\nconn = psycopg2.connect('postgresql://localhost/prod')\n"
    file_exec = "import os\ndef run_cmd(cmd):\n    return os.system(cmd)\n"
    file_eval = "def process(payload):\n    return eval(payload)\n"

    index.index_document("src/auth.py", file_auth)
    index.index_document("src/db.py", file_db)
    index.index_document("src/exec.py", file_exec)
    index.index_document("src/eval.py", file_eval)

    # 1. Query for eval rule: only src/eval.py should be a candidate
    eval_tgs = extract_trigrams("eval(")
    candidates = index.query_candidate_files(eval_tgs)
    assert candidates == {"src/eval.py"}
    assert index.get_pruning_ratio(eval_tgs) == 0.75  # 3 out of 4 pruned (75%)

    # 2. Query for os.system rule: only src/exec.py should be a candidate
    sys_tgs = extract_trigrams("os.system")
    assert index.query_candidate_files(sys_tgs) == {"src/exec.py"}

    # 3. Query for postgres rule: only src/db.py
    pg_tgs = extract_trigrams("psycopg2")
    assert index.query_candidate_files(pg_tgs) == {"src/db.py"}

    # 4. Query for token absent from all files: 100% pruned
    none_tgs = extract_trigrams("unrelated_xyz_token")
    assert index.query_candidate_files(none_tgs) == set()
    assert index.get_pruning_ratio(none_tgs) == 1.0


def test_trigram_candidate_lines():
    """Verifies that line-level trigram indexing identifies candidate lines."""
    index = TrigramInvertedIndex()
    code = (
        "import sys\n"               # Line 1
        "import logging\n"           # Line 2
        "def bad(param):\n"          # Line 3
        "    eval(param)\n"          # Line 4 (match)
        "    return True\n"          # Line 5
    )
    index.index_document("test.py", code)

    eval_tgs = extract_trigrams("eval(")
    candidate_lines = index.query_candidate_lines("test.py", eval_tgs)
    assert candidate_lines == {4}


def test_trigram_jaccard_similarity_and_canonical_finding():
    """Verifies fuzzy similarity between code snippets for finding deduplication."""
    snippet_1 = "const container = document.getElementById('app'); container.innerHTML = payload;"
    snippet_2 = "const container = document.getElementById('main'); container.innerHTML = payload;"
    snippet_3 = "function calculateTotal(items) { return items.reduce((a, b) => a + b, 0); }"

    sim_high = trigram_jaccard_similarity(snippet_1, snippet_2)
    sim_low = trigram_jaccard_similarity(snippet_1, snippet_3)

    assert sim_high > 0.75, f"Expected high similarity for near-duplicate, got {sim_high}"
    assert sim_low < 0.15, f"Expected low similarity for unrelated code, got {sim_low}"

    # Verify CanonicalFinding integration
    f1 = CanonicalFinding(
        condition_id="XSS-01",
        capability=Capability.SAST,
        title="XSS",
        description="test",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=FindingLocation("app.ts", 10, 10, 1, 50),
        evidence=FindingEvidence(snippet=snippet_1)
    )
    f2 = CanonicalFinding(
        condition_id="XSS-01",
        capability=Capability.SAST,
        title="XSS",
        description="test",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=FindingLocation("app.ts", 12, 12, 1, 50),
        evidence=FindingEvidence(snippet=snippet_2)
    )
    assert f1.compute_trigram_similarity(f2) == sim_high


def test_sast_lexical_prefilter_with_trigrams():
    """Verifies SAST rule prefiltering with extracted trigrams."""
    rule = SASTRule(
        id="py-eval-injection",
        message="Avoid eval",
        severity="ERROR",
        languages=["python"],
        mode=RuleMode.SEARCH,
        formula=FormulaCondition(type="pattern", pattern_str="eval($X)")
    )

    clean_content = "def add(a, b):\n    return a + b\n"
    vuln_content = "def run(code):\n    return eval(code)\n"

    # Pre-computed trigram sets
    clean_tgs = extract_trigrams(clean_content)
    vuln_tgs = extract_trigrams(vuln_content)

    assert not LexicalPrefilter.can_rule_match_file(rule, clean_content, file_trigrams=clean_tgs)
    assert LexicalPrefilter.can_rule_match_file(rule, vuln_content, file_trigrams=vuln_tgs)


def test_secrets_trigram_prefilter():
    """Verifies Secret detection rule prefiltering with trigram index."""
    class DummySecretRule:
        def __init__(self, rule_id, pattern, keywords=None):
            self.rule_id = rule_id
            self.pattern = pattern
            self.keywords = keywords or []

    rules = [
        DummySecretRule("aws-key", r"AKIA[0-9A-Z]{16}", keywords=["akia"]),
        DummySecretRule("github-pat", r"ghp_[a-zA-Z0-9]{36}", keywords=["ghp_"]),
        DummySecretRule("generic-secret", r"password\s*=\s*['\"][^'\"]+['\"]", keywords=["password"]),
    ]

    prefilter = KeywordPrefilter(rules)

    # 1. Line containing AWS key
    candidates_aws = prefilter.get_candidate_rules("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
    candidate_ids_aws = {r.rule_id for r in candidates_aws}
    assert "aws-key" in candidate_ids_aws
    assert "github-pat" not in candidate_ids_aws

    # 2. Line containing GitHub PAT
    candidates_gh = prefilter.get_candidate_rules("git clone https://ghp_1234567890abcdefghijklmnopqrstuv@github.com")
    candidate_ids_gh = {r.rule_id for r in candidates_gh}
    assert "github-pat" in candidate_ids_gh
    assert "aws-key" not in candidate_ids_gh

    # 3. Benign line
    candidates_benign = prefilter.get_candidate_rules("console.log('Hello world!');")
    assert len(candidates_benign) == 0
