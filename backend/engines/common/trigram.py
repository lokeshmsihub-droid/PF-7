"""
High-Performance Trigram Index & Search Algorithm.
Based on the Russ Cox / Google CodeSearch and Sourcegraph Blackbird architecture.
Extracts 3-gram character sequences from code and queries to build an inverted index,
enabling O(1) candidate pruning of files and lines before invoking heavy AST parsers or regexes.
"""
import re
from collections import defaultdict
from typing import Dict, List, Set, Tuple, Optional, Any


def extract_trigrams(text: str, case_sensitive: bool = False) -> Set[str]:
    """
    Extracts all unique 3-character substrings (trigrams) from text.
    If text has fewer than 3 characters, returns the normalized text as a single token.
    """
    if not case_sensitive:
        text = text.lower()

    if len(text) < 3:
        return {text} if text else set()

    trigrams: Set[str] = set()
    for i in range(len(text) - 2):
        trigrams.add(text[i:i + 3])
    return trigrams


def extract_trigram_multiset(text: str, case_sensitive: bool = False) -> Dict[str, int]:
    """Extracts trigrams with frequency counts for cosine / weighted similarity."""
    if not case_sensitive:
        text = text.lower()

    counts: Dict[str, int] = defaultdict(int)
    if len(text) < 3:
        if text:
            counts[text] = 1
        return counts

    for i in range(len(text) - 2):
        counts[text[i:i + 3]] += 1
    return counts


def trigram_jaccard_similarity(text_a: str, text_b: str, case_sensitive: bool = False) -> float:
    """
    Computes Jaccard Similarity between two code snippets:
    J(A, B) = |T(A) ∩ T(B)| / |T(A) ∪ T(B)|
    Returns float between 0.0 (completely distinct) and 1.0 (exact duplicate).
    """
    t_a = extract_trigrams(text_a, case_sensitive)
    t_b = extract_trigrams(text_b, case_sensitive)

    if not t_a and not t_b:
        return 1.0
    if not t_a or not t_b:
        return 0.0

    intersection = len(t_a.intersection(t_b))
    union = len(t_a.union(t_b))
    return round(intersection / union, 4) if union > 0 else 0.0


def extract_mandatory_regex_trigrams(regex_pattern: str, case_sensitive: bool = False) -> Set[str]:
    r"""
    Extracts mandatory literal strings of length >= 3 from a regular expression pattern,
    and returns the trigrams that MUST be present for the regex to match.
    
    Examples:
    - 'AKIA[0-9A-Z]{16}' -> extracts 'AKIA' -> trigrams: {'aki', 'kia'}
    - 'eval\s*\('        -> extracts 'eval' -> trigrams: {'eva', 'val'}
    - 'ghp_[a-zA-Z0-9]{36}' -> extracts 'ghp_' -> trigrams: {'ghp', 'hp_'}
    """
    # 1. Clean meta-characters and split on wildcards / quantifiers / character classes
    clean = re.sub(r"\\[dswDSW]|\[[^\]]+\]|\{[^\}]+\}|\([^)]*\|[^)]*\)|\.|\*|\+|\?|\^|\$", " ", regex_pattern)
    # Remove escaping
    clean = clean.replace("\\", "")

    # 2. Extract alphanumeric/symbol word tokens of length >= 3
    literal_tokens = [tok for tok in re.split(r"\s+", clean) if len(tok) >= 3]

    trigrams: Set[str] = set()
    for tok in literal_tokens:
        trigrams.update(extract_trigrams(tok, case_sensitive=case_sensitive))
    return trigrams


class TrigramInvertedIndex:
    """
    Inverted Index mapping trigram tokens to document / file IDs and line numbers.
    Permits sub-millisecond pre-filtering of candidate files and candidate lines.
    """

    def __init__(self, case_sensitive: bool = False):
        self.case_sensitive = case_sensitive
        # trigram -> set of file_ids
        self.file_postings: Dict[str, Set[str]] = defaultdict(set)
        # file_id -> set of all trigrams present in this file
        self.file_trigrams: Dict[str, Set[str]] = defaultdict(set)
        # (file_id, trigram) -> set of line numbers (1-indexed)
        self.line_postings: Dict[Tuple[str, str], Set[int]] = defaultdict(set)
        # file_id -> total lines
        self.file_line_counts: Dict[str, int] = {}

    def index_document(self, file_id: str, content: str) -> None:
        """Indexes an entire file content and its individual lines into the trigram inverted index in a single high-speed pass."""
        lines = content.splitlines()
        self.file_line_counts[file_id] = len(lines)
        file_all_trigrams: Set[str] = set()

        for line_no, line in enumerate(lines, start=1):
            line_tgs = extract_trigrams(line, case_sensitive=self.case_sensitive)
            file_all_trigrams.update(line_tgs)
            for tg in line_tgs:
                self.line_postings[(file_id, tg)].add(line_no)

        self.file_trigrams[file_id] = file_all_trigrams
        for tg in file_all_trigrams:
            self.file_postings[tg].add(file_id)

    def query_candidate_files(self, required_trigrams: Set[str]) -> Set[str]:
        """
        Calculates the set intersection of file postings for all required trigrams:
        Candidates = ⋂ (Postings[t] for t in required_trigrams)
        """
        if not required_trigrams:
            # If no trigrams required, all indexed files are potential candidates
            return set(self.file_trigrams.keys())

        # Sort required trigrams by postings list size for fastest intersection
        sorted_tgs = sorted(list(required_trigrams), key=lambda t: len(self.file_postings.get(t, set())))

        # If any required trigram has 0 postings, no file can possibly match
        first_postings = self.file_postings.get(sorted_tgs[0], set())
        if not first_postings:
            return set()

        candidates = set(first_postings)
        for tg in sorted_tgs[1:]:
            postings = self.file_postings.get(tg, set())
            candidates.intersection_update(postings)
            if not candidates:
                return set()

        return candidates

    def query_candidate_lines(self, file_id: str, required_trigrams: Set[str]) -> Set[int]:
        """
        Calculates candidate lines in a specific file containing all required trigrams.
        Accelerates line-by-line scanning by 10x-50x.
        """
        if file_id not in self.file_trigrams:
            return set()

        if not required_trigrams:
            return set(range(1, self.file_line_counts.get(file_id, 0) + 1))

        # Check if file has all required trigrams first
        if not required_trigrams.issubset(self.file_trigrams[file_id]):
            return set()

        sorted_tgs = sorted(list(required_trigrams), key=lambda t: len(self.line_postings.get((file_id, t), set())))
        first_lines = self.line_postings.get((file_id, sorted_tgs[0]), set())
        if not first_lines:
            return set()

        candidate_lines = set(first_lines)
        for tg in sorted_tgs[1:]:
            lines = self.line_postings.get((file_id, tg), set())
            candidate_lines.intersection_update(lines)
            if not candidate_lines:
                return set()

        return candidate_lines

    def get_pruning_ratio(self, required_trigrams: Set[str]) -> float:
        """Returns the percentage of files pruned by this trigram set (0.0 to 1.0)."""
        total = len(self.file_trigrams)
        if total == 0:
            return 0.0
        candidates = len(self.query_candidate_files(required_trigrams))
        return round((total - candidates) / total, 4)
