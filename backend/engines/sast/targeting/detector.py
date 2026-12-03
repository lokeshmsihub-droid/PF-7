"""
Language Detector for Native SAST Analysis.
Native implementation of Guess_lang.ml.
Identifies programming languages from file extensions, shebangs, and content heuristics.
"""
import re
from pathlib import Path
from typing import Dict, List, Optional, Set

LANGUAGE_EXTENSIONS: Dict[str, Set[str]] = {
    "python": {".py", ".pyi", ".pyw"},
    "javascript": {".js", ".mjs", ".cjs", ".jsx"},
    "typescript": {".ts", ".tsx", ".mts", ".cts"},
    "java": {".java"},
    "go": {".go"},
    "ruby": {".rb"},
    "php": {".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".php8", ".inc", ".ini", ".conf"},
    "c": {".c", ".h"},
    "cpp": {".cpp", ".cc", ".cxx", ".hpp"},
    "csharp": {".cs"},
    "rust": {".rs"},
    "html": {".html", ".htm"},
}

SHEBANG_PATTERNS: List[tuple[re.Pattern, str]] = [
    (re.compile(r"^#!\s*(?:/usr/bin/env\s+)?(?:python[23]?|pypy[23]?)"), "python"),
    (re.compile(r"^#!\s*(?:/usr/bin/env\s+)?(?:node|nodejs)"), "javascript"),
    (re.compile(r"^#!\s*(?:/usr/bin/env\s+)?(?:ruby)"), "ruby"),
    (re.compile(r"^#!\s*(?:/usr/bin/env\s+)?(?:bash|sh|zsh)"), "bash"),
]


class LanguageDetector:
    """Classifies target source files into standard programming languages."""

    @classmethod
    def detect(cls, file_path: str, content: Optional[str] = None) -> Optional[str]:
        """Returns normalized language name (e.g. 'python', 'javascript', 'typescript') or None."""
        path = Path(file_path)
        ext = path.suffix.lower()

        # 1. Match by extension
        for lang, exts in LANGUAGE_EXTENSIONS.items():
            if ext in exts:
                return lang

        # 2. Match by Shebang if content available or file readable
        if content is None:
            try:
                if path.exists() and path.is_file():
                    with open(path, "r", encoding="utf-8", errors="ignore") as f:
                        first_line = f.readline()
                        for pattern, lang in SHEBANG_PATTERNS:
                            if pattern.match(first_line):
                                return lang
            except Exception:
                pass
        elif content:
            first_line = content.split("\n", 1)[0]
            for pattern, lang in SHEBANG_PATTERNS:
                if pattern.match(first_line):
                    return lang

        return None

    @classmethod
    def is_supported(cls, language: str) -> bool:
        """Returns True if the language is currently supported by the native SAST parser."""
        return language.lower() in {"python", "javascript", "typescript", "php"}
