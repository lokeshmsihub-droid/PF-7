"""
Universal Multi-Language AST Parser.
Provides unified AST access for Python, JavaScript, and TypeScript with exact
source location preservation (start_line, start_col, end_line, end_col, offsets).
"""
import ast
import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

BRIDGE_SCRIPT = Path(__file__).resolve().parent / "js_parser_bridge.js"

class ParsedFileAST:
    def __init__(self, language: str, filename: str, content: str, root_tree: Any):
        self.language = language
        self.filename = filename
        self.content = content
        self.lines = content.splitlines()
        self.root_tree = root_tree

class UniversalParser:
    @classmethod
    def parse_file(cls, filepath: Union[str, Path]) -> Optional[ParsedFileAST]:
        p = Path(filepath)
        if not p.exists():
            return None
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return None

        ext = p.suffix.lower()
        if ext == ".py":
            return cls.parse_python(content, str(p))
        elif ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            return cls.parse_javascript(content, str(p))
        return None

    @classmethod
    def parse_python(cls, content: str, filename: str) -> Optional[ParsedFileAST]:
        try:
            tree = ast.parse(content, filename=filename)
            return ParsedFileAST(language="python", filename=filename, content=content, root_tree=tree)
        except Exception:
            return None

    @classmethod
    def parse_javascript(cls, content: str, filename: str) -> Optional[ParsedFileAST]:
        if BRIDGE_SCRIPT.exists():
            try:
                proc = subprocess.run(
                    ["node", str(BRIDGE_SCRIPT), filename],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                if proc.returncode == 0:
                    data = json.loads(proc.stdout)
                    if data.get("success"):
                        return ParsedFileAST(language="javascript", filename=filename, content=content, root_tree=data.get("ast"))
            except Exception:
                pass
        return None
