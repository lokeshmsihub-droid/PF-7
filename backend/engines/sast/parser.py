"""
Native Python AST Parser.
Parses Python source code into an enriched AST with parent links and position indexing.
"""
import ast
from pathlib import Path
from typing import Optional


class ASTParser:
    @staticmethod
    def parse_file(file_path: str) -> Optional[ast.AST]:
        """Parse source file into AST."""
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            return ASTParser.parse_code(content, filename=file_path)
        except Exception:
            return None

    @staticmethod
    def parse_code(code: str, filename: str = "<string>") -> Optional[ast.AST]:
        """Parse source code string and attach parent references."""
        try:
            tree = ast.parse(code, filename=filename)
            ASTParser._enrich_parents(tree)
            return tree
        except SyntaxError:
            return None

    @staticmethod
    def _enrich_parents(tree: ast.AST):
        """Annotate each AST node with a reference to its parent."""
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                child.parent = parent
