"""
Pattern Parser for Structural Rule Patterns.
Native implementation of Parse_pattern.ml.
Parses rule pattern expressions into CanonicalNode trees with metavariables and ellipsis.
"""
import re
from typing import List, Optional
from ..models import CanonicalNode

PATTERN_TOKEN_SPEC = [
    ("STRING", r"'(?:\\.|[^\\'])*'|\"(?:\\.|[^\\\"])*\""),
    ("ELLIPSIS_MVAR", r"\$\.\.\.[a-zA-Z0-9_]+"),
    ("ELLIPSIS", r"\.\.\."),
    ("MVAR", r"\$[a-zA-Z0-9_]+"),
    ("NUMBER", r"\b\d+(?:\.\d+)?\b"),
    ("IDENT", r"\b[a-zA-Z_][a-zA-Z0-9_]*\b"),
    ("ASSIGN", r"="),
    ("DOT", r"\."),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("COMMA", r","),
    ("SKIP", r"[ \t\r\n]+"),
    ("MISC", r"."),
]

PATTERN_TOKEN_REGEX = re.compile("|".join(f"(?P<{pair[0]}>{pair[1]})" for pair in PATTERN_TOKEN_SPEC))


class PatternToken:
    def __init__(self, kind: str, value: str):
        self.kind = kind
        self.value = value

    def __repr__(self):
        return f"PToken({self.kind}, {self.value!r})"


class PatternParser:
    """Parses Structural pattern expressions like `eval($X)` or `subprocess.Popen($CMD, ...)`."""

    @classmethod
    def parse(cls, pattern_str: str) -> Optional[CanonicalNode]:
        tokens = cls._tokenize(pattern_str)
        if not tokens:
            return None

        node, idx = cls._parse_expr(tokens, 0)
        return node

    @classmethod
    def _tokenize(cls, pattern_str: str) -> List[PatternToken]:
        tokens: List[PatternToken] = []
        for mo in PATTERN_TOKEN_REGEX.finditer(pattern_str):
            kind = mo.lastgroup
            value = mo.group()
            if kind == "SKIP":
                continue
            tokens.append(PatternToken(kind, value))
        return tokens

    @classmethod
    def _parse_expr(cls, tokens: List[PatternToken], start: int) -> tuple[Optional[CanonicalNode], int]:
        if start >= len(tokens):
            return None, start

        tok = tokens[start]
        idx = start
        node: Optional[CanonicalNode] = None

        if tok.kind == "ELLIPSIS":
            return CanonicalNode(kind="Ellipsis", text="..."), start + 1
        elif tok.kind == "ELLIPSIS_MVAR":
            return CanonicalNode(kind="Metavariable", text=tok.value, attributes={"is_ellipsis": True}), start + 1
        elif tok.kind == "MVAR":
            node = CanonicalNode(kind="Metavariable", text=tok.value)
            idx += 1
        elif tok.kind == "IDENT":
            if tok.value in {"True", "False", "None", "true", "false", "null"}:
                val_map = {"True": True, "true": True, "False": False, "false": False, "None": None, "null": None}
                node = CanonicalNode(kind="Literal", text=tok.value, attributes={"value": val_map[tok.value]})
            else:
                node = CanonicalNode(kind="Name", text=tok.value)
            idx += 1
        elif tok.kind == "STRING":
            val = tok.value[1:-1]
            node = CanonicalNode(kind="Literal", text=tok.value, attributes={"value": val})
            idx += 1
        elif tok.kind == "NUMBER":
            val = float(tok.value) if "." in tok.value else int(tok.value)
            node = CanonicalNode(kind="Literal", text=tok.value, attributes={"value": val})
            idx += 1
        else:
            return None, start

        # Process member accesses and calls
        while idx < len(tokens):
            next_tok = tokens[idx]

            if next_tok.kind == "DOT" and idx + 1 < len(tokens):
                attr_tok = tokens[idx + 1]
                if attr_tok.kind in {"IDENT", "MVAR"}:
                    attr_node = CanonicalNode(kind="Attribute", text=attr_tok.value)
                    attr_node.add_child(node)
                    node = attr_node
                    idx += 2
                    continue
                break

            elif next_tok.kind == "LPAREN":
                call_node = CanonicalNode(kind="Call")
                call_node.add_child(node)
                idx += 1

                args, next_idx = cls._parse_args(tokens, idx)
                for arg in args:
                    call_node.add_child(arg)
                node = call_node
                idx = next_idx
                continue

            elif next_tok.kind == "ASSIGN" and idx + 1 < len(tokens):
                rhs, next_idx = cls._parse_expr(tokens, idx + 1)
                if rhs:
                    assign_node = CanonicalNode(kind="Assign")
                    assign_node.add_child(node)
                    assign_node.add_child(rhs)
                    node = assign_node
                    idx = next_idx
                    break
                break
            else:
                break

        return node, idx

    @classmethod
    def _parse_args(cls, tokens: List[PatternToken], start: int) -> tuple[List[CanonicalNode], int]:
        args: List[CanonicalNode] = []
        idx = start

        while idx < len(tokens):
            tok = tokens[idx]
            if tok.kind == "RPAREN":
                idx += 1
                break
            if tok.kind == "COMMA":
                idx += 1
                continue

            # Check for keyword arg (arg=val)
            if tok.kind == "IDENT" and idx + 1 < len(tokens) and tokens[idx + 1].kind == "ASSIGN":
                kw_name = tok.value
                val_node, next_idx = cls._parse_expr(tokens, idx + 2)
                if val_node:
                    kw_node = CanonicalNode(kind="KeywordArg", text=kw_name)
                    kw_node.add_child(val_node)
                    args.append(kw_node)
                    idx = next_idx
                    continue

            arg_node, next_idx = cls._parse_expr(tokens, idx)
            if arg_node:
                args.append(arg_node)
                idx = next_idx
            else:
                idx += 1

        return args, idx
