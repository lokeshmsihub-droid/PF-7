"""
JavaScript and TypeScript AST Adapter.
Native implementation of generic AST model for JS/TS.
Parses JavaScript / TypeScript source code into canonical AST expressions.
"""
import re
from typing import List, Optional
from ..models import CanonicalNode

# Tokenizer specification for JS/TS expressions
TOKEN_SPEC = [
    ("COMMENT_LINE", r"//[^\n]*"),
    ("COMMENT_BLOCK", r"/\*[\s\S]*?\*/"),
    ("STRING_SQUOTE", r"'(?:\\.|[^\\'])*'"),
    ("STRING_DQUOTE", r'"(?:\\.|[^\\\"])*"'),
    ("STRING_TEMPLATE", r"`(?:\\.|[^\\`])*`"),
    ("NUMBER", r"\b\d+(?:\.\d+)?\b"),
    ("ELLIPSIS", r"\.\.\."),
    ("ARROW", r"=>"),
    ("IDENT", r"\b[a-zA-Z_$][a-zA-Z0-9_$]*\b"),
    ("ASSIGN", r"="),
    ("DOT", r"\."),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("LBRACE", r"\{"),
    ("RBRACE", r"\}"),
    ("LBRACKET", r"\["),
    ("RBRACKET", r"\]"),
    ("COMMA", r","),
    ("SEMICOLON", r";"),
    ("OP", r"[+\-*/%&|^!~<>]=?|===|!=="),
    ("NEWLINE", r"\n"),
    ("SKIP", r"[ \t\r]+"),
    ("MISC", r"."),
]

TOKEN_REGEX = re.compile("|".join(f"(?P<{pair[0]}>{pair[1]})" for pair in TOKEN_SPEC))


class Token:
    def __init__(self, kind: str, value: str, line: int, col: int):
        self.kind = kind
        self.value = value
        self.line = line
        self.col = col

    def __repr__(self):
        return f"Token({self.kind}, {self.value!r}, L{self.line}:{self.col})"


class JavaScriptASTAdapter:
    """Lightweight, resilient JavaScript & TypeScript parser creating CanonicalNode trees."""

    @classmethod
    def parse_source(cls, source_code: str, filename: str = "<unknown>") -> Optional[CanonicalNode]:
        tokens = cls._tokenize(source_code)
        if not tokens:
            return CanonicalNode(kind="Module", text=filename)

        root = CanonicalNode(kind="Module", text=filename, start_line=1, start_col=1)
        idx = 0

        # Scan through tokens extracting Call and Assign statements
        while idx < len(tokens):
            tok = tokens[idx]
            if tok.kind in {"COMMENT_LINE", "COMMENT_BLOCK", "SEMICOLON", "NEWLINE"}:
                idx += 1
                continue

            # Look for function calls or assignments starting at tok
            expr_node, next_idx = cls._parse_expression(tokens, idx)
            if expr_node and next_idx > idx:
                root.add_child(expr_node)
                idx = next_idx
            else:
                idx += 1

        return root

    @classmethod
    def _tokenize(cls, code: str) -> List[Token]:
        tokens: List[Token] = []
        line_num = 1
        line_start = 0

        for mo in TOKEN_REGEX.finditer(code):
            kind = mo.lastgroup
            value = mo.group()
            col = mo.start() - line_start + 1

            if kind == "NEWLINE":
                line_num += 1
                line_start = mo.end()
                continue
            elif kind == "SKIP":
                continue
            elif kind in {"COMMENT_LINE", "COMMENT_BLOCK"}:
                newlines = value.count("\n")
                if newlines > 0:
                    line_num += newlines
                    line_start = mo.end() - len(value.rsplit("\n", 1)[-1])
                continue

            tokens.append(Token(kind, value, line_num, col))

        return tokens

    @classmethod
    def _parse_expression(cls, tokens: List[Token], start: int) -> tuple[Optional[CanonicalNode], int]:
        """Parses primary expressions, member chains, and calls."""
        if start >= len(tokens):
            return None, start

        tok = tokens[start]

        # 1. Identifier or String or Number
        node: Optional[CanonicalNode] = None
        idx = start

        if tok.kind == "IDENT":
            node = CanonicalNode(kind="Name", text=tok.value, start_line=tok.line, start_col=tok.col)
            idx += 1
        elif tok.kind in {"STRING_SQUOTE", "STRING_DQUOTE", "STRING_TEMPLATE"}:
            val = tok.value[1:-1]
            node = CanonicalNode(
                kind="Literal",
                text=tok.value,
                attributes={"value": val},
                start_line=tok.line,
                start_col=tok.col,
            )
            idx += 1
        elif tok.kind == "NUMBER":
            node = CanonicalNode(
                kind="Literal",
                text=tok.value,
                attributes={"value": float(tok.value) if "." in tok.value else int(tok.value)},
                start_line=tok.line,
                start_col=tok.col,
            )
            idx += 1
        else:
            return None, start

        # 2. Member chains (a.b.c) and Calls (foo(x, y))
        while idx < len(tokens):
            next_tok = tokens[idx]

            # Member access .attr
            if next_tok.kind == "DOT" and idx + 1 < len(tokens) and tokens[idx + 1].kind == "IDENT":
                attr_tok = tokens[idx + 1]
                member_node = CanonicalNode(
                    kind="Attribute",
                    text=attr_tok.value,
                    start_line=node.start_line,
                    start_col=node.start_col,
                    end_line=attr_tok.line,
                    end_col=attr_tok.col + len(attr_tok.value),
                )
                member_node.add_child(node)
                node = member_node
                idx += 2

            # Call expression foo(...)
            elif next_tok.kind == "LPAREN":
                call_node = CanonicalNode(
                    kind="Call",
                    start_line=node.start_line,
                    start_col=node.start_col,
                    end_line=next_tok.line,
                    end_col=next_tok.col,
                )
                call_node.add_child(node)
                idx += 1  # consume '('

                # Parse arguments
                args, idx = cls._parse_call_args(tokens, idx)
                for arg in args:
                    call_node.add_child(arg)

                node = call_node

            # Assignment x = y
            elif next_tok.kind == "ASSIGN" and idx + 1 < len(tokens):
                rhs_node, next_idx = cls._parse_expression(tokens, idx + 1)
                if rhs_node:
                    assign_node = CanonicalNode(
                        kind="Assign",
                        start_line=node.start_line,
                        start_col=node.start_col,
                        end_line=rhs_node.end_line,
                        end_col=rhs_node.end_col,
                    )
                    assign_node.add_child(node)
                    assign_node.add_child(rhs_node)
                    node = assign_node
                    idx = next_idx
                    break
                else:
                    break
            else:
                break

        return node, idx

    @classmethod
    def _parse_call_args(cls, tokens: List[Token], start: int) -> tuple[List[CanonicalNode], int]:
        args: List[CanonicalNode] = []
        idx = start
        paren_depth = 1

        while idx < len(tokens):
            tok = tokens[idx]
            if tok.kind == "RPAREN":
                paren_depth -= 1
                if paren_depth == 0:
                    idx += 1
                    break
            elif tok.kind == "LPAREN":
                paren_depth += 1

            # Simple argument extraction
            if tok.kind in {"IDENT", "STRING_SQUOTE", "STRING_DQUOTE", "STRING_TEMPLATE", "NUMBER"}:
                arg_node, next_idx = cls._parse_expression(tokens, idx)
                if arg_node:
                    args.append(arg_node)
                    idx = next_idx
                    continue
            idx += 1

        return args, idx
