"""
Python AST to Canonical AST Adapter.
Native implementation of generic AST conversion for Python.
"""
import ast
from typing import Optional
from ..models import CanonicalNode


class PythonASTAdapter:
    """Converts standard Python ast.AST trees into CanonicalNode structures."""

    @classmethod
    def parse_source(cls, source_code: str, filename: str = "<unknown>") -> Optional[CanonicalNode]:
        """Parses Python source code and returns the root CanonicalNode."""
        try:
            py_ast = ast.parse(source_code, filename=filename)
            return cls.convert(py_ast)
        except Exception:
            return None

    @classmethod
    def convert(cls, node: ast.AST) -> Optional[CanonicalNode]:
        """Recursively converts an ast.AST node to a CanonicalNode."""
        if node is None:
            return None

        start_line = getattr(node, "lineno", 1)
        start_col = getattr(node, "col_offset", 0) + 1
        end_line = getattr(node, "end_lineno", start_line)
        end_col = getattr(node, "end_col_offset", start_col) + 1

        common_kwargs = {
            "start_line": start_line,
            "start_col": start_col,
            "end_line": end_line,
            "end_col": end_col,
        }

        if isinstance(node, ast.Module):
            c_node = CanonicalNode(kind="Module", **common_kwargs)
            for stmt in node.body:
                child = cls.convert(stmt)
                if child:
                    c_node.add_child(child)
            return c_node

        if isinstance(node, ast.Expr):
            c_node = CanonicalNode(kind="ExprStmt", **common_kwargs)
            child = cls.convert(node.value)
            if child:
                c_node.add_child(child)
            return c_node

        if isinstance(node, ast.Call):
            c_node = CanonicalNode(kind="Call", **common_kwargs)
            func_node = cls.convert(node.func)
            if func_node:
                c_node.add_child(func_node)
            for arg in node.args:
                arg_c = cls.convert(arg)
                if arg_c:
                    c_node.add_child(arg_c)
            for kw in node.keywords:
                kw_val = cls.convert(kw.value)
                if kw_val:
                    kw_node = CanonicalNode(
                        kind="KeywordArg",
                        text=kw.arg,
                        start_line=start_line,
                        start_col=start_col,
                        end_line=end_line,
                        end_col=end_col,
                    )
                    kw_node.add_child(kw_val)
                    c_node.add_child(kw_node)
            return c_node

        if isinstance(node, ast.Name):
            return CanonicalNode(kind="Name", text=node.id, **common_kwargs)

        if isinstance(node, ast.Attribute):
            c_node = CanonicalNode(kind="Attribute", text=node.attr, **common_kwargs)
            val_c = cls.convert(node.value)
            if val_c:
                c_node.add_child(val_c)
            return c_node

        if isinstance(node, ast.Constant):
            return CanonicalNode(
                kind="Literal",
                text=repr(node.value),
                attributes={"value": node.value},
                **common_kwargs,
            )

        # Legacy Python 3.7 ast.Str / Num
        if hasattr(ast, "Str") and isinstance(node, ast.Str):
            return CanonicalNode(kind="Literal", text=repr(node.s), attributes={"value": node.s}, **common_kwargs)
        if hasattr(ast, "Num") and isinstance(node, ast.Num):
            return CanonicalNode(kind="Literal", text=repr(node.n), attributes={"value": node.n}, **common_kwargs)

        if isinstance(node, ast.Assign):
            c_node = CanonicalNode(kind="Assign", **common_kwargs)
            for target in node.targets:
                t_c = cls.convert(target)
                if t_c:
                    c_node.add_child(t_c)
            val_c = cls.convert(node.value)
            if val_c:
                c_node.add_child(val_c)
            return c_node

        if isinstance(node, ast.BinOp):
            op_name = type(node.op).__name__
            c_node = CanonicalNode(kind="BinaryOp", text=op_name, **common_kwargs)
            left_c = cls.convert(node.left)
            right_c = cls.convert(node.right)
            if left_c:
                c_node.add_child(left_c)
            if right_c:
                c_node.add_child(right_c)
            return c_node

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            c_node = CanonicalNode(kind="FunctionDef", text=node.name, **common_kwargs)
            for stmt in node.body:
                child = cls.convert(stmt)
                if child:
                    c_node.add_child(child)
            return c_node

        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [alias.name for alias in node.names]
            mod = getattr(node, "module", "") or ""
            return CanonicalNode(
                kind="Import",
                text=f"{mod}.{','.join(names)}" if mod else ",".join(names),
                attributes={"module": mod, "names": names},
                **common_kwargs,
            )

        if isinstance(node, ast.Subscript):
            c_node = CanonicalNode(kind="Index", **common_kwargs)
            val_c = cls.convert(node.value)
            slice_c = cls.convert(node.slice)
            if val_c:
                c_node.add_child(val_c)
            if slice_c:
                c_node.add_child(slice_c)
            return c_node

        # Fallback generic node for statements and expressions
        generic = CanonicalNode(kind=type(node).__name__, **common_kwargs)
        for _, value in ast.iter_fields(node):
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, ast.AST):
                        ch = cls.convert(item)
                        if ch:
                            generic.add_child(ch)
            elif isinstance(value, ast.AST):
                ch = cls.convert(value)
                if ch:
                    generic.add_child(ch)
        return generic
