"""
Native SAST Taint Flow Analysis Engine for Python / FastAPI / Flask.
Models untrusted input sources, propagation steps, sanitizer barriers, and security sinks.
"""
import ast
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

SAFE_TYPE_ANNOTATIONS = {"int", "float", "bool", "UUID", "int | None", "Optional[int]"}


@dataclass
class TaintHit:
    cwe: str
    rule_id: str
    title: str
    description: str
    severity: str
    sink_call: str
    lineno: int
    col_offset: int
    end_lineno: int
    end_col_offset: int
    tainted_var: str
    taint_path: List[str] = field(default_factory=list)


class PythonTaintTracker(ast.NodeVisitor):
    def __init__(self, filename: str = "<unknown>"):
        self.filename = filename
        self.hits: List[TaintHit] = []
        # Map of tainted variable names to their explanation path
        self.tainted_vars: Dict[str, List[str]] = {}

    def analyze(self, tree: ast.AST) -> List[TaintHit]:
        self.hits.clear()
        self.visit(tree)
        # Deduplicate hits by (lineno, col_offset, sink_call, rule_id)
        seen = set()
        deduped = []
        for h in self.hits:
            key = (h.lineno, h.col_offset, h.sink_call, h.rule_id)
            if key not in seen:
                seen.add(key)
                deduped.append(h)
        self.hits = deduped
        return self.hits

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._analyze_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._analyze_function(node)

    def _is_route_decorator(self, dec: ast.AST) -> bool:
        """Check if decorator represents a web route (@app.get, @router.post, @app.route)."""
        if isinstance(dec, ast.Call):
            func = dec.func
        else:
            func = dec

        if isinstance(func, ast.Attribute):
            if func.attr in {"get", "post", "put", "delete", "patch", "route", "api_route"}:
                return True
        elif isinstance(func, ast.Name):
            if func.id in {"route", "get", "post"}:
                return True
        return False

    def _analyze_function(self, node: Any):
        # Save outer context
        prev_tainted = dict(self.tainted_vars)
        self.tainted_vars = {}

        # 1. Check if this is a web endpoint
        is_endpoint = any(self._is_route_decorator(dec) for dec in node.decorator_list)

        # 2. If endpoint, mark untrusted parameters as sources
        if is_endpoint:
            for arg in node.args.args:
                arg_name = arg.arg
                if arg_name in {"self", "cls", "request", "db", "session"}:
                    continue
                
                # Check type annotation
                ann_str = ""
                if arg.annotation:
                    if isinstance(arg.annotation, ast.Name):
                        ann_str = arg.annotation.id
                    elif isinstance(arg.annotation, ast.Constant):
                        ann_str = str(arg.annotation.value)

                if ann_str not in SAFE_TYPE_ANNOTATIONS:
                    self.tainted_vars[arg_name] = [
                        f"Untrusted route parameter '{arg_name}' at line {node.lineno}"
                    ]

        # 3. Walk statements inside the function body
        for stmt in node.body:
            self._analyze_statement(stmt)

        # Restore outer context
        self.tainted_vars = prev_tainted

    def _analyze_statement(self, stmt: ast.AST):
        if isinstance(stmt, ast.Assign):
            # Assignment: var = expr
            expr_tainted, path = self._is_tainted_expr(stmt.value)
            if expr_tainted:
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        new_path = list(path) + [f"Assigned to '{target.id}' at line {stmt.lineno}"]
                        self.tainted_vars[target.id] = new_path
            else:
                # If reassigned to clean value, untaint
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id in self.tainted_vars:
                        # Only untaint if not tainted
                        self.tainted_vars.pop(target.id, None)

        elif isinstance(stmt, (ast.Expr, ast.Return, ast.With)):
            # Check for sinks in expressions or statements
            self._check_sinks_in_node(stmt)

        # Recurse into nested blocks (e.g. if, for, while, with)
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.stmt):
                self._analyze_statement(child)

    def _is_tainted_expr(self, expr: ast.AST) -> Tuple[bool, List[str]]:
        """Determine if an expression contains untrusted tainted data."""
        if expr is None:
            return False, []

        # Sanitizer checks
        if isinstance(expr, ast.Call):
            func_name = self._get_call_name(expr)
            if func_name in {"int", "float", "bool", "uuid.UUID", "UUID", "shlex.quote", "html.escape"}:
                return False, []

        # Identifier lookup
        if isinstance(expr, ast.Name):
            if expr.id in self.tainted_vars:
                return True, self.tainted_vars[expr.id]

        # Binary operation: str + tainted or "%s" % tainted
        elif isinstance(expr, ast.BinOp):
            left_t, left_p = self._is_tainted_expr(expr.left)
            if left_t:
                return True, left_p + [f"Concatenation at line {expr.lineno}"]
            right_t, right_p = self._is_tainted_expr(expr.right)
            if right_t:
                return True, right_p + [f"Formatting/Concatenation at line {expr.lineno}"]

        # Formatted string: f"SELECT ... {var} ..."
        elif isinstance(expr, ast.JoinedStr):
            for val in expr.values:
                if isinstance(val, ast.FormattedValue):
                    t, p = self._is_tainted_expr(val.value)
                    if t:
                        return True, p + [f"f-string interpolation at line {expr.lineno}"]

        # String .format(...) call
        elif isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
                for arg in expr.args:
                    t, p = self._is_tainted_expr(arg)
                    if t:
                        return True, p + [f".format() interpolation at line {expr.lineno}"]

        return False, []

    def _check_sinks_in_node(self, node: ast.AST):
        """Walk node and check if any function calls are dangerous sinks."""
        for subnode in ast.walk(node):
            if isinstance(subnode, ast.Call):
                call_name = self._get_call_name(subnode)
                if not call_name:
                    continue

                # 1. SQL Injection Sinks
                if any(call_name.endswith(s) for s in ["execute", "executemany", "raw", "extra", "RawSQL"]):
                    if subnode.args:
                        sql_arg = subnode.args[0]
                        tainted, path = self._is_tainted_expr(sql_arg)
                        if tainted:
                            self.hits.append(TaintHit(
                                cwe="CWE-089",
                                rule_id="FASTAPI-SQL-INJECTION",
                                title="SQL Injection via Untrusted Query Construction",
                                description=f"Untrusted input flows into SQL execution sink '{call_name}'.",
                                severity="CRITICAL",
                                sink_call=call_name,
                                lineno=subnode.lineno,
                                col_offset=subnode.col_offset,
                                end_lineno=getattr(subnode, "end_lineno", subnode.lineno),
                                end_col_offset=getattr(subnode, "end_col_offset", subnode.col_offset + 10),
                                tainted_var=path[-1] if path else "unknown",
                                taint_path=path,
                            ))

                # 2. Command Injection Sinks
                elif any(call_name.endswith(s) for s in ["system", "popen", "subprocess.run", "subprocess.Popen", "subprocess.call"]):
                    if subnode.args:
                        cmd_arg = subnode.args[0]
                        tainted, path = self._is_tainted_expr(cmd_arg)
                        if tainted:
                            self.hits.append(TaintHit(
                                cwe="CWE-078",
                                rule_id="FASTAPI-COMMAND-INJECTION",
                                title="Command Injection via Untrusted Subprocess Execution",
                                description=f"Untrusted input flows into command execution sink '{call_name}'.",
                                severity="CRITICAL",
                                sink_call=call_name,
                                lineno=subnode.lineno,
                                col_offset=subnode.col_offset,
                                end_lineno=getattr(subnode, "end_lineno", subnode.lineno),
                                end_col_offset=getattr(subnode, "end_col_offset", subnode.col_offset + 10),
                                tainted_var=path[-1] if path else "unknown",
                                taint_path=path,
                            ))

                # 3. Code Injection (eval, exec)
                elif call_name in {"eval", "exec"}:
                    if subnode.args:
                        code_arg = subnode.args[0]
                        tainted, path = self._is_tainted_expr(code_arg)
                        if tainted:
                            self.hits.append(TaintHit(
                                cwe="CWE-094",
                                rule_id="FASTAPI-CODE-INJECTION",
                                title="Code Injection via eval/exec",
                                description="Untrusted input is dynamically evaluated as Python code.",
                                severity="CRITICAL",
                                sink_call=call_name,
                                lineno=subnode.lineno,
                                col_offset=subnode.col_offset,
                                end_lineno=getattr(subnode, "end_lineno", subnode.lineno),
                                end_col_offset=getattr(subnode, "end_col_offset", subnode.col_offset + 10),
                                tainted_var=path[-1] if path else "unknown",
                                taint_path=path,
                            ))

                # 4. SSRF Sinks (requests.get, httpx.get)
                elif any(call_name.endswith(s) for s in ["requests.get", "requests.post", "httpx.get", "httpx.post", "urllib.request.urlopen"]):
                    if subnode.args:
                        url_arg = subnode.args[0]
                        tainted, path = self._is_tainted_expr(url_arg)
                        if tainted:
                            self.hits.append(TaintHit(
                                cwe="CWE-918",
                                rule_id="FASTAPI-SSRF",
                                title="Server-Side Request Forgery (SSRF)",
                                description=f"Untrusted input is used as URL destination for outbound HTTP request in '{call_name}'.",
                                severity="HIGH",
                                sink_call=call_name,
                                lineno=subnode.lineno,
                                col_offset=subnode.col_offset,
                                end_lineno=getattr(subnode, "end_lineno", subnode.lineno),
                                end_col_offset=getattr(subnode, "end_col_offset", subnode.col_offset + 10),
                                tainted_var=path[-1] if path else "unknown",
                                taint_path=path,
                            ))

    def _get_call_name(self, call_node: ast.Call) -> str:
        """Resolve function call name string (e.g., cursor.execute or os.system)."""
        func = call_node.func
        if isinstance(func, ast.Name):
            return func.id
        elif isinstance(func, ast.Attribute):
            val_name = ""
            if isinstance(func.value, ast.Name):
                val_name = func.value.id
            elif isinstance(func.value, ast.Attribute):
                val_name = f"{getattr(func.value.value, 'id', '')}.{func.value.attr}"
            return f"{val_name}.{func.attr}" if val_name else func.attr
        return ""
