"""
Core Domain Models for the Unified Native SAST Analysis Engine.
Unified SAST engine combining AST generic structural matching with interprocedural control flow, dataflow, and taint tracking.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass(frozen=True)
class SourcePosition:
    """Exact source coordinate in a file."""
    line: int
    column: int
    offset: int = 0


@dataclass(frozen=True)
class SourceRange:
    """Range between start and end source positions."""
    start: SourcePosition
    end: SourcePosition


@dataclass
class SourceSnippet:
    """Formatted multiline code snippet with line numbers and matched expression."""
    start_line: int
    end_line: int
    lines: List[str] = field(default_factory=list)
    highlighted_start_column: Optional[int] = None
    highlighted_end_column: Optional[int] = None
    matched_code: str = ""

    def render_cli(self) -> str:
        """Renders Native line-numbered source display: '12┆ return hashlib.md5(...)'."""
        out = []
        for idx, line_content in enumerate(self.lines):
            curr_lineno = self.start_line + idx
            out.append(f"{curr_lineno:>5}┆ {line_content}")
        return "\n".join(out)

    @classmethod
    def build_context_snippet(cls, lines: List[str], s_line: int, e_line: int) -> str:
        """
        Builds a comprehensive Native line-numbered source snippet capturing:
        - The enclosing function or block header (opening parse)
        - 5-6 lines of preceding code context
        - The exact issue line(s)
        - 5-6 lines of succeeding code context
        - The enclosing function or block end (closing parse)
        - If the entire function fits within ~22 lines, renders the complete function.
        """
        if not lines:
            return ""

        t_idx = max(0, min(s_line - 1, len(lines) - 1))
        e_idx = max(t_idx + 1, min(e_line, len(lines)))

        # Backward search for enclosing function / class / block header
        func_start = -1
        found_func = False
        for b_idx in range(t_idx, max(-1, t_idx - 30), -1):
            b_text = lines[b_idx].strip()
            if (
                b_text.startswith("function ")
                or b_text.startswith("async function ")
                or b_text.startswith("def ")
                or b_text.startswith("async def ")
                or b_text.startswith("class ")
                or b_text.startswith("try {")
                or b_text.startswith("try:")
                or "=> {" in b_text
                or b_text.endswith("=> {")
                or (b_text.endswith("{") and ("function" in b_text or "(" in b_text))
            ):
                func_start = b_idx
                found_func = True
                break

        if not found_func:
            for b_idx in range(t_idx, max(-1, t_idx - 25), -1):
                b_text = lines[b_idx].strip()
                if b_text.endswith("{") and not any(b_text.startswith(k) for k in ("if ", "for ", "while ", "switch ")):
                    func_start = b_idx
                    found_func = True
                    break

        func_end = -1
        if found_func:
            # Check for brace-based block closing
            depth = 0
            found_open = False
            for f_idx in range(func_start, len(lines)):
                l_text = lines[f_idx]
                o_cnt = l_text.count("{")
                c_cnt = l_text.count("}")
                if o_cnt > 0:
                    found_open = True
                depth += (o_cnt - c_cnt)
                if found_open and depth <= 0 and f_idx >= e_idx - 1:
                    func_end = f_idx + 1
                    break

            # Fallback for Python / indentation-based block
            if func_end == -1:
                base_indent = len(lines[func_start]) - len(lines[func_start].lstrip())
                func_end = len(lines)
                for f_idx in range(e_idx, len(lines)):
                    l_strip = lines[f_idx].strip()
                    if not l_strip or l_strip.startswith("#"):
                        continue
                    curr_indent = len(lines[f_idx]) - len(lines[f_idx].lstrip())
                    if curr_indent <= base_indent:
                        func_end = f_idx
                        break
        else:
            func_start = max(0, t_idx - 5)
            func_end = min(len(lines), e_idx + 5)

        snip_lines: List[str] = []
        if found_func and (func_end - func_start <= 22):
            # Enclosing function fits completely
            for idx in range(func_start, min(func_end, len(lines))):
                snip_lines.append(f"{idx + 1:>5}┆ {lines[idx]}")
        elif found_func:
            # Enclosing function is long: opening parse + 5-6 lines before + issue + 5-6 lines after + closing parse
            snip_lines.append(f"{func_start + 1:>5}┆ {lines[func_start]}")

            ctx_start = max(func_start + 1, t_idx - 5)
            if ctx_start > func_start + 1:
                snip_lines.append("     ┆ ...")
            for idx in range(ctx_start, t_idx):
                snip_lines.append(f"{idx + 1:>5}┆ {lines[idx]}")

            for idx in range(t_idx, e_idx):
                snip_lines.append(f"{idx + 1:>5}┆ {lines[idx]}")

            ctx_end = min(func_end - 1 if func_end > 0 else len(lines), e_idx + 5)
            for idx in range(e_idx, ctx_end):
                snip_lines.append(f"{idx + 1:>5}┆ {lines[idx]}")

            if func_end > 0 and func_end <= len(lines):
                if func_end - 1 > ctx_end:
                    snip_lines.append("     ┆ ...")
                snip_lines.append(f"{func_end:>5}┆ {lines[func_end - 1]}")
        else:
            for idx in range(func_start, min(func_end, len(lines))):
                snip_lines.append(f"{idx + 1:>5}┆ {lines[idx]}")

        return "\n".join(snip_lines)


@dataclass
class CanonicalNode:
    """
    Language-agnostic canonical AST node.
    Represents syntactic constructs (Call, Ident, Literal, Assign, Function, etc.)
    across Python, JavaScript, TypeScript, and rule patterns.
    """
    kind: str
    text: Optional[str] = None
    start_line: int = 1
    start_col: int = 1
    end_line: int = 1
    end_col: int = 1
    start_offset: int = 0
    end_offset: int = 0
    children: List["CanonicalNode"] = field(default_factory=list)
    attributes: Dict[str, Any] = field(default_factory=dict)
    parent: Optional["CanonicalNode"] = None

    def add_child(self, child: "CanonicalNode") -> "CanonicalNode":
        child.parent = self
        self.children.append(child)
        return child

    def get_attr(self, key: str, default: Any = None) -> Any:
        return self.attributes.get(key, default)

    @property
    def is_metavariable(self) -> bool:
        """Returns True if this node represents a AST metavariable (e.g. $X or $...ARGS)."""
        return bool(self.text and self.text.startswith("$") and len(self.text) > 1)

    @property
    def is_ellipsis(self) -> bool:
        """Returns True if this node is an ellipsis marker '...'."""
        return self.text == "..." or self.kind == "Ellipsis"

    def walk(self):
        """Pre-order traversal of the canonical AST tree."""
        yield self
        for child in self.children:
            yield from child.walk()

    def __repr__(self) -> str:
        txt = f", text={self.text!r}" if self.text else ""
        kids = f", children={len(self.children)}" if self.children else ""
        return f"CanonicalNode(kind={self.kind!r}{txt}{kids}, L{self.start_line}:{self.start_col}-L{self.end_line}:{self.end_col})"


@dataclass
class MatchRange:
    """Represents a code range matched by a pattern."""
    file_path: str
    start_line: int
    start_col: int
    end_line: int
    end_col: int
    start_offset: int = 0
    end_offset: int = 0

    def contains(self, other: "MatchRange") -> bool:
        """Range containment check (e.g. for pattern-inside)."""
        if self.file_path != other.file_path:
            return False
        if (self.start_line, self.start_col) > (other.start_line, other.start_col):
            return False
        if (self.end_line, self.end_col) < (other.end_line, other.end_col):
            return False
        return True


@dataclass
class MetavariableBinding:
    """Represents bound AST node or tokens for a AST metavariable like $X."""
    name: str
    node: Optional[CanonicalNode] = None
    text: str = ""
    start_line: int = 1
    start_col: int = 1
    end_line: int = 1
    end_col: int = 1


# --- Semantic Dataflow Domain Models ---

@dataclass
class Symbol:
    """Named program entity with type and scope (variable, function, class)."""
    name: str
    kind: str  # 'variable', 'function', 'parameter', 'import', 'attribute'
    scope_id: str
    file_path: str
    line: int
    col: int
    type_annotation: Optional[str] = None
    is_exported: bool = False


@dataclass
class CFGBlock:
    """Basic block in a Control Flow Graph."""
    id: int
    statements: List[CanonicalNode] = field(default_factory=list)
    successors: List[int] = field(default_factory=list)
    predecessors: List[int] = field(default_factory=list)


@dataclass
class ControlFlowGraph:
    """Intraprocedural Control Flow Graph for a function or scope."""
    scope_id: str
    blocks: Dict[int, CFGBlock] = field(default_factory=dict)
    entry_block_id: int = 0
    exit_block_id: int = 0


@dataclass
class CallNode:
    """Node in the interprocedural Call Graph."""
    caller_scope: str
    callee_name: str
    file_path: str
    line: int
    col: int
    call_expr: Optional[CanonicalNode] = None


@dataclass
class TraceNode:
    """Step in a taint dataflow path."""
    step: int
    file_path: str
    line: int
    col: int
    symbol: str
    node_type: str  # 'source', 'propagator', 'sanitizer', 'sink'
    description: str = ""
    snippet: str = ""


@dataclass
class DataflowTrace:
    """Full dataflow propagation trail from source to sink."""
    source: TraceNode
    propagation_steps: List[TraceNode] = field(default_factory=list)
    sanitizer_steps: List[TraceNode] = field(default_factory=list)
    sink: Optional[TraceNode] = None
    steps: List[TraceNode] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source.__dict__,
            "propagation": [p.__dict__ for p in self.propagation_steps],
            "sanitizers": [s.__dict__ for s in self.sanitizer_steps],
            "sink": self.sink.__dict__ if self.sink else None,
            "steps": [s.__dict__ for s in (self.steps or self.propagation_steps)],
        }


@dataclass
class PatternMatch:
    """Raw match produced by Structural, Semantic, or Hybrid analyzer."""
    rule_id: str
    range: MatchRange
    analyzer: str = "structural"  # 'structural', 'semantic', 'hybrid'
    metavariables: Dict[str, MetavariableBinding] = field(default_factory=dict)
    matched_node: Optional[CanonicalNode] = None
    snippet: str = ""
    matched_code: str = ""
    source_snippet: str = ""
    context_before: List[str] = field(default_factory=list)
    context_after: List[str] = field(default_factory=list)
    trace: Optional[DataflowTrace] = None
    severity: str = "MEDIUM"
    confidence: str = "HIGH"
    category: str = ""
    cwe: str = ""
    owasp: str = ""
    message: str = ""
    fix: Optional[str] = None
