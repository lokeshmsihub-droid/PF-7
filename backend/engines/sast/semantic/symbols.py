"""
Semantic Symbol Table and Scope Analysis (Semantic Dataflow Model).
Extracts variable definitions, function scopes, type annotations, and module imports.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from ..models import CanonicalNode


class SymbolKind(Enum):
    VARIABLE = "VARIABLE"
    PARAMETER = "PARAMETER"
    FUNCTION = "FUNCTION"
    CLASS = "CLASS"
    MODULE = "MODULE"
    IMPORT = "IMPORT"


@dataclass
class Symbol:
    name: str
    kind: SymbolKind
    line: int
    col: int
    scope_id: str
    type_annotation: Optional[str] = None
    is_source: bool = False
    source_description: str = ""
    assigned_values: List[str] = field(default_factory=list)


class Scope:
    def __init__(self, scope_id: str, name: str, parent: Optional["Scope"] = None):
        self.scope_id = scope_id
        self.name = name
        self.parent = parent
        self.symbols: Dict[str, Symbol] = {}
        self.children: List["Scope"] = []

    def define(self, symbol: Symbol):
        self.symbols[symbol.name] = symbol

    def lookup(self, name: str) -> Optional[Symbol]:
        if name in self.symbols:
            return self.symbols[name]
        if self.parent:
            return self.parent.lookup(name)
        return None


class SymbolTable:
    """Manages hierarchical scopes and symbol resolution across a module or file."""

    def __init__(self, file_path: str = ""):
        self.file_path = file_path
        self.global_scope = Scope(scope_id="global", name="<global>")
        self.current_scope = self.global_scope
        self.all_scopes: Dict[str, Scope] = {"global": self.global_scope}
        self.imports: Dict[str, str] = {}  # local_alias -> module_name
        self._scope_counter = 0

    def enter_scope(self, name: str) -> Scope:
        self._scope_counter += 1
        scope_id = f"scope_{self._scope_counter}_{name}"
        new_scope = Scope(scope_id=scope_id, name=name, parent=self.current_scope)
        self.current_scope.children.append(new_scope)
        self.all_scopes[scope_id] = new_scope
        self.current_scope = new_scope
        return new_scope

    def exit_scope(self):
        if self.current_scope.parent:
            self.current_scope = self.current_scope.parent

    def record_import(self, module_name: str, alias: Optional[str] = None):
        effective_name = alias or module_name
        self.imports[effective_name] = module_name

    def define_symbol(
        self,
        name: str,
        kind: SymbolKind,
        line: int,
        col: int,
        type_annotation: Optional[str] = None,
        is_source: bool = False,
        source_description: str = "",
    ) -> Symbol:
        sym = Symbol(
            name=name,
            kind=kind,
            line=line,
            col=col,
            scope_id=self.current_scope.scope_id,
            type_annotation=type_annotation,
            is_source=is_source,
            source_description=source_description,
        )
        self.current_scope.define(sym)
        return sym

    def resolve(self, name: str) -> Optional[Symbol]:
        return self.current_scope.lookup(name)
