"""
Control Flow Graph (CFG) Analysis (Semantic Dataflow Model).
Builds basic blocks, branch conditions, sequential transitions, and reachability.
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from ..models import CanonicalNode


@dataclass
class CFGBlock:
    block_id: int
    statements: List[CanonicalNode] = field(default_factory=list)
    predecessors: List[int] = field(default_factory=list)
    successors: List[int] = field(default_factory=list)
    condition: Optional[str] = None
    is_entry: bool = False
    is_exit: bool = False

    def add_statement(self, node: CanonicalNode):
        self.statements.append(node)


class ControlFlowGraph:
    """Directed graph of basic blocks representing execution flow through a function or file."""

    def __init__(self, name: str = "<module>"):
        self.name = name
        self.blocks: Dict[int, CFGBlock] = {}
        self.entry_block_id: int = 0
        self.exit_block_ids: Set[int] = set()
        self._block_counter = 0

    def new_block(self, is_entry: bool = False, is_exit: bool = False) -> CFGBlock:
        b_id = self._block_counter
        self._block_counter += 1
        block = CFGBlock(block_id=b_id, is_entry=is_entry, is_exit=is_exit)
        self.blocks[b_id] = block
        if is_entry:
            self.entry_block_id = b_id
        if is_exit:
            self.exit_block_ids.add(b_id)
        return block

    def add_edge(self, from_id: int, to_id: int):
        if from_id in self.blocks and to_id in self.blocks:
            if to_id not in self.blocks[from_id].successors:
                self.blocks[from_id].successors.append(to_id)
            if from_id not in self.blocks[to_id].predecessors:
                self.blocks[to_id].predecessors.append(from_id)

    @classmethod
    def build_from_ast(cls, root: CanonicalNode, name: str = "<module>") -> "ControlFlowGraph":
        """Constructs basic blocks from CanonicalNode sequence."""
        cfg = cls(name=name)
        entry = cfg.new_block(is_entry=True)
        current_block = entry

        for child in root.children:
            if child.kind in {"FunctionDef", "AsyncFunctionDef"}:
                # Function definitions can also have their own sub-CFG
                continue

            if child.kind == "If":
                # Branch block
                current_block.add_statement(child)
                then_block = cfg.new_block()
                else_block = cfg.new_block()
                join_block = cfg.new_block()

                cfg.add_edge(current_block.block_id, then_block.block_id)
                cfg.add_edge(current_block.block_id, else_block.block_id)

                for sub in child.children:
                    then_block.add_statement(sub)

                cfg.add_edge(then_block.block_id, join_block.block_id)
                cfg.add_edge(else_block.block_id, join_block.block_id)
                current_block = join_block

            elif child.kind == "Return":
                current_block.add_statement(child)
                exit_block = cfg.new_block(is_exit=True)
                cfg.add_edge(current_block.block_id, exit_block.block_id)
                current_block = cfg.new_block()

            else:
                current_block.add_statement(child)

        return cfg
