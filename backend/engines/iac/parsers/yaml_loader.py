"""
Lightweight, Dependency-Free YAML/JSON Loader for IaC Manifests.
Provides safe multi-document YAML parsing without requiring external PyYAML.
Falls back to PyYAML if available.
"""
import json
import re
from typing import Any, Dict, Iterator, List, Optional


class MiniYAMLParser:
    """Zero-dependency fallback YAML parser for Kubernetes and CloudFormation manifests."""

    KEY_VAL_RE = re.compile(r"^(\s*)([a-zA-Z0-9_\-\.]+)\s*:\s*(.*)$")
    LIST_ITEM_RE = re.compile(r"^(\s*)-\s*(.*)$")

    @classmethod
    def safe_load_all(cls, content: str) -> List[Any]:
        """Splits on '---' and parses each document."""
        # Try PyYAML if installed
        try:
            import yaml
            return list(yaml.safe_load_all(content))
        except ImportError:
            pass

        documents: List[Any] = []
        doc_chunks = re.split(r"^---\s*$", content, flags=re.MULTILINE)
        for chunk in doc_chunks:
            c = chunk.strip()
            if not c:
                continue
            parsed = cls.safe_load(c)
            if parsed is not None:
                documents.append(parsed)
        return documents

    @classmethod
    def safe_load(cls, content: str) -> Optional[Dict[str, Any]]:
        # Try PyYAML if installed
        try:
            import yaml
            return yaml.safe_load(content)
        except ImportError:
            pass

        # Try JSON first
        clean = content.strip()
        if clean.startswith("{") and clean.endswith("}"):
            try:
                return json.loads(clean)
            except Exception:
                pass

        lines = content.splitlines()
        root: Dict[str, Any] = {}
        stack: List[Tuple_Indent] = [( -1, root )]

        for line in lines:
            # Strip comments
            stripped = line.split("#")[0].rstrip()
            if not stripped.strip():
                continue

            indent = len(stripped) - len(stripped.lstrip())
            clean_line = stripped.strip()

            # Handle key: value
            m = cls.KEY_VAL_RE.match(stripped)
            if m:
                key = m.group(2).strip()
                val_raw = m.group(3).strip()

                # Pop stack to parent indent
                while len(stack) > 1 and stack[-1][0] >= indent:
                    stack.pop()

                parent = stack[-1][1]

                if not val_raw:
                    # Nested object or list
                    new_obj: Dict[str, Any] = {}
                    if isinstance(parent, dict):
                        parent[key] = new_obj
                        stack.append((indent, new_obj))
                else:
                    val = cls._parse_scalar(val_raw)
                    if isinstance(parent, dict):
                        parent[key] = val
                continue

            # Handle list item: - value or - key: val
            lm = cls.LIST_ITEM_RE.match(stripped)
            if lm:
                item_content = lm.group(2).strip()
                while len(stack) > 1 and stack[-1][0] >= indent:
                    stack.pop()
                parent = stack[-1][1]

                # Check if item is key: val
                if ":" in item_content:
                    sub_k, sub_v = item_content.split(":", 1)
                    sub_obj = {sub_k.strip(): cls._parse_scalar(sub_v.strip())}
                    if isinstance(parent, list):
                        parent.append(sub_obj)
                    elif isinstance(parent, dict):
                        # Find or create list
                        pass
                else:
                    val = cls._parse_scalar(item_content)
                    if isinstance(parent, list):
                        parent.append(val)

        return root

    @staticmethod
    def _parse_scalar(val_raw: str) -> Any:
        low = val_raw.lower()
        if low in {"true", "yes"}:
            return True
        elif low in {"false", "no"}:
            return False
        elif low in {"null", "none", "~"}:
            return None
        elif val_raw.isdigit():
            return int(val_raw)
        try:
            return float(val_raw)
        except ValueError:
            pass

        # String unquoting
        if (val_raw.startswith('"') and val_raw.endswith('"')) or (val_raw.startswith("'") and val_raw.endswith("'")):
            return val_raw[1:-1]
        return val_raw


Tuple_Indent = Any
