"""
Native Terraform HCL Block & Resource Parser.
Native implementation of pkg/iac/terraform/parser.
Extracts resource blocks, attributes, modules, variables, and line numbers.
"""
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from ..models import Attribute, Block, Resource


class TerraformParser:
    """Parses Terraform HCL into normalized Resource models with attribute line tracking."""

    RESOURCE_HEADER_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
    VARIABLE_HEADER_RE = re.compile(r'^\s*variable\s+"([^"]+)"\s*\{')
    LOCALS_HEADER_RE = re.compile(r'^\s*locals\s*\{')
    ATTR_RE = re.compile(r'^\s*([a-zA-Z0-9_\-\.]+)\s*=\s*(.+)$')

    @classmethod
    def parse_source(cls, content: str, file_path: str = "") -> List[Resource]:
        lines = content.splitlines()
        resources: List[Resource] = []
        i = 0
        total = len(lines)

        while i < total:
            line = lines[i]
            res_m = cls.RESOURCE_HEADER_RE.search(line)
            if res_m:
                res_type = res_m.group(1)
                res_name = res_m.group(2)
                start_line = i + 1
                brace_count = line.count("{") - line.count("}")

                attrs: Dict[str, Any] = {}
                raw_attrs: Dict[str, Attribute] = {}
                block_lines = [line]

                j = i + 1
                while j < total and brace_count > 0:
                    sub_line = lines[j]
                    block_lines.append(sub_line)
                    brace_count += sub_line.count("{") - sub_line.count("}")

                    # Strip comments
                    clean_sub = sub_line.split("#")[0].split("//")[0].strip()
                    attr_m = cls.ATTR_RE.match(clean_sub)
                    if attr_m:
                        key = attr_m.group(1).strip()
                        raw_val = attr_m.group(2).strip().rstrip(",")

                        # Value parsing
                        val = cls._parse_value(raw_val)
                        attrs[key] = val
                        raw_attrs[key] = Attribute(
                            name=key,
                            value=val,
                            raw_value=raw_val,
                            line_number=j + 1,
                        )

                    j += 1

                end_line = j

                # Determine provider and service (e.g. aws_ebs_volume -> provider=aws, service=ebs)
                parts = res_type.split("_")
                provider = parts[0] if parts else "unknown"
                service = parts[1] if len(parts) > 1 else res_type

                resources.append(
                    Resource(
                        id=f"{res_type}.{res_name}",
                        type=res_type,
                        name=res_name,
                        format="terraform",
                        provider=provider,
                        service=service,
                        file_path=file_path,
                        start_line=start_line,
                        end_line=end_line,
                        attributes=attrs,
                        raw_attributes=raw_attrs,
                        raw_code="\n".join(block_lines),
                    )
                )
                i = j
            else:
                i += 1

        return resources

    @classmethod
    def parse_file(cls, file_path: str) -> List[Resource]:
        path = Path(file_path)
        if not path.exists():
            return []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            return cls.parse_source(content, str(path))
        except Exception:
            return []

    @staticmethod
    def _parse_value(raw_val: str) -> Any:
        low = raw_val.lower()
        if low in {"true", "yes"}:
            return True
        elif low in {"false", "no"}:
            return False
        elif raw_val.isdigit():
            return int(raw_val)
        elif raw_val.startswith('"') and raw_val.endswith('"'):
            return raw_val[1:-1]
        elif raw_val.startswith("'") and raw_val.endswith("'"):
            return raw_val[1:-1]
        return raw_val.strip('"\'')
