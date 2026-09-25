"""
Native Terraform HCL Block Parser.
Parses Terraform .tf files into structured resource blocks with line-level location tracking.
"""
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class TerraformResource:
    resource_type: str
    resource_name: str
    file_path: str
    start_line: int
    end_line: int
    attributes: Dict[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return f"{self.resource_type}.{self.resource_name}"


class TerraformParser:
    RESOURCE_HEADER_RE = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
    ATTR_RE = re.compile(r'^\s*([a-zA-Z0-9_\-\.]+)\s*=\s*(.+)$')

    @staticmethod
    def parse_file(file_path: str) -> List[TerraformResource]:
        path = Path(file_path)
        if not path.exists():
            return []

        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            return []

        resources: List[TerraformResource] = []
        i = 0
        total = len(lines)

        while i < total:
            line = lines[i]
            m = TerraformParser.RESOURCE_HEADER_RE.search(line)
            if m:
                res_type = m.group(1)
                res_name = m.group(2)
                start_line = i + 1
                brace_count = line.count("{") - line.count("}")
                attrs: Dict[str, Any] = {}

                j = i + 1
                while j < total and brace_count > 0:
                    sub_line = lines[j]
                    brace_count += sub_line.count("{") - sub_line.count("}")

                    # Attribute parsing
                    clean_sub = sub_line.split("#")[0].strip()
                    attr_m = TerraformParser.ATTR_RE.match(clean_sub)
                    if attr_m:
                        key = attr_m.group(1).strip()
                        raw_val = attr_m.group(2).strip().rstrip(",")
                        # Clean quotes / booleans
                        if raw_val.lower() in {"true", "yes"}:
                            val = True
                        elif raw_val.lower() in {"false", "no"}:
                            val = False
                        elif raw_val.isdigit():
                            val = int(raw_val)
                        else:
                            val = raw_val.strip('"\'')
                        attrs[key] = val

                    j += 1

                end_line = j
                resources.append(
                    TerraformResource(
                        resource_type=res_type,
                        resource_name=res_name,
                        file_path=str(path),
                        start_line=start_line,
                        end_line=end_line,
                        attributes=attrs,
                    )
                )
                i = j
            else:
                i += 1

        return resources
