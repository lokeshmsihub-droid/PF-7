"""
Evidence Renderer for IaC Findings.
Extracts exact line/column/byte coordinates, renders causes, and formats native code snippets.
Supports single-resource and multi-resource cross-resource graph findings.
"""
import hashlib
from typing import Any, Dict, List, Optional
from engines.iac.models import IaCFinding, Resource
from engines.iac.policies.schema import IaCRule


class EvidenceRenderer:
    """Renders exact code snippets, coordinates, and causes for IaC findings."""

    @classmethod
    def render_finding(
        cls,
        rule: IaCRule,
        resource: Resource,
        cause: str,
        file_lines: List[str],
        line_starts: Optional[List[int]] = None,
        related_resources: Optional[List[Dict[str, Any]]] = None,
    ) -> IaCFinding:
        s_line = max(1, resource.start_line)
        e_line = min(len(file_lines), max(s_line, resource.end_line))

        # Focus snippet on exact vulnerable line(s) rather than entire file
        if resource.format == "dockerfile":
            if "pinned-base-image" in rule.id or "CKV_DOCKER_7" in rule.check_id:
                p_line = resource.attributes.get("primary_base_image", {}).get("line")
                if p_line and 1 <= p_line <= len(file_lines):
                    s_line = e_line = p_line
            elif "user" in rule.id or "CKV_DOCKER_3" in rule.check_id or "healthcheck" in rule.id or "CKV_DOCKER_2" in rule.check_id:
                # For container user/healthcheck policies, focus on base image instruction
                s_line = 1
                e_line = min(5, len(file_lines))
            else:
                e_line = min(s_line + 1, len(file_lines))
        elif e_line - s_line > 4:
            e_line = min(s_line + 2, len(file_lines))

        # Format native line-numbered source snippet
        snip_lines = []
        for l_idx in range(s_line - 1, min(e_line, len(file_lines))):
            snip_lines.append(f"{l_idx + 1:>5}┆ {file_lines[l_idx]}")
        source_snippet = "\n".join(snip_lines)

        # Append related resource information if present (multi-resource evidence)
        if related_resources:
            related_snippets = ["\n    Related Resources:"]
            for rel in related_resources:
                rel_id = rel.get("id", "unknown")
                rel_loc = f"{rel.get('file_path', '')}:{rel.get('start_line', '')}-{rel.get('end_line', '')}"
                related_snippets.append(f"      • {rel_id} ({rel_loc})")
            source_snippet += "\n" + "\n".join(related_snippets)

        raw_line = file_lines[s_line - 1] if 1 <= s_line <= len(file_lines) else ""
        snippet = raw_line.strip()

        s_col = 1
        e_col = len(raw_line) + 1 if raw_line else 1

        s_off = line_starts[s_line - 1] if line_starts and s_line <= len(line_starts) else 0
        e_off = line_starts[e_line - 1] + e_col - 1 if line_starts and e_line <= len(line_starts) else s_off

        # Semantic fingerprint
        fp_input = f"{rule.id}:{resource.format}:{resource.file_path}:{resource.id}:{cause}"
        fingerprint = hashlib.sha256(fp_input.encode("utf-8")).hexdigest()

        finding_id = f"IAC-{rule.check_id}-{resource.id}"

        return IaCFinding(
            id=finding_id,
            check_id=rule.check_id,
            rule_id=rule.id,
            title=rule.title,
            description=rule.description,
            severity=rule.severity,
            resource_id=resource.id,
            resource_type=resource.type,
            file_path=resource.file_path,
            start_line=s_line,
            end_line=e_line,
            start_column=s_col,
            end_column=e_col,
            start_offset=s_off,
            end_offset=e_off,
            snippet=snippet,
            source_snippet=source_snippet,
            rendered_cause=cause,
            remediation=rule.remediation,
            frameworks=rule.frameworks,
            references=rule.references,
            fingerprint=fingerprint,
        )
