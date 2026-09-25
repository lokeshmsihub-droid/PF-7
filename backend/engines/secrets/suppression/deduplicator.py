"""
Specific vs Generic Rule Deduplicator.
When multiple rules fire on the exact same token in the same file/line,
preserves specific provider rules (e.g. aws-access-key) and suppresses generic matches.
"""
from collections import defaultdict
from typing import Any, Dict, List


class SecretDeduplicator:
    @staticmethod
    def deduplicate(raw_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Deduplicate findings on (file_path, line_number, secret) prioritizing specific rules."""
        if not raw_findings:
            return []

        groups: Dict[tuple, List[Dict[str, Any]]] = defaultdict(list)
        for f in raw_findings:
            key = (f["file_path"], f["line_number"], f["secret"])
            groups[key].append(f)

        deduped: List[Dict[str, Any]] = []
        for key, items in groups.items():
            if len(items) == 1:
                deduped.append(items[0])
                continue

            # Prioritize specific provider rules over generic-api-key
            specific_items = [item for item in items if "generic" not in item["rule_id"].lower()]
            if specific_items:
                deduped.extend(specific_items)
            else:
                deduped.append(items[0])

        return deduped
