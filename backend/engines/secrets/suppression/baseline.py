"""
Baseline Suppression Manager.
Suppresses known historical findings using fingerprint or location matching.
"""
import json
import os
from pathlib import Path
from typing import Dict, Set


class BaselineManager:
    def __init__(self, baseline_path: str = ""):
        self.baseline_path = baseline_path
        self.suppressed_fingerprints: Set[str] = set()
        self.suppressed_locations: Set[str] = set()
        if baseline_path and os.path.exists(baseline_path):
            self._load_baseline()

    def _load_baseline(self):
        try:
            with open(self.baseline_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            items = data if isinstance(data, list) else data.get("findings", [])
            for item in items:
                fp = item.get("fingerprint") or item.get("Fingerprint")
                if fp:
                    self.suppressed_fingerprints.add(fp)

                file_path = item.get("file") or item.get("File") or item.get("file_path")
                line = item.get("line") or item.get("StartLine") or item.get("line_number")
                rule_id = item.get("rule_id") or item.get("RuleID")
                if file_path and line and rule_id:
                    self.suppressed_locations.add(f"{file_path}:{rule_id}:{line}")
        except Exception:
            pass

    def is_suppressed(
        self,
        fingerprint: str,
        file_path: str,
        rule_id: str,
        line: int,
        secret: str = "",
    ) -> bool:
        if fingerprint in self.suppressed_fingerprints:
            return True
        loc_key = f"{file_path}:{rule_id}:{line}"
        if loc_key in self.suppressed_locations:
            return True
        return False
