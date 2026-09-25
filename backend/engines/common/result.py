"""
Raw Engine Result Model.
Preserves native engine raw findings and execution metrics before canonical normalization.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import time


@dataclass
class RawEngineResult:
    engine_name: str
    capability: str
    status: str  # SUCCESS, FAILED, TIMEOUT, SKIPPED
    start_time: float = field(default_factory=time.time)
    end_time: float = 0.0
    duration_ms: float = 0.0
    items_scanned: int = 0
    raw_findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    extra_metadata: Dict[str, Any] = field(default_factory=dict)

    def mark_completed(self, status: str = "SUCCESS"):
        self.status = status
        self.end_time = time.time()
        self.duration_ms = (self.end_time - self.start_time) * 1000.0
