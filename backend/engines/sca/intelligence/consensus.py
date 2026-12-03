"""
Source Consensus Engine for Multi-Source Vulnerability Intelligence.
Evaluates consensus across CVE List V5, OSV, and GitHub Advisory records.
Flags conflicts and enforces deterministic resolution or NEEDS_REVIEW.
"""
from typing import List, Optional, Tuple
from engines.sca.intelligence.models import NormalizedAdvisory, SourceConsensus


class SourceConsensusEngine:
    """Consensus evaluator across multiple advisory sources."""

    @classmethod
    def evaluate(cls, advisories: List[NormalizedAdvisory], package_name: str, ecosystem: str) -> SourceConsensus:
        """
        Evaluate consensus among a group of normalized advisories that describe
        the same canonical vulnerability (matching CVE or alias group).
        """
        if not advisories:
            return SourceConsensus(
                confidence="LOW",
                agreement_ratio=0.0,
                sources_agree=False,
                conflict_detected=True,
                conflict_reason="No advisory records available",
                participating_sources=[],
            )

        participating_sources = []
        for adv in advisories:
            for s in adv.sources:
                if s.source_name not in participating_sources:
                    participating_sources.append(s.source_name)

        # Collect affected ranges and fixed versions for this specific package
        ranges_by_source: List[Tuple[str, str]] = []
        fixed_by_source: List[Tuple[str, str]] = []

        for adv in advisories:
            src_name = adv.sources[0].source_name if adv.sources else "UNKNOWN"
            for pkg in adv.packages:
                if pkg.package_name.lower() == package_name.lower():
                    for r in pkg.ranges:
                        ranges_by_source.append((src_name, r.to_constraint_str().strip()))
                    for fv in pkg.fixed_versions:
                        fixed_by_source.append((src_name, fv.strip()))

        if not ranges_by_source:
            # Advisory exists but has no range constraints for this package
            return SourceConsensus(
                confidence="MEDIUM" if len(participating_sources) > 1 else "LOW",
                agreement_ratio=1.0,
                sources_agree=True,
                conflict_detected=False,
                conflict_reason=None,
                participating_sources=participating_sources,
            )

        unique_ranges = set(r[1] for r in ranges_by_source)
        unique_fixed = set(f[1] for f in fixed_by_source if f[1])

        # Check for explicit conflict in fixed version or ranges across distinct sources
        distinct_sources = set(r[0] for r in ranges_by_source)
        if len(distinct_sources) > 1 and len(unique_fixed) > 1:
            # Different sources report different fixed versions!
            return SourceConsensus(
                confidence="LOW",
                agreement_ratio=1.0 / float(len(unique_fixed)),
                sources_agree=False,
                conflict_detected=True,
                conflict_reason=f"Conflicting fixed versions across sources: {', '.join(sorted(unique_fixed))}",
                participating_sources=participating_sources,
            )

        if len(distinct_sources) > 1 and len(unique_ranges) > 1:
            # Check if ranges are substantially different
            # (e.g. '<1.7.4' vs '<1.9.0')
            return SourceConsensus(
                confidence="LOW",
                agreement_ratio=1.0 / float(len(unique_ranges)),
                sources_agree=False,
                conflict_detected=True,
                conflict_reason=f"Conflicting affected ranges across sources: {', '.join(sorted(unique_ranges))}",
                participating_sources=participating_sources,
            )

        # All sources agree or single source
        confidence = "HIGH" if len(participating_sources) >= 2 else "MEDIUM"
        return SourceConsensus(
            confidence=confidence,
            agreement_ratio=1.0,
            sources_agree=True,
            conflict_detected=False,
            conflict_reason=None,
            participating_sources=participating_sources,
        )
