"""
SAST + DAST Finding Correlator & Confidence Promotion Engine.
Bridges static code analysis findings with runtime dynamic validation evidence.
Upgrades finding confidence from POTENTIAL/LIKELY to RUNTIME_VALIDATED or CONFIRMED.
Combines static dataflow traces with runtime HTTP request/response payloads into a single unified finding.
"""
from typing import Dict, List, Optional, Tuple
from app.models.canonical_finding import CanonicalFinding, Confidence, Severity
from engines.dast.models import (
    ApiEndpoint,
    RuntimeEvidence,
    RuntimeValidationState,
)


class FindingCorrelator:
    def __init__(self):
        pass

    def correlate(
        self,
        sast_findings: List[CanonicalFinding],
        runtime_evidence_records: List[RuntimeEvidence],
        endpoints: List[ApiEndpoint]
    ) -> List[CanonicalFinding]:
        """
        Correlates SAST findings with DAST runtime evidence:
        - Matches endpoint paths / parameters to SAST source files / routes
        - Upgrades confidence to CONFIRMED when runtime validation confirms vulnerability
        - Attaches structured runtime evidence directly to the CanonicalFinding
        - Avoids duplicating findings, creating a unified single finding with dual evidence
        """
        correlated_findings: List[CanonicalFinding] = []
        evidence_by_endpoint: Dict[str, List[RuntimeEvidence]] = {}

        for ev in runtime_evidence_records:
            evidence_by_endpoint.setdefault(ev.endpoint, []).append(ev)

        # Build endpoint to source file lookup
        source_to_endpoints: Dict[str, List[ApiEndpoint]] = {}
        for ep in endpoints:
            if ep.source_file:
                source_to_endpoints.setdefault(ep.source_file, []).append(ep)

        matched_runtime_ids = set()

        for sast_f in sast_findings:
            fnd_file = sast_f.location.file_path
            matched_evidence: Optional[RuntimeEvidence] = None

            # 1. Match by route association
            associated_endpoints = source_to_endpoints.get(fnd_file, [])
            for ep in associated_endpoints:
                if ep.path in evidence_by_endpoint:
                    for ev in evidence_by_endpoint[ep.path]:
                        if self._is_relevant_evidence(sast_f, ev):
                            matched_evidence = ev
                            break
                    if matched_evidence:
                        break

            # 2. Match by direct weakness or category if not matched by file
            if not matched_evidence:
                for ev_list in evidence_by_endpoint.values():
                    for ev in ev_list:
                        if self._is_relevant_evidence(sast_f, ev):
                            matched_evidence = ev
                            break
                    if matched_evidence:
                        break

            if matched_evidence:
                matched_runtime_ids.add(id(matched_evidence))
                # Promote finding confidence and attach runtime evidence
                updated_finding = self._promote_finding(sast_f, matched_evidence)
                correlated_findings.append(updated_finding)
            else:
                # Retain static finding as-is
                correlated_findings.append(sast_f)

        return correlated_findings

    def _is_relevant_evidence(self, sast_f: CanonicalFinding, ev: RuntimeEvidence) -> bool:
        """Determines if a runtime evidence record matches a SAST finding type."""
        cwe_list = sast_f.cwe
        rule_id = sast_f.condition_id

        if "CWE-89" in cwe_list or "APP-SQLI" in rule_id:
            return "SQL" in ev.test_case_id or "SQL" in ev.observed_behavior
        if "CWE-78" in cwe_list or "APP-CMDI" in rule_id:
            return "CMD" in ev.test_case_id or "COMMAND" in ev.observed_behavior
        if "CWE-918" in cwe_list or "APP-SSRF" in rule_id:
            return "SSRF" in ev.test_case_id or "SSRF" in ev.observed_behavior
        if "CWE-862" in cwe_list or "APP-AUTHZ" in rule_id or "BOLA" in rule_id:
            return "BOLA" in ev.test_case_id or "BOLA" in ev.observed_behavior
        if "CWE-287" in cwe_list or "AUTH" in rule_id:
            return "AUTH" in ev.test_case_id or "AUTHENTICATION" in ev.observed_behavior
        if "CWE-942" in cwe_list or "CORS" in rule_id:
            return "CORS" in ev.test_case_id
        if "CWE-915" in cwe_list or "MASS" in rule_id:
            return "MASS" in ev.test_case_id

        return False

    def _promote_finding(
        self,
        sast_finding: CanonicalFinding,
        evidence: RuntimeEvidence
    ) -> CanonicalFinding:
        """Promotes finding confidence and embeds runtime evidence."""
        # Attach runtime evidence to extra_metadata
        sast_finding.evidence.extra_metadata["runtime_evidence"] = evidence.to_dict()

        if evidence.validation_state == RuntimeValidationState.CONFIRMED:
            sast_finding.confidence = Confidence.HIGH
            sast_finding.tags.append("DAST_CONFIRMED")
            sast_finding.description += f"\n\n[RUNTIME VALIDATION CONFIRMED]: {evidence.observed_behavior}"
        elif evidence.validation_state == RuntimeValidationState.RUNTIME_VALIDATED:
            sast_finding.tags.append("DAST_VALIDATED")
            sast_finding.description += f"\n\n[RUNTIME VALIDATION OBSERVED]: {evidence.observed_behavior}"
        elif evidence.validation_state == RuntimeValidationState.NOT_CONFIRMED:
            sast_finding.tags.append("DAST_NOT_CONFIRMED")
            sast_finding.description += f"\n\n[RUNTIME VALIDATION NOT CONFIRMED]: {evidence.observed_behavior}"

        return sast_finding
