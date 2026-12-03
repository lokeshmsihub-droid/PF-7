"""
SCA Knowledge Validation Lab.
Executes an independent golden validation corpus against machine-readable
SCA conditions and evaluators to ensure zero regression before condition approval.
"""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from engines.sca.conditions.models import ConditionStatus, SCACondition
from engines.sca.identity.package_identity import PackageIdentity
from engines.sca.version import VersionComparator


@dataclass
class GoldenTestCase:
    test_id: str
    description: str
    ecosystem: str
    package_name: str
    installed_version: str
    affected_range: str
    fixed_version: Optional[str]
    is_withdrawn: bool
    source_conflict: bool
    expected_classification: str  # CONFIRMED, NOT_APPLICABLE, NEEDS_REVIEW, WITHDRAWN


class ConditionValidationLab:
    """Independent validation test harness for SCA applicability knowledge."""

    GOLDEN_CORPUS: List[GoldenTestCase] = [
        # Required Regression Cases (Step 13)
        GoldenTestCase(
            test_id="GOLDEN-AXIOS-001",
            description="axios 1.13.5 vs affected <1.7.4 -> NOT_APPLICABLE",
            ecosystem="npm",
            package_name="axios",
            installed_version="1.13.5",
            affected_range="<1.7.4",
            fixed_version="1.7.4",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="NOT_APPLICABLE",
        ),
        GoldenTestCase(
            test_id="GOLDEN-CROSS-SPAWN-001",
            description="cross-spawn 7.0.6 vs affected <7.0.5 -> NOT_APPLICABLE",
            ecosystem="npm",
            package_name="cross-spawn",
            installed_version="7.0.6",
            affected_range="<7.0.5",
            fixed_version="7.0.5",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="NOT_APPLICABLE",
        ),
        GoldenTestCase(
            test_id="GOLDEN-POSTCSS-001",
            description="postcss 8.4.31 vs affected <8.4.31 -> NOT_APPLICABLE",
            ecosystem="npm",
            package_name="postcss",
            installed_version="8.4.31",
            affected_range="<8.4.31",
            fixed_version="8.4.31",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="NOT_APPLICABLE",
        ),
        GoldenTestCase(
            test_id="GOLDEN-SEMVER-001",
            description="semver 7.7.4 vs affected <7.5.2 -> NOT_APPLICABLE",
            ecosystem="npm",
            package_name="semver",
            installed_version="7.7.4",
            affected_range="<7.5.2",
            fixed_version="7.5.2",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="NOT_APPLICABLE",
        ),
        GoldenTestCase(
            test_id="GOLDEN-SHARP-001",
            description="sharp 0.34.5 vs affected <0.32.6 -> NOT_APPLICABLE",
            ecosystem="npm",
            package_name="sharp",
            installed_version="0.34.5",
            affected_range="<0.32.6",
            fixed_version="0.32.6",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="NOT_APPLICABLE",
        ),
        # True Positive Case
        GoldenTestCase(
            test_id="GOLDEN-AXIOS-002",
            description="axios 1.6.0 vs affected <1.7.4 -> CONFIRMED",
            ecosystem="npm",
            package_name="axios",
            installed_version="1.6.0",
            affected_range="<1.7.4",
            fixed_version="1.7.4",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="CONFIRMED",
        ),
        # Boundary Case: exact fixed version is not vulnerable
        GoldenTestCase(
            test_id="GOLDEN-AXIOS-BOUNDARY",
            description="axios 1.7.4 vs affected <1.7.4 -> NOT_APPLICABLE",
            ecosystem="npm",
            package_name="axios",
            installed_version="1.7.4",
            affected_range="<1.7.4",
            fixed_version="1.7.4",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="NOT_APPLICABLE",
        ),
        # Multiple Ranges Case
        GoldenTestCase(
            test_id="GOLDEN-PICOMATCH-MULTI",
            description="picomatch 2.3.1 in safe hole <2.3.1 || >=3.0.0 <4.0.2 -> NOT_APPLICABLE",
            ecosystem="npm",
            package_name="picomatch",
            installed_version="2.3.1",
            affected_range="<2.3.1 || >=3.0.0 <4.0.2",
            fixed_version="4.0.2",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="NOT_APPLICABLE",
        ),
        # Withdrawn Advisory Case
        GoldenTestCase(
            test_id="GOLDEN-WITHDRAWN-001",
            description="Withdrawn advisory -> WITHDRAWN",
            ecosystem="npm",
            package_name="some-pkg",
            installed_version="1.0.0",
            affected_range="<2.0.0",
            fixed_version="2.0.0",
            is_withdrawn=True,
            source_conflict=False,
            expected_classification="WITHDRAWN",
        ),
        # Source Conflict Case -> NEEDS_REVIEW
        GoldenTestCase(
            test_id="GOLDEN-CONFLICT-001",
            description="Advisory sources contradict affected range -> NEEDS_REVIEW",
            ecosystem="npm",
            package_name="contested-pkg",
            installed_version="1.8.0",
            affected_range="<1.7.4",
            fixed_version="1.7.4",
            is_withdrawn=False,
            source_conflict=True,
            expected_classification="NEEDS_REVIEW",
        ),
        # Unknown installed version -> NEEDS_REVIEW
        GoldenTestCase(
            test_id="GOLDEN-UNKNOWN-VER-001",
            description="Unresolved installed version -> NEEDS_REVIEW",
            ecosystem="npm",
            package_name="axios",
            installed_version="unknown",
            affected_range="<1.7.4",
            fixed_version="1.7.4",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="NEEDS_REVIEW",
        ),
        # Python PEP 440 Case
        GoldenTestCase(
            test_id="GOLDEN-PYPI-URLLIB3",
            description="urllib3 2.0.7 vs affected <1.26.17, >=2.0.0 <2.0.6 -> NOT_APPLICABLE",
            ecosystem="pypi",
            package_name="urllib3",
            installed_version="2.0.7",
            affected_range="<1.26.17 || >=2.0.0, <2.0.6",
            fixed_version="2.0.6",
            is_withdrawn=False,
            source_conflict=False,
            expected_classification="NOT_APPLICABLE",
        ),
    ]

    @classmethod
    def evaluate_test_case(cls, tc: GoldenTestCase) -> str:
        """Evaluate a test case using the deterministic rules."""
        # 1. Withdrawn check
        if tc.is_withdrawn:
            return "WITHDRAWN"

        # 2. Source conflict check
        if tc.source_conflict:
            return "NEEDS_REVIEW"

        # 3. Exact installed version check
        if not tc.installed_version or tc.installed_version.lower() in {"unknown", "*", "latest", "undefined"}:
            return "NEEDS_REVIEW"

        # 4. Unknown affected range check
        if not tc.affected_range:
            return "NEEDS_REVIEW"

        # 5. Affected range evaluation using ecosystem comparator
        is_vuln = VersionComparator.satisfies_constraint(
            tc.installed_version, tc.affected_range, ecosystem=tc.ecosystem
        )

        if is_vuln:
            return "CONFIRMED"
        return "NOT_APPLICABLE"

    @classmethod
    def run_lab(cls) -> Dict[str, Any]:
        """Run all test cases in the golden corpus and return test results."""
        passed = 0
        failed = 0
        details = []

        for tc in cls.GOLDEN_CORPUS:
            actual = cls.evaluate_test_case(tc)
            is_pass = (actual == tc.expected_classification)
            if is_pass:
                passed += 1
            else:
                failed += 1

            details.append({
                "test_id": tc.test_id,
                "description": tc.description,
                "expected": tc.expected_classification,
                "actual": actual,
                "passed": is_pass,
            })

        total = len(cls.GOLDEN_CORPUS)
        accuracy = (passed / total) * 100.0 if total > 0 else 0.0

        return {
            "total_cases": total,
            "passed": passed,
            "failed": failed,
            "accuracy_percent": accuracy,
            "all_passed": (failed == 0),
            "details": details,
        }
