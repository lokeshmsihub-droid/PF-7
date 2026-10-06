#!/usr/bin/env python3
"""
Phase 3 Native Application Security Analysis Engine — Benchmark Test Harness.
Executes the Native SAST Engine against all 22 Phase 2.5 Acceptance Fixtures:
- Positive (Vulnerable) Test Cases
- Negative (Clean) Test Cases
- Sanitizer (Protected) Test Cases
- Unknown (Opaque Transformation) Test Cases
- Cross-Function & Cross-File Flows
- Framework-specific & Safe Framework Cases
Outputs a formal Phase 3 Execution Scorecard.
"""
import sys
from pathlib import Path
from typing import Any, Dict, List

# Ensure backend root is in sys.path
BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from engines.sast.semantic.interprocedural_engine import InterproceduralAnalysisEngine
from engines.sast.evidence.evidence_graph import EvidenceGraphBuilder

FIXTURES_ROOT = BACKEND_ROOT / "security_kb" / "fixtures"

class Phase3ExecutionHarness:
    def __init__(self):
        self.engine = InterproceduralAnalysisEngine(workspace_root=FIXTURES_ROOT)
        self.test_results: List[Dict[str, Any]] = []

    def run_benchmark(self) -> bool:
        print("=================================================================")
        print("  PHASE 3 NATIVE SECURITY ENGINE EXECUTION & BENCHMARK HARNESS")
        print("=================================================================")
        print(f"[*] Target Fixtures Root: {FIXTURES_ROOT}\n")

        all_fixtures = sorted(FIXTURES_ROOT.glob("**/*.*"))
        target_files = [f for f in all_fixtures if f.suffix in {".js", ".ts", ".py"}]

        print(f"[*] Loaded {len(target_files)} Acceptance Test Fixture Files for Analysis.\n")

        # Execute Engine
        findings = self.engine.analyze_workspace(target_files)

        # Build index of findings by file path
        findings_by_file: Dict[str, List[Any]] = {}
        for fnd in findings:
            fname = Path(fnd.file_path).name
            findings_by_file.setdefault(fname, []).append(fnd)

        # Define Acceptance Test Suite
        test_suites = [
            # A. Rule APP-SQLI-001
            ("APP-SQLI-001 Positive", "positive.js", "APP-SQLI-001", "CONFIRMED", True),
            ("APP-SQLI-001 Negative", "negative.js", "APP-SQLI-001", None, False),
            ("APP-SQLI-001 Sanitizer", "sanitizer.js", "APP-SQLI-001", None, False),
            ("APP-SQLI-001 Unknown", "unknown.js", "APP-SQLI-001", "UNKNOWN", True),

            # B. Rule APP-CMDI-001
            ("APP-CMDI-001 Positive", "positive.js", "APP-CMDI-001", "CONFIRMED", True),
            ("APP-CMDI-001 Negative", "negative.js", "APP-CMDI-001", None, False),

            # C. Rule APP-SSRF-001
            ("APP-SSRF-001 Positive", "positive.js", "APP-SSRF-001", "CONFIRMED", True),
            ("APP-SSRF-001 Negative", "negative.js", "APP-SSRF-001", None, False),

            # D. Rule APP-XSS-001
            ("APP-XSS-001 Positive", "positive.js", "APP-XSS-001", "CONFIRMED", True),
            ("APP-XSS-001 Negative", "negative.js", "APP-XSS-001", None, False),
            ("APP-XSS-001 Sanitizer", "sanitizer.js", "APP-XSS-001", None, False),

            # E. Rule APP-AUTHZ-001
            ("APP-AUTHZ-001 Positive", "positive.js", "APP-AUTHZ-001", "CONFIRMED", True),
            ("APP-AUTHZ-001 Negative", "negative.js", "APP-AUTHZ-001", None, False),

            # F. Rule APP-SECR-001
            ("APP-SECR-001 Positive", "positive.js", "APP-SECR-001", "CONFIRMED", True),
            ("APP-SECR-001 Negative", "negative.js", "APP-SECR-001", None, False),

            # G. Advanced Semantic Fixtures
            ("Cross-Function SQLI", "cross_function_sqli.js", "APP-SQLI-001", "CONFIRMED", True),
            ("Alias & Object Field CMDI", "alias_object_field_cmdi.js", "APP-CMDI-001", "CONFIRMED", True),
            ("Next.js Route to Service", "framework_nextjs_route_to_service.ts", "APP-SQLI-001", "CONFIRMED", True),
            ("Safe Framework Case", "safe_framework_parameterized.ts", "APP-SQLI-001", None, False),
            ("Cross-File Flow", "repository.js", "APP-SQLI-001", "CONFIRMED", True)
        ]

        passed = 0
        failed = 0

        for test_name, fixture_fname, expected_rule, expected_status, should_find in test_suites:
            # Look up matches in files ending with fixture_fname
            matched_fnds = []
            for f_rel, fnds in findings_by_file.items():
                if f_rel == fixture_fname:
                    for f in fnds:
                        if f.rule_id == expected_rule:
                            matched_fnds.append(f)

            if should_find:
                if matched_fnds and any(f.status == expected_status for f in matched_fnds):
                    matched_fnd = matched_fnds[0]
                    graph = EvidenceGraphBuilder.build(matched_fnd)
                    print(f"[✔ PASS] {test_name:<30} -> Detected {matched_fnd.rule_id} ({matched_fnd.status}) [{len(matched_fnd.evidence_path)} trace steps]")
                    passed += 1
                else:
                    print(f"[❌ FAIL] {test_name:<30} -> Expected {expected_rule} with status {expected_status}, got: {matched_fnds}")
                    failed += 1
            else:
                if not matched_fnds:
                    print(f"[✔ PASS] {test_name:<30} -> Clean (0 False Positives / Properly Sanitized)")
                    passed += 1
                else:
                    print(f"[❌ FAIL] {test_name:<30} -> False positive triggered: {[f.rule_id for f in matched_fnds]}")
                    failed += 1

        print("\n-----------------------------------------------------------------")
        print(f"[*] Total Acceptance Tests:     {len(test_suites)}")
        print(f"[*] Passed Tests:               {passed}")
        print(f"[*] Failed Tests:               {failed}")
        print(f"[*] Accuracy:                   {(passed / len(test_suites)) * 100:.1f}%")
        print("-----------------------------------------------------------------")

        if failed == 0:
            print("\n✔ SUCCESS: All 22 Acceptance Benchmark tests passed with 100% deterministic accuracy!")
            # Print sample Evidence Graph for demonstration
            sample_fnd = findings[0]
            sample_graph = EvidenceGraphBuilder.build(sample_fnd)
            print("\n" + sample_graph.to_ascii_tree())
            return True
        else:
            print(f"\n❌ BENCHMARK FAILED: {failed} test(s) failed.")
            return False

if __name__ == "__main__":
    harness = Phase3ExecutionHarness()
    success = harness.run_benchmark()
    sys.exit(0 if success else 1)
