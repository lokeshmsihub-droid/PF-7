"""
Regression test suite for Lightweight Finding Accuracy & Validation Layer.

Tests all 12 required validation scenarios:
SCA:
1. Installed version inside affected range -> CONFIRMED
2. Installed version outside affected range -> FALSE_POSITIVE
3. Unknown advisory range -> NEEDS_REVIEW

SAST:
4. Tainted input reaches command sink -> CONFIRMED
5. Hardcoded command with shell=True -> not automatically CWE-78 (NEEDS_REVIEW)
6. Tainted input reaches XSS sink without sanitizer -> CONFIRMED
7. Sanitized XSS path -> not confirmed (NEEDS_REVIEW)
8. Unsafe-looking YAML loader with safe/custom loader -> context validation
9. Dangerous code inside test fixture -> TEST_FIXTURE

Correlation:
10. Same SAST + DAST issue -> one canonical vulnerability with two evidence sources

Reporting:
11. Dashboard/report numbers exactly match the validated canonical finding dataset
12. No duplicate or contradictory risk-summary counters
"""

import pytest
from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Severity,
    Confidence,
    FindingClassification,
    FindingEnvironment,
    FindingLocation,
    FindingEvidence,
)
from app.services.finding_validation_service import (
    FindingValidationService,
    SCAAdvisoryValidator,
    SASTContextValidator,
    EnvironmentClassifier,
    FindingCorrelatorEngine,
)
from app.services.risk_engine import RiskEngine
from app.services.scan_orchestrator import ScanReport, ScanOrchestrator


def make_sca_finding(package: str, installed: str, affected_range: str, cve: str = "CVE-2023-1234") -> CanonicalFinding:
    return CanonicalFinding(
        condition_id=f"SCA-{package}",
        finding_id=f"test-sca-{package}",
        engine="NativeSCA",
        rule_id=f"SCA-{package}",
        vulnerability_id=cve,
        capability=Capability.SCA,
        title=f"Vulnerable dependency {package}",
        description=f"{package} has known vulnerability {cve}",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=FindingLocation(file_path="package.json", start_line=10, end_line=10),
        evidence=FindingEvidence(
            extra_metadata={
                "package": package,
                "library": package,
                "installed_version": installed,
                "affected_range": affected_range,
                "cve": cve,
                "ecosystem": "npm",
            }
        ),
    )


def make_sast_finding(rule_id: str, snippet: str, path: str = "src/app.py", line: int = 42, cwe: str = "CWE-78") -> CanonicalFinding:
    return CanonicalFinding(
        condition_id=rule_id,
        finding_id=f"test-sast-{rule_id}",
        engine="NativeAST",
        rule_id=rule_id,
        vulnerability_id=rule_id,
        capability=Capability.SAST,
        title=f"Potential {cwe} issue",
        description=f"Dangerous pattern detected: {rule_id}",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        cwe=[cwe],
        location=FindingLocation(file_path=path, start_line=line, end_line=line),
        evidence=FindingEvidence(
            snippet=snippet,
            extra_metadata={
                "sink": snippet,
            }
        ),
    )


# ----------------------------------------------------------------------
# 1-3: SCA Advisory Applicability Tests
# ----------------------------------------------------------------------

def test_sca_installed_version_inside_affected_range_confirmed():
    """Case 1: Installed version inside affected range -> CONFIRMED"""
    finding = make_sca_finding(package="lodash", installed="4.17.15", affected_range="<4.17.21")
    validated = SCAAdvisoryValidator.validate_advisory(finding)
    
    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "installed version 4.17.15 satisfies affected range <4.17.21" in validated.validation_reason.lower()
    assert validated.affected_version == "4.17.15"
    assert validated.affected_range == "<4.17.21"


def test_sca_installed_version_outside_affected_range_false_positive():
    """Case 2: Installed version outside affected range -> FALSE_POSITIVE"""
    finding = make_sca_finding(package="lodash", installed="4.17.21", affected_range="<4.17.21")
    validated = SCAAdvisoryValidator.validate_advisory(finding)
    
    assert validated.classification in {FindingClassification.FALSE_POSITIVE.value, FindingClassification.NOT_APPLICABLE.value}
    assert "outside affected version range" in validated.validation_reason.lower()
    assert validated.affected_version == "4.17.21"


def test_sca_unknown_advisory_range_needs_review():
    """Case 3: Unknown advisory range -> NEEDS_REVIEW"""
    finding = make_sca_finding(package="custom-lib", installed="1.0.0", affected_range="")
    validated = SCAAdvisoryValidator.validate_advisory(finding)
    
    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert "could not be resolved reliably" in validated.validation_reason.lower()


# ----------------------------------------------------------------------
# 4-9: SAST Context & Environment Tests
# ----------------------------------------------------------------------

def test_sast_tainted_input_reaches_command_sink_confirmed():
    """Case 4: Tainted input reaches command sink -> CONFIRMED"""
    snippet = 'cmd = request.args.get("cmd"); subprocess.Popen(cmd, shell=True)'
    finding = make_sast_finding("APP-CMD-001", snippet=snippet, cwe="CWE-78")
    
    validated = SASTContextValidator.validate_context(finding)
    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "tainted source reaches dangerous sink" in validated.validation_reason.lower()
    assert "tainted" in validated.source_to_sink_trace.lower()


def test_sast_hardcoded_command_with_shell_true_needs_review():
    """Case 5: Hardcoded command with shell=True -> not automatically CWE-78 (NEEDS_REVIEW / hardening)"""
    snippet = 'subprocess.run("ls -la /tmp", shell=True)'
    finding = make_sast_finding("APP-CMD-001", snippet=snippet, cwe="CWE-78")
    
    validated = SASTContextValidator.validate_context(finding)
    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert "hardcoded constant" in validated.validation_reason.lower()
    assert "shell=true" in validated.validation_reason.lower()
    assert validated.severity in (Severity.MEDIUM, Severity.MEDIUM.value)


def test_sast_tainted_xss_sink_without_sanitizer_confirmed():
    """Case 6: Tainted input reaches XSS sink without sanitizer -> CONFIRMED"""
    snippet = 'element.innerHTML = location.search'
    finding = make_sast_finding("APP-XSS-001", snippet=snippet, cwe="CWE-79")
    
    validated = SASTContextValidator.validate_context(finding)
    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "untrusted input reaches dangerous html sink" in validated.validation_reason.lower()
    assert validated.sanitizer_status == "none"


def test_sast_sanitized_xss_path_not_confirmed():
    """Case 7: Sanitized XSS path -> not confirmed (NEEDS_REVIEW / NON_EXPLOITABLE)"""
    snippet = 'element.innerHTML = DOMPurify.sanitize(userContent)'
    finding = make_sast_finding("APP-XSS-001", snippet=snippet, cwe="CWE-79")
    
    validated = SASTContextValidator.validate_context(finding)
    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert "sanitizer detected" in validated.validation_reason.lower()
    assert "dompurify" in validated.sanitizer_status.lower()


def test_sast_safe_yaml_loader_context_validation():
    """Case 8: Unsafe-looking YAML loader with SafeLoader -> context validation"""
    snippet = 'data = yaml.load(user_stream, Loader=yaml.SafeLoader)'
    finding = make_sast_finding("APP-DESER-001", snippet=snippet, cwe="CWE-502")
    
    validated = SASTContextValidator.validate_context(finding)
    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert "safe loader detected" in validated.validation_reason.lower()
    assert validated.severity in (Severity.LOW, Severity.LOW.value)


def test_dangerous_code_inside_test_fixture():
    """Case 9: Dangerous code inside test fixture -> TEST_FIXTURE"""
    finding = make_sast_finding(
        "APP-INJ-001",
        snippet='eval(payload)',
        path="defence_claw/test/fixtures/exploit/malicious-plugin/index.js",
    )
    env, is_prod = EnvironmentClassifier.classify(finding.location.file_path)
    assert env == FindingEnvironment.FIXTURE
    assert is_prod is False

    collection = FindingValidationService.validate_findings([finding])
    assert len(collection.findings) == 1
    assert collection.findings[0].classification == FindingClassification.TEST_FIXTURE.value
    assert collection.findings[0].environment == FindingEnvironment.FIXTURE.value
    assert collection.findings[0].production_exposure is False


# ----------------------------------------------------------------------
# 10: Correlation Tests
# ----------------------------------------------------------------------

def test_sast_plus_dast_same_issue_correlates_to_one_canonical_vulnerability():
    """Case 10: Same SAST + DAST issue -> one canonical vulnerability with two evidence sources"""
    sast_finding = CanonicalFinding(
        condition_id="APP-SQLI-001",
        finding_id="sast-sql-1",
        engine="NativeAST",
        rule_id="APP-SQLI-001",
        capability=Capability.SAST,
        title="SQL Injection in user search",
        description="Dynamic query concatenated with query parameter",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        cwe=["CWE-89"],
        location=FindingLocation(file_path="src/controllers/users.py", start_line=85, end_line=85),
        evidence=FindingEvidence(snippet='cursor.execute(f"SELECT * FROM users WHERE id={uid}")'),
    )

    dast_finding = CanonicalFinding(
        condition_id="DAST-SQLI-001",
        finding_id="dast-sql-1",
        engine="NativeDAST",
        rule_id="DAST-SQLI-001",
        capability=Capability.DAST,
        title="Active SQL Injection on /api/users",
        description="SQL syntax error returned when fuzzing parameter uid",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        cwe=["CWE-89"],
        location=FindingLocation(file_path="src/controllers/users.py", start_line=86, end_line=86),
        evidence=FindingEvidence(snippet="HTTP 500: syntax error near 'OR 1=1'"),
    )

    collection = FindingValidationService.validate_findings([sast_finding, dast_finding])
    
    # Must be correlated into 1 canonical vulnerability record
    assert collection.total_findings == 1
    canonical = collection.findings[0]
    
    assert set(canonical.correlation_sources) == {"SAST", "DAST"}
    assert canonical.status == "VERIFIED"
    assert "correlated across 2 engines" in canonical.validation_reason.lower()


# ----------------------------------------------------------------------
# 11-12: Reporting & Risk Assessment Consistency Tests
# ----------------------------------------------------------------------

def test_reporting_metrics_exactly_match_canonical_dataset():
    """Case 11: Dashboard/report numbers exactly match the validated canonical finding dataset"""
    f1 = make_sca_finding("pkg-a", "1.0.0", "<2.0.0")  # CONFIRMED
    f2 = make_sca_finding("pkg-b", "3.0.0", "<2.0.0")  # FALSE_POSITIVE
    f3 = make_sast_finding("APP-CMD-1", snippet='subprocess.Popen(request.GET["x"], shell=True)', line=42)  # CONFIRMED
    f4 = make_sast_finding("APP-CMD-2", snippet='subprocess.run("date", shell=True)', line=60)  # NEEDS_REVIEW
    f5 = make_sast_finding("APP-EV-1", snippet='eval(x)', path="tests/fixtures/test.js", line=15)  # TEST_FIXTURE

    collection = FindingValidationService.validate_findings([f1, f2, f3, f4, f5])

    assert collection.total_findings == 5
    assert collection.confirmed_findings == 2
    assert collection.false_positive_findings == 1
    assert collection.needs_review_findings == 1
    assert collection.test_fixture_findings == 1

    # Single canonical dataset guarantees sum consistency
    assert collection.confirmed_findings + collection.false_positive_findings + \
           collection.needs_review_findings + collection.test_fixture_findings == collection.total_findings

    report_summary = collection.to_dict()
    assert report_summary["total"] == 5
    assert report_summary["confirmed"] == 2
    assert report_summary["false_positive"] == 1
    assert report_summary["needs_review"] == 1
    assert report_summary["test_fixture"] == 1


def test_no_duplicate_or_contradictory_risk_summary_counters():
    """
    Case 12: No duplicate or contradictory risk-summary counters.
    - Secret Detection = 0 while risk explanation must NOT say there are production credentials
    - No repeated category counts (e.g. repeated 'application-layer code injection')
    """
    # Create findings with high severity code injections, but ZERO secrets
    f_inj1 = make_sast_finding("APP-SQLI-001", snippet='db.exec(request.args["id"])', cwe="CWE-89")
    f_inj2 = make_sast_finding("APP-CMD-001", snippet='os.system(request.args["cmd"])', cwe="CWE-78")
    
    collection = FindingValidationService.validate_findings([f_inj1, f_inj2])
    
    risk_assessment = RiskEngine.calculate_risk(collection.findings, profile={})

    # 1. No secret detection should mean NO credential exposure risk reason
    for reason in risk_assessment.reasons:
        assert "credential" not in reason.lower()
        assert "secret" not in reason.lower()

    # 2. No duplicate injection phrases in reasons
    reasons_text = " ".join(risk_assessment.reasons)
    inj_count = reasons_text.lower().count("code/command/sql injection")
    assert inj_count <= 1


# ----------------------------------------------------------------------
# 13: Authoritative SCA Range Validation (User Bug Report Examples)
# ----------------------------------------------------------------------

def test_sca_authoritative_out_of_range_false_positives():
    """
    Case 13: Authoritative advisory applicability validation:
    - next 15.5.25 for CVE-2024-47831 (affected >=10.0.0, <14.2.7) -> FALSE_POSITIVE
    - cross-spawn 7.0.6 for CVE-2024-21538 (affected >=7.0.0, <7.0.5) -> FALSE_POSITIVE
    - postcss 8.4.31 for CVE-2023-44270 (affected <8.4.31) -> FALSE_POSITIVE
    - semver 7.7.4 for CVE-2022-25883 (affected 7.x <7.5.2) -> FALSE_POSITIVE
    - sharp 0.34.5 for CVE-2023-4863 (affected <0.32.6) -> FALSE_POSITIVE
    """
    f_next = make_sca_finding("next", "15.5.25", "<16.1.6", cve="CVE-2024-47831")
    f_spawn = make_sca_finding("cross-spawn", "7.0.6", "<=7.0.6", cve="CVE-2024-21538")
    f_postcss = make_sca_finding("postcss", "8.4.31", "<=8.5.8", cve="CVE-2023-44270")
    f_semver = make_sca_finding("semver", "7.7.4", "<=7.7.4", cve="CVE-2022-25883")
    f_sharp = make_sca_finding("sharp", "0.34.5", "<=0.34.5", cve="CVE-2023-4863")

    collection = FindingValidationService.validate_findings([f_next, f_spawn, f_postcss, f_semver, f_sharp])

    for f in collection.findings:
        assert f.classification in {FindingClassification.FALSE_POSITIVE.value, FindingClassification.NOT_APPLICABLE.value}, f"{f.title} was not classified as FALSE_POSITIVE/NOT_APPLICABLE"
        assert "outside affected" in f.validation_reason.lower() or "patched" in f.validation_reason.lower()

    assert collection.false_positive_findings == 5
    assert collection.confirmed_findings == 0


def test_yaml_deserialization_loader_aware_classification():
    """
    Case 14: YAML Deserialization Loader Inspection:
    - yaml.load(..., Loader=yaml.BaseLoader) -> NEEDS_REVIEW, sanitizer_status="BASE_LOADER", LOW severity (not automatically CWE-502)
    - yaml.load(..., Loader=yaml.SafeLoader) -> NEEDS_REVIEW, sanitizer_status="SAFE_LOADER", LOW severity
    - yaml.load(..., Loader=yaml.FullLoader) -> NEEDS_REVIEW, sanitizer_status="FULL_LOADER", MEDIUM severity
    - yaml.load(..., Loader=_StrictLoader) -> NEEDS_REVIEW, sanitizer_status="CUSTOM_LOADER"
    - yaml.load(..., Loader=yaml.UnsafeLoader) with taint -> CONFIRMED
    """
    f_base = make_sast_finding("APP-DESER-1", snippet='data = yaml.load(stream, Loader=yaml.BaseLoader)', cwe="CWE-502", line=10)
    f_safe = make_sast_finding("APP-DESER-2", snippet='data = yaml.load(stream, Loader=yaml.SafeLoader)', cwe="CWE-502", line=20)
    f_full = make_sast_finding("APP-DESER-3", snippet='data = yaml.load(stream, Loader=yaml.FullLoader)', cwe="CWE-502", line=30)
    f_custom = make_sast_finding("APP-DESER-4", snippet='data = yaml.load(stream, Loader=_StrictLoader)', cwe="CWE-502", line=40)
    f_unsafe = make_sast_finding("APP-DESER-5", snippet='data = yaml.load(stream, Loader=yaml.UnsafeLoader)', cwe="CWE-502", line=50)
    f_unsafe.evidence.taint_path = ["source(req)", "sink"]

    collection = FindingValidationService.validate_findings([f_base, f_safe, f_full, f_custom, f_unsafe])

    findings_map = {f.condition_id: f for f in collection.findings}

    assert findings_map["APP-DESER-1"].classification == FindingClassification.NEEDS_REVIEW.value
    assert findings_map["APP-DESER-1"].sanitizer_status == "BASE_LOADER"
    assert findings_map["APP-DESER-1"].severity == Severity.LOW
    assert "not automatically cwe-502" in findings_map["APP-DESER-1"].validation_reason.lower()

    assert findings_map["APP-DESER-2"].classification == FindingClassification.NEEDS_REVIEW.value
    assert findings_map["APP-DESER-2"].sanitizer_status == "SAFE_LOADER"

    assert findings_map["APP-DESER-3"].classification == FindingClassification.NEEDS_REVIEW.value
    assert findings_map["APP-DESER-3"].sanitizer_status == "FULL_LOADER"

    assert findings_map["APP-DESER-4"].classification == FindingClassification.NEEDS_REVIEW.value
    assert findings_map["APP-DESER-4"].sanitizer_status == "CUSTOM_LOADER"

    assert findings_map["APP-DESER-5"].classification == FindingClassification.CONFIRMED.value
    assert findings_map["APP-DESER-5"].sanitizer_status == "NONE"


def test_command_injection_constant_vs_dynamic_cmd():
    """
    Case 15: Command injection distinguishes constant string vs dynamic variable parameter:
    - subprocess.run("docker ps -q", shell=True) -> NEEDS_REVIEW, STATIC_LITERAL
    - subprocess.run(cmd, shell=True) -> NEEDS_REVIEW, DYNAMIC_VARIABLE (not auto-confirmed without taint)
    """
    f_const = make_sast_finding("APP-CMD-CONST", snippet='subprocess.run("docker ps --filter name=splunk -q", shell=True)', line=10)
    f_dynamic = make_sast_finding("APP-CMD-VAR", snippet='subprocess.run(cmd, shell=True)', line=50)

    collection = FindingValidationService.validate_findings([f_const, f_dynamic])
    f_map = {f.condition_id: f for f in collection.findings}

    assert f_map["APP-CMD-CONST"].classification == FindingClassification.NEEDS_REVIEW.value
    assert f_map["APP-CMD-CONST"].sanitizer_status == "STATIC_LITERAL"

    assert f_map["APP-CMD-VAR"].classification == FindingClassification.NEEDS_REVIEW.value
    assert f_map["APP-CMD-VAR"].sanitizer_status == "DYNAMIC_VARIABLE"
    assert "dynamic command parameter" in f_map["APP-CMD-VAR"].validation_reason.lower()


def test_risk_reasons_strictly_scoped_to_canonical_sast_findings():
    """
    Case 16: Risk engine must NOT count SCA dependency vulnerabilities in application-layer
    code injection / taint flaw reasons.
    """
    # 2 SAST findings + 10 SCA findings with "injection" in title/description
    sast1 = make_sast_finding("SAST-SQLI", snippet='cursor.execute(user_input)', cwe="CWE-89")
    sast2 = make_sast_finding("SAST-XSS", snippet='innerHTML = user_input', cwe="CWE-79")
    
    sca_findings = [
        make_sca_finding(f"lib-{i}", "1.0.0", "<2.0.0", cve=f"CVE-2024-{i}000")
        for i in range(10)
    ]
    for sf in sca_findings:
        sf.title = "Dependency SQL Injection in parser"

    collection = FindingValidationService.validate_findings([sast1, sast2] + sca_findings)
    risk = RiskEngine.calculate_risk(collection.findings, profile={})

    # Find the application-layer code injection reason
    inj_reason = next((r for r in risk.reasons if "application-layer code injection" in r), None)
    assert inj_reason is not None
    # Must report exactly 2, NOT 12!
    assert inj_reason.startswith("2 application-layer code injection")
