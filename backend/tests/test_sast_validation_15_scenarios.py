import pytest
from app.models.canonical_finding import (
    CanonicalFinding,
    Capability,
    Confidence,
    FindingClassification,
    FindingEvidence,
    FindingLocation,
    Severity,
)
from app.services.finding_validation_service import (
    FindingValidationService,
    SASTContextValidator,
)


def make_finding(cid: str, snippet: str, cwe: str, line: int = 10, rule_id: str = "") -> CanonicalFinding:
    return CanonicalFinding(
        condition_id=cid,
        finding_id=f"test-{cid}",
        capability=Capability.SAST,
        title=f"Potential {cwe} issue",
        description=f"Automated scan flag for {cwe}",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe=[cwe],
        location=FindingLocation(file_path="src/vulnerable_app.py", start_line=line, end_line=line),
        rule_id=rule_id or f"rule-{cwe.lower()}",
        engine="NativeAST",
        evidence=FindingEvidence(
            snippet=snippet,
            extra_metadata={
                "sink": snippet,
            }
        ),
    )


# ==============================================================================
# 1. SQL Injection (CWE-89)
# ==============================================================================
def test_sqli_parameterized_query_false_positive_eliminated():
    """Scenario 1A: Parameterized SQL query -> Downgraded to NEEDS_REVIEW, not False Alert"""
    snippet = 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'
    finding = make_finding("SQLI-01", snippet, "CWE-89")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "PARAMETERIZED_QUERY"
    assert validated.severity == Severity.LOW
    assert "parameterized query or orm binding detected" in validated.validation_reason.lower()


def test_sqli_hardcoded_static_query_false_positive_eliminated():
    """Scenario 1B: Static hardcoded query -> NEEDS_REVIEW, STATIC_SQL_LITERAL"""
    snippet = 'cursor.execute("SELECT id, name, role FROM roles WHERE is_active = 1")'
    finding = make_finding("SQLI-02", snippet, "CWE-89")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "STATIC_SQL_LITERAL"
    assert validated.severity == Severity.LOW


def test_sqli_untrusted_concat_true_positive_confirmed():
    """Scenario 1C: Dynamic f-string SQL query with user input -> CONFIRMED True Positive"""
    snippet = 'cursor.execute(f"SELECT * FROM users WHERE username = \'{request.form.get(\\"user\\")}\'")'
    finding = make_finding("SQLI-03", snippet, "CWE-89")
    finding.evidence.taint_path = ["request.form", "execute()"]
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-89 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 2. Reflected / DOM-based XSS (CWE-79)
# ==============================================================================
def test_xss_dompurify_sanitized_false_positive_eliminated():
    """Scenario 2A: DOMPurify.sanitize used -> Sanitized, non-exploitable"""
    snippet = 'document.getElementById("output").innerHTML = DOMPurify.sanitize(userContent);'
    finding = make_finding("XSS-01", snippet, "CWE-79")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "DOMPURIFY"
    assert validated.severity == Severity.LOW
    assert "sanitizer detected" in validated.validation_reason.lower()


def test_xss_json_stringify_structured_false_positive_eliminated():
    """Scenario 2B: JSON.stringify used -> Safe encoded context"""
    snippet = 'element.innerHTML = JSON.stringify(apiResponse);'
    finding = make_finding("XSS-02", snippet, "CWE-79")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "SAFE_ENCODED"


def test_xss_raw_untrusted_innerhtml_true_positive_confirmed():
    """Scenario 2C: Raw innerHTML assignment from URL location -> CONFIRMED"""
    snippet = 'document.getElementById("profile").innerHTML = location.search;'
    finding = make_finding("XSS-03", snippet, "CWE-79")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert validated.sanitizer_status == "none"
    assert "cwe-79 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 3. Operating System Command Injection (CWE-78)
# ==============================================================================
def test_cmdi_hardcoded_constant_false_positive_eliminated():
    """Scenario 3A: Constant string literal in shell=True -> Hardening recommendation only"""
    snippet = 'subprocess.Popen("git status", shell=True)'
    finding = make_finding("CMD-01", snippet, "CWE-78")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "STATIC_LITERAL"
    assert "hardcoded constant" in validated.validation_reason.lower()


def test_cmdi_interpolated_user_argument_true_positive_confirmed():
    """Scenario 3B: User-controlled parameter concatenated into shell=True -> CONFIRMED"""
    snippet = 'subprocess.Popen(f"ping -c 1 {request.args.get(\'host\')}", shell=True)'
    finding = make_finding("CMD-02", snippet, "CWE-78")
    finding.evidence.taint_path = ["request.args", "Popen"]
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-78 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 4. Path / Directory Traversal (CWE-22)
# ==============================================================================
def test_path_traversal_commonpath_guard_false_positive_eliminated():
    """Scenario 4A: os.path.commonpath boundary check -> Guarded, safe"""
    snippet = '''
    target = os.path.abspath(os.path.join(base_dir, user_file))
    if os.path.commonpath([base_dir, target]) == base_dir:
        with open(target, 'r') as f:
            return f.read()
    '''
    finding = make_finding("PATH-01", snippet, "CWE-22")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "PATH_CONTAINMENT_CHECK"
    assert validated.severity == Severity.LOW


def test_path_traversal_static_file_constant_false_positive_eliminated():
    """Scenario 4B: Constant static file path open() -> STATIC_FILE_PATH"""
    snippet = 'with open("/var/log/audit.log", "r") as f: data = f.read()'
    finding = make_finding("PATH-02", snippet, "CWE-22")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "STATIC_FILE_PATH"
    assert validated.severity == Severity.LOW


def test_path_traversal_unvalidated_concat_true_positive_confirmed():
    """Scenario 4C: Direct path concatenation with dot-dot traversal -> CONFIRMED"""
    snippet = 'file_data = open(UPLOAD_DIR + "/" + request.args.get("filename")).read()'
    finding = make_finding("PATH-03", snippet, "CWE-22")
    finding.evidence.taint_path = ["request.args", "open()"]
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-22 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 5. Server-Side Request Forgery (SSRF / CWE-918)
# ==============================================================================
def test_ssrf_hardcoded_api_endpoint_false_positive_eliminated():
    """Scenario 5A: requests.get() against hardcoded static API -> Not arbitrary SSRF"""
    snippet = 'resp = requests.get("https://api.github.com/status")'
    finding = make_finding("SSRF-01", snippet, "CWE-918")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "STATIC_URL_TARGET"
    assert validated.severity == Severity.LOW


def test_ssrf_domain_allowlist_check_false_positive_eliminated():
    """Scenario 5B: Target URL checked against allowed_domains allowlist -> Safe"""
    snippet = '''
    if target_url in allowed_domains:
        resp = requests.get(target_url)
    '''
    finding = make_finding("SSRF-02", snippet, "CWE-918")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "DOMAIN_ALLOWLIST"
    assert validated.severity == Severity.LOW


def test_ssrf_untrusted_destination_true_positive_confirmed():
    """Scenario 5C: Arbitrary user URL sent to requests.get() -> CONFIRMED"""
    snippet = 'target = request.args.get("webhook"); resp = requests.get(target)'
    finding = make_finding("SSRF-03", snippet, "CWE-918")
    finding.evidence.taint_path = ["request.args", "requests.get"]
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-918 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 6. Insecure Deserialization (CWE-502)
# ==============================================================================
def test_deserialization_safeloader_false_positive_eliminated():
    """Scenario 6A: yaml.SafeLoader detected -> Safe deserializer context"""
    snippet = 'data = yaml.load(raw_yaml_stream, Loader=yaml.SafeLoader)'
    finding = make_finding("DESER-01", snippet, "CWE-502")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "SAFE_LOADER"
    assert validated.severity == Severity.LOW


def test_deserialization_baseloader_not_automatically_vulnerable():
    """Scenario 6B: yaml.BaseLoader detected -> Basic types only, not arbitrary RCE"""
    snippet = 'config = yaml.load(input_stream, Loader=yaml.BaseLoader)'
    finding = make_finding("DESER-02", snippet, "CWE-502")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "BASE_LOADER"
    assert "not automatically cwe-502" in validated.validation_reason.lower()


def test_deserialization_unsafeloader_with_taint_true_positive_confirmed():
    """Scenario 6C: yaml.UnsafeLoader on untrusted data -> CONFIRMED"""
    snippet = 'data = yaml.load(request.data, Loader=yaml.UnsafeLoader)'
    finding = make_finding("DESER-03", snippet, "CWE-502")
    finding.evidence.taint_path = ["request.data", "yaml.load"]
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert validated.sanitizer_status == "NONE"
    assert "cwe-502 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 7. JavaScript Prototype Pollution (CWE-1321)
# ==============================================================================
def test_prototype_pollution_key_guard_false_positive_eliminated():
    """Scenario 7A: Key boundary check (!== '__proto__') -> Guarded, safe"""
    snippet = '''
    for (let key in source) {
        if (key !== '__proto__' && key !== 'constructor') {
            target[key] = source[key];
        }
    }
    '''
    finding = make_finding("PROTO-01", snippet, "CWE-1321")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "PROTOTYPE_GUARDED"
    assert validated.severity == Severity.LOW


def test_prototype_pollution_recursive_merge_true_positive_confirmed():
    """Scenario 7B: Recursive deep merge without key checks -> CONFIRMED"""
    snippet = '''
    function deepMerge(target, source) {
        for (let key of Object.keys(source)) {
            target[key] = source[key];
        }
    }
    '''
    finding = make_finding("PROTO-02", snippet, "CWE-1321")
    finding.evidence.taint_path = ["req.body", "deepMerge"]
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-1321 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 8. Server-Side Template Injection (SSTI / CWE-1336)
# ==============================================================================
def test_ssti_context_variable_binding_false_positive_eliminated():
    """Scenario 8A: Static template file with context kwargs -> Context binding, safe"""
    snippet = 'return render_template("profile.html", username=user_input, role=role)'
    finding = make_finding("SSTI-01", snippet, "CWE-1336")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "CONTEXT_VARIABLE_BINDING"
    assert validated.severity == Severity.LOW


def test_ssti_interpolated_template_string_true_positive_confirmed():
    """Scenario 8B: Dynamic f-string in render_template_string -> CONFIRMED"""
    snippet = 'template = f"Hello {request.args.get(\'name\')}"; return render_template_string(template)'
    finding = make_finding("SSTI-02", snippet, "CWE-1336")
    finding.evidence.taint_path = ["request.args", "render_template_string"]
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-1336 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 9. Regular Expression Denial of Service (ReDoS / CWE-1333)
# ==============================================================================
def test_redos_input_length_guard_false_positive_eliminated():
    """Scenario 9A: Input length constraint before regex execution -> Safe bound"""
    snippet = '''
    if len(user_text) < 100:
        match = re.match(r"^([a-zA-Z0-9]+)*$", user_text)
    '''
    finding = make_finding("REDOS-01", snippet, "CWE-1333")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "BOUNDED_EVALUATION"
    assert validated.severity == Severity.LOW


def test_redos_exponential_backtracking_true_positive_confirmed():
    """Scenario 9B: Catastrophic nested repetition evaluated on unbounded user input -> CONFIRMED"""
    snippet = 're.match(r"^(a+)+$", untrusted_payload)'
    finding = make_finding("REDOS-02", snippet, "CWE-1333")
    finding.evidence.taint_path = ["request.data", "re.match"]
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-1333 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 10. Permissive CORS Wildcard with Credentials (CWE-942)
# ==============================================================================
def test_cors_wildcard_without_credentials_false_positive_eliminated():
    """Scenario 10A: Public API wildcard origin without credentials -> Safe for public endpoints"""
    snippet = 'res.setHeader("Access-Control-Allow-Origin", "*"); res.setHeader("Content-Type", "application/json");'
    finding = make_finding("CORS-01", snippet, "CWE-942")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "PUBLIC_API_WILDCARD"
    assert validated.severity == Severity.LOW


def test_cors_wildcard_with_credentials_true_positive_confirmed():
    """Scenario 10B: Wildcard origin with credentials: true -> High risk exploit path (CONFIRMED)"""
    snippet = '''
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    '''
    finding = make_finding("CORS-02", snippet, "CWE-942")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-942 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 11. Weak Hashing / Deprecated Cryptographic Algorithm (CWE-327 / CWE-328)
# ==============================================================================
def test_weak_hash_for_cache_or_etag_false_positive_eliminated():
    """Scenario 11A: MD5 used for HTTP ETag or file cache key -> Non-security checksum"""
    snippet = 'etag = hashlib.md5(content_bytes).hexdigest()'
    finding = make_finding("HASH-01", snippet, "CWE-327")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "NON_CRYPTOGRAPHIC_CHECKSUM"
    assert validated.severity == Severity.LOW


def test_weak_hash_for_password_storage_true_positive_confirmed():
    """Scenario 11B: MD5 used for storing passwords -> Insecure crypto (CONFIRMED)"""
    snippet = 'password_hash = hashlib.md5(user_password.encode()).hexdigest()'
    finding = make_finding("HASH-02", snippet, "CWE-327")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-327 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 12. Open / Unvalidated HTTP Redirect (CWE-601)
# ==============================================================================
def test_open_redirect_relative_path_false_positive_eliminated():
    """Scenario 12A: Redirect strictly restricted to relative path -> Safe"""
    snippet = 'if target_url.startswith("/"): return redirect(target_url)'
    finding = make_finding("REDIR-01", snippet, "CWE-601")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "RELATIVE_REDIRECT_SAFE"
    assert validated.severity == Severity.LOW


def test_open_redirect_unvalidated_destination_true_positive_confirmed():
    """Scenario 12B: External redirect without host validation -> CONFIRMED"""
    snippet = 'next_page = request.args.get("return_to"); return redirect(next_page)'
    finding = make_finding("REDIR-02", snippet, "CWE-601")
    finding.evidence.taint_path = ["request.args", "redirect"]
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-601 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 13. Insecure Pseudo-Random Number Generator (CWE-338)
# ==============================================================================
def test_prng_math_random_for_ui_sampling_false_positive_eliminated():
    """Scenario 13A: Math.random used for non-security sampling -> Low priority, not false alarm"""
    snippet = 'const randomColor = themeColors[Math.floor(Math.random() * themeColors.length)];'
    finding = make_finding("PRNG-01", snippet, "CWE-338")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "NON_SECURITY_RANDOM"
    assert validated.severity == Severity.LOW


def test_prng_random_for_auth_token_true_positive_confirmed():
    """Scenario 13B: Weak random used to generate session/auth token -> CONFIRMED"""
    snippet = 'auth_token = "".join(random.choice(string.ascii_letters) for _ in range(32))'
    finding = make_finding("PRNG-02", snippet, "CWE-338")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-338 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 14. XML External Entity (XXE) Injection (CWE-611)
# ==============================================================================
def test_xxe_defusedxml_library_false_positive_eliminated():
    """Scenario 14A: defusedxml library employed -> XXE vectors fully disabled"""
    snippet = 'import defusedxml.ElementTree as ET; tree = ET.fromstring(xml_payload)'
    finding = make_finding("XXE-01", snippet, "CWE-611")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "ENTITIES_DISABLED"
    assert validated.severity == Severity.LOW


def test_xxe_entity_resolution_enabled_true_positive_confirmed():
    """Scenario 14B: XML parser with entity resolution active -> CONFIRMED"""
    snippet = 'parser = etree.XMLParser(resolve_entities=True); doc = etree.fromstring(untrusted_xml, parser)'
    finding = make_finding("XXE-02", snippet, "CWE-611")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-611 confirmed" in validated.validation_reason.lower()


# ==============================================================================
# 15. JWT Signature Validation Disabled ('none' Algorithm) (CWE-347)
# ==============================================================================
def test_jwt_algorithm_whitelist_enforced_false_positive_eliminated():
    """Scenario 15A: Explicit algorithm whitelist (HS256/RS256) -> Validated, safe"""
    snippet = 'payload = jwt.decode(token, secret_key, algorithms=["HS256", "RS256"])'
    finding = make_finding("JWT-01", snippet, "CWE-347")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.NEEDS_REVIEW.value
    assert validated.sanitizer_status == "ALGORITHM_ENFORCED"
    assert validated.severity == Severity.LOW


def test_jwt_explicit_none_algorithm_true_positive_confirmed():
    """Scenario 15B: JWT verification permits 'none' algorithm -> Critical vulnerability (CONFIRMED)"""
    snippet = 'payload = jwt.decode(token, algorithms=["none"], verify=False)'
    finding = make_finding("JWT-02", snippet, "CWE-347")
    validated = SASTContextValidator.validate_context(finding)

    assert validated.classification == FindingClassification.CONFIRMED.value
    assert "cwe-347 confirmed" in validated.validation_reason.lower()
