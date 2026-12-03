import tempfile
from pathlib import Path
import pytest

from engines.sast.engine import NativeSASTEngine
from engines.iac.engine import NativeIaCEngine
from engines.container.vulnerability.database import ContainerVulnerabilityDB
from engines.sca.advisory import AdvisoryDatabase


def test_php2shell_sast_detection():
    """Verify SAST engine detects PHP2Shell upload progress exposure and PHP webshells."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)

        # 1. PHP file with PHP2Shell upload progress vector
        php_file = tmp_path / "upload_handler.php"
        php_file.write_text(
            "<?php\n"
            "ini_set('session.upload_progress.enabled', '1');\n"
            "ini_set('session.upload_progress.cleanup', '0');\n"
            "session_start();\n"
        )

        # 2. PHP file with direct shell execution sink
        shell_file = tmp_path / "cmd.php"
        shell_file.write_text(
            "<?php\n"
            "$cmd = $_GET['c'];\n"
            "system($_GET['c']);\n"
        )

        # 3. PHP ini configuration file
        ini_file = tmp_path / "php.ini"
        ini_file.write_text(
            "[Session]\n"
            "session.upload_progress.enabled = On\n"
            "session.upload_progress.cleanup = Off\n"
        )

        sast = NativeSASTEngine()
        result = sast.analyze(tmpdir)

        rule_ids = [f.get("rule_id") for f in result.raw_findings]
        assert "php2shell-session-upload-progress-rce" in rule_ids
        assert "php-arbitrary-command-execution-shell" in rule_ids

        # Check severity is CRITICAL
        php2shell_findings = [f for f in result.raw_findings if f.get("rule_id") == "php2shell-session-upload-progress-rce"]
        assert all(f.get("severity") == "CRITICAL" for f in php2shell_findings)


def test_php2shell_dockerfile_iac_detection():
    """Verify IaC engine detects Dockerfiles with unpatched PHP base images."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        dockerfile = tmp_path / "Dockerfile"
        dockerfile.write_text(
            "FROM php:8.2-fpm\n"
            "USER www-data\n"
            "EXPOSE 9000\n"
        )

        iac = NativeIaCEngine()
        result = iac.analyze(tmpdir)

        check_ids = [f.get("check_id") if isinstance(f, dict) else f.check_id for f in result.raw_findings]
        assert "CKV_DOCKER_99" in check_ids

        vuln_finding = next(f for f in result.raw_findings if (f.get("check_id") if isinstance(f, dict) else f.check_id) == "CKV_DOCKER_99")
        severity = vuln_finding.get("severity") if isinstance(vuln_finding, dict) else vuln_finding.severity
        title = vuln_finding.get("title") if isinstance(vuln_finding, dict) else vuln_finding.title
        assert severity == "CRITICAL"
        assert "PHP2Shell" in title


def test_php2shell_container_vulnerability_db():
    """Verify Container DB indexes CVE-2026-109618 for Alpine and Debian."""
    alpine_advisories = ContainerVulnerabilityDB.find_advisories_for_package("php", "alpine")
    assert any(a.cve_id == "CVE-2026-109618" for a in alpine_advisories)

    debian_advisories = ContainerVulnerabilityDB.find_advisories_for_package("php", "debian")
    assert any(a.cve_id == "CVE-2026-109618" for a in debian_advisories)


def test_php2shell_sca_advisories():
    """Verify SCA advisory catalog indexes CVE-2026-109618 and CVE-2026-109619."""
    sca_db = AdvisoryDatabase()
    advisories = sca_db.lookup("packagist", "php")
    cve_ids = [a.cve_id for a in advisories]
    assert "CVE-2026-109618" in cve_ids
    assert "CVE-2026-109619" in cve_ids
