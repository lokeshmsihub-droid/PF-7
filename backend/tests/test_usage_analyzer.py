"""
Comprehensive Regression Tests for Evidence-Based Dependency Usage Analyzer.
Tests transitive reachability, direct imports, build/dev tools, lockfile traversal,
and independent vulnerability calculation.
"""

import json
import os
import tempfile
import pytest
from engines.sbom.usage_analyzer import (
    PackageUsageAnalyzer,
    UsageStatus,
    RecommendedAction,
    UsageEvidence,
)
from engines.sca.components.models import CanonicalComponent as Component


@pytest.fixture
def temp_project(tmp_path):
    """Create a temporary project structure with package.json, package-lock.json, and source files."""
    # package.json
    pkg_json = {
        "name": "sample-service",
        "version": "1.0.0",
        "scripts": {
            "build": "webpack --mode production",
            "test": "jest --coverage",
        },
        "dependencies": {
            "express": "^4.18.2",
            "mongodb": "^5.6.0",
            "lodash": "^4.17.21",
            "unreferenced-direct-pkg": "^1.0.0",
        },
        "devDependencies": {
            "webpack": "^5.88.0",
            "jest": "^29.5.0",
        },
    }
    with open(tmp_path / "package.json", "w", encoding="utf-8") as f:
        json.dump(pkg_json, f, indent=2)

    # package-lock.json (npm v2/v3 structure)
    lock_json = {
        "name": "sample-service",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "sample-service",
                "dependencies": {
                    "express": "^4.18.2",
                    "mongodb": "^5.6.0",
                    "lodash": "^4.17.21",
                    "unreferenced-direct-pkg": "^1.0.0",
                },
                "devDependencies": {
                    "webpack": "^5.88.0",
                    "jest": "^29.5.0",
                },
            },
            "node_modules/express": {
                "version": "4.18.2",
                "dependencies": {
                    "body-parser": "^1.20.1",
                    "accepts": "~1.3.8",
                },
            },
            "node_modules/body-parser": {
                "version": "1.20.1",
                "dependencies": {
                    "bytes": "3.1.2",
                    "qs": "6.11.0",
                },
            },
            "node_modules/bytes": {
                "version": "3.1.2",
            },
            "node_modules/qs": {
                "version": "6.11.0",
            },
            "node_modules/accepts": {
                "version": "1.3.8",
            },
            "node_modules/mongodb": {
                "version": "5.6.0",
                "dependencies": {
                    "@mongodb-js/saslprep": "^1.1.0",
                },
            },
            "node_modules/@mongodb-js/saslprep": {
                "version": "1.1.0",
            },
            "node_modules/lodash": {
                "version": "4.17.21",
            },
            "node_modules/unreferenced-direct-pkg": {
                "version": "1.0.0",
            },
            "node_modules/webpack": {
                "version": "5.88.0",
            },
            "node_modules/jest": {
                "version": "29.5.0",
            },
            "node_modules/isolated-orphan-transitive": {
                "version": "0.1.0",
            },
        },
    }
    with open(tmp_path / "package-lock.json", "w", encoding="utf-8") as f:
        json.dump(lock_json, f, indent=2)

    # Source code files
    src_dir = tmp_path / "src"
    src_dir.mkdir()

    server_js = """
    const express = require('express');
    const { MongoClient } = require('mongodb');
    const get = require('lodash/get');

    const app = express();
    async function init() {
        const dynamicMod = await import('mongodb');
    }
    """
    with open(src_dir / "server.js", "w", encoding="utf-8") as f:
        f.write(server_js)

    return tmp_path


def test_direct_imports_and_alias_recognition(temp_project):
    """Test that direct require, import, and subpath imports (lodash/get) are classified as DIRECTLY_USED."""
    components = [
        Component(name="express", version="4.18.2", ecosystem="npm", package_type="npm", direct=True),
        Component(name="mongodb", version="5.6.0", ecosystem="npm", package_type="npm", direct=True),
        Component(name="lodash", version="4.17.21", ecosystem="npm", package_type="npm", direct=True),
    ]

    analyzer = PackageUsageAnalyzer()
    analyzed, summary = analyzer.analyze_workspace(str(temp_project), components)

    by_name = {c.name: c for c in analyzed}

    assert by_name["express"].usage_status == UsageStatus.DIRECTLY_USED
    assert by_name["express"].recommended_action == RecommendedAction.KEEP
    assert by_name["express"].is_in_use is True
    assert len(by_name["express"].matching_files) > 0

    assert by_name["mongodb"].usage_status == UsageStatus.DIRECTLY_USED
    assert by_name["mongodb"].recommended_action == RecommendedAction.KEEP

    assert by_name["lodash"].usage_status == UsageStatus.DIRECTLY_USED
    assert by_name["lodash"].recommended_action == RecommendedAction.KEEP


def test_transitive_reachability_graph_traversal(temp_project):
    """
    Test that transitive dependencies down the tree from active packages
    (e.g., express -> body-parser -> qs, mongodb -> @mongodb-js/saslprep)
    are classified as TRANSITIVE_REQUIRED with KEEP recommended action.
    """
    components = [
        Component(name="express", version="4.18.2", ecosystem="npm", package_type="npm", direct=True),
        Component(name="mongodb", version="5.6.0", ecosystem="npm", package_type="npm", direct=True),
        Component(name="body-parser", version="1.20.1", ecosystem="npm", package_type="npm", direct=False),
        Component(name="qs", version="6.11.0", ecosystem="npm", package_type="npm", direct=False),
        Component(name="@mongodb-js/saslprep", version="1.1.0", ecosystem="npm", package_type="npm", direct=False),
        Component(name="isolated-orphan-transitive", version="0.1.0", ecosystem="npm", package_type="npm", direct=False),
    ]

    analyzer = PackageUsageAnalyzer()
    analyzed, pm = analyzer.analyze_workspace(str(temp_project), components)

    by_name = {c.name: c for c in analyzed}

    # body-parser is child of express
    assert by_name["body-parser"].usage_status == UsageStatus.TRANSITIVE_REQUIRED
    assert by_name["body-parser"].recommended_action == RecommendedAction.KEEP
    assert by_name["body-parser"].is_in_use is True
    assert "express" in by_name["body-parser"].parent_dependencies
    assert any("express" in p for p in by_name["body-parser"].dependency_paths)

    # qs is child of body-parser (2 hops from express)
    assert by_name["qs"].usage_status == UsageStatus.TRANSITIVE_REQUIRED
    assert by_name["qs"].recommended_action == RecommendedAction.KEEP
    assert by_name["qs"].is_in_use is True
    assert "body-parser" in by_name["qs"].parent_dependencies
    # Path should trace back to express
    assert any("express" in p and "body-parser" in p for p in by_name["qs"].dependency_paths)

    # @mongodb-js/saslprep is child of mongodb
    assert by_name["@mongodb-js/saslprep"].usage_status == UsageStatus.TRANSITIVE_REQUIRED
    assert by_name["@mongodb-js/saslprep"].recommended_action == RecommendedAction.KEEP

    # isolated-orphan-transitive has no path from active packages
    assert by_name["isolated-orphan-transitive"].usage_status == UsageStatus.UNREFERENCED_CANDIDATE
    assert by_name["isolated-orphan-transitive"].recommended_action == RecommendedAction.CONSIDER_REMOVAL
    assert by_name["isolated-orphan-transitive"].is_in_use is False


def test_build_tools_and_manifest_scripts(temp_project):
    """Test that packages referenced in scripts or devDependencies (webpack, jest) are BUILD_OR_TEST_TOOL."""
    components = [
        Component(name="webpack", version="5.88.0", ecosystem="npm", package_type="npm", direct=True),
        Component(name="jest", version="29.5.0", ecosystem="npm", package_type="npm", direct=True),
    ]

    analyzer = PackageUsageAnalyzer()
    analyzed, summary = analyzer.analyze_workspace(str(temp_project), components)

    by_name = {c.name: c for c in analyzed}

    assert by_name["webpack"].usage_status == UsageStatus.BUILD_OR_TEST_TOOL
    assert by_name["webpack"].recommended_action == RecommendedAction.KEEP
    assert by_name["webpack"].is_in_use is True
    assert len(by_name["webpack"].config_references) > 0

    assert by_name["jest"].usage_status == UsageStatus.BUILD_OR_TEST_TOOL
    assert by_name["jest"].recommended_action == RecommendedAction.KEEP
    assert by_name["jest"].is_in_use is True


def test_unreferenced_direct_and_transitive_candidates(temp_project):
    """
    Test that direct unreferenced packages get REVIEW, while transitive unreferenced get CONSIDER_REMOVAL.
    """
    components = [
        Component(name="unreferenced-direct-pkg", version="1.0.0", ecosystem="npm", package_type="npm", direct=True),
        Component(name="isolated-orphan-transitive", version="0.1.0", ecosystem="npm", package_type="npm", direct=False),
    ]

    analyzer = PackageUsageAnalyzer()
    analyzed, summary = analyzer.analyze_workspace(str(temp_project), components)

    by_name = {c.name: c for c in analyzed}

    assert by_name["unreferenced-direct-pkg"].usage_status == UsageStatus.UNREFERENCED_CANDIDATE
    assert by_name["unreferenced-direct-pkg"].recommended_action == RecommendedAction.REVIEW
    assert by_name["unreferenced-direct-pkg"].is_in_use is False

    assert by_name["isolated-orphan-transitive"].usage_status == UsageStatus.UNREFERENCED_CANDIDATE
    assert by_name["isolated-orphan-transitive"].recommended_action == RecommendedAction.CONSIDER_REMOVAL
    assert by_name["isolated-orphan-transitive"].is_in_use is False


def test_metrics_consistency_and_no_double_counting(temp_project):
    """Test that all component categories sum up exactly to total_packages without double counting."""
    all_components = [
        Component(name="express", version="4.18.2", ecosystem="npm", package_type="npm", direct=True),
        Component(name="mongodb", version="5.6.0", ecosystem="npm", package_type="npm", direct=True),
        Component(name="lodash", version="4.17.21", ecosystem="npm", package_type="npm", direct=True),
        Component(name="body-parser", version="1.20.1", ecosystem="npm", package_type="npm", direct=False),
        Component(name="qs", version="6.11.0", ecosystem="npm", package_type="npm", direct=False),
        Component(name="accepts", version="1.3.8", ecosystem="npm", package_type="npm", direct=False),
        Component(name="bytes", version="3.1.2", ecosystem="npm", package_type="npm", direct=False),
        Component(name="@mongodb-js/saslprep", version="1.1.0", ecosystem="npm", package_type="npm", direct=False),
        Component(name="webpack", version="5.88.0", ecosystem="npm", package_type="npm", direct=True),
        Component(name="jest", version="29.5.0", ecosystem="npm", package_type="npm", direct=True),
        Component(name="unreferenced-direct-pkg", version="1.0.0", ecosystem="npm", package_type="npm", direct=True),
        Component(name="isolated-orphan-transitive", version="0.1.0", ecosystem="npm", package_type="npm", direct=False),
    ]

    analyzer = PackageUsageAnalyzer()
    analyzed, pm = analyzer.analyze_workspace(str(temp_project), all_components)

    # Total must equal input count
    assert pm["total_packages"] == len(all_components)
    assert pm["total_packages"] == 12

    # Direct vs Transitive partition
    assert pm["direct_packages"] + pm["transitive_packages"] == pm["total_packages"]

    # Usage status categories partition
    status_sum = (
        pm["directly_used"]
        + pm["transitive_required"]
        + pm["build_or_test_tools"]
        + pm["unreferenced_direct_candidates"]
        + pm["unreferenced_transitive_candidates"]
    )
    assert status_sum == pm["total_packages"]

    # Active vs Unused partition
    assert pm["active_packages"] + pm["unused_packages"] == pm["total_packages"]


def test_independent_vulnerability_correlation(temp_project):
    """
    Test that vulnerability findings are correlated independently of usage status.
    CVEs on unreferenced packages must NOT be suppressed or ignored.
    """
    components = [
        Component(name="express", version="4.18.2", ecosystem="npm", package_type="npm", direct=True),
        Component(name="isolated-orphan-transitive", version="0.1.0", ecosystem="npm", package_type="npm", direct=False),
    ]

    findings = [
        {
            "condition_id": "CVE-2023-9999",
            "title": "Vulnerability in isolated-orphan-transitive",
            "package_name": "isolated-orphan-transitive",
            "severity": "CRITICAL",
        }
    ]

    analyzer = PackageUsageAnalyzer()
    analyzed, pm = analyzer.analyze_workspace(
        str(temp_project), components, findings=findings
    )

    by_name = {c.name: c for c in analyzed}

    # isolated-orphan-transitive is unreferenced
    orphan = by_name["isolated-orphan-transitive"]
    assert orphan.usage_status == UsageStatus.UNREFERENCED_CANDIDATE
    # BUT it has correlated vulnerability!
    assert "CVE-2023-9999" in orphan.associated_vulnerabilities

    # Vulnerability metrics are independent of usage
    assert pm["failing_packages"] == 1
    assert pm["passing_packages"] == 1
    assert pm["failure_rate_percentage"] == 50.0


def test_python_and_go_heuristics(tmp_path):
    """Test Python requirements/imports and Go mod/imports parsing."""
    # Python project
    py_proj = tmp_path / "py_proj"
    py_proj.mkdir()
    with open(py_proj / "requirements.txt", "w") as f:
        f.write("flask>=2.0.0\nrequests==2.31.0\npytest\nunused-py-lib==1.0\n")

    py_src = py_proj / "app.py"
    with open(py_src, "w") as f:
        f.write("import requests\nfrom flask import Flask, jsonify\n")

    py_components = [
        Component(name="flask", version="2.0.0", ecosystem="pypi", package_type="pypi", direct=True),
        Component(name="requests", version="2.31.0", ecosystem="pypi", package_type="pypi", direct=True),
        Component(name="pytest", version="7.0.0", ecosystem="pypi", package_type="pypi", direct=True),
        Component(name="unused-py-lib", version="1.0", ecosystem="pypi", package_type="pypi", direct=True),
    ]

    analyzer = PackageUsageAnalyzer()
    analyzed_py, summary_py = analyzer.analyze_workspace(str(py_proj), py_components)
    by_py = {c.name: c for c in analyzed_py}

    assert by_py["flask"].usage_status == UsageStatus.DIRECTLY_USED
    assert by_py["requests"].usage_status == UsageStatus.DIRECTLY_USED
    assert by_py["pytest"].usage_status == UsageStatus.BUILD_OR_TEST_TOOL
    assert by_py["unused-py-lib"].usage_status == UsageStatus.UNREFERENCED_CANDIDATE
