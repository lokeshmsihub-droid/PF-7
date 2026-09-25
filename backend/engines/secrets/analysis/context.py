"""
Context Classifier for Detected Secrets.
Categorizes findings into Test Fixtures, Development Configs, and Production Secrets.
"""
from typing import List, Tuple
from app.models.canonical_finding import Severity

TEST_PATH_INDICATORS = [
    "test/", "tests/", "spec/", "__tests__/", "testdata/", "fixture", "mock", "config/env/test"
]

DEV_PATH_INDICATORS = [
    "config/env/development.js", "config/development.", ".env.development", "env.dev", "local.env"
]


class SecretContextClassifier:
    @staticmethod
    def classify(file_path: str) -> Tuple[str, List[str]]:
        """
        Returns (context_type, tags)
        context_type: "TEST_FIXTURE", "DEV_CONFIG", or "PRODUCTION"
        """
        p_lower = file_path.lower()

        # 1. Test Fixtures
        test_extensions = (
            ".test.ts", ".test.js", ".test.tsx", ".test.jsx",
            ".spec.ts", ".spec.js", ".spec.tsx", ".spec.jsx",
            "_test.go", "_test.py", "test.py"
        )
        if (
            any(t in p_lower for t in TEST_PATH_INDICATORS)
            or any(p_lower.endswith(ext) for ext in test_extensions)
            or "/test." in p_lower
            or "test_" in p_lower
        ):
            return "TEST_FIXTURE", ["TEST_FIXTURE"]

        # 2. Development Environment Configs
        if any(d in p_lower for d in DEV_PATH_INDICATORS):
            return "DEV_CONFIG", ["DEV_CONFIG"]

        return "PRODUCTION", ["PRODUCTION"]
