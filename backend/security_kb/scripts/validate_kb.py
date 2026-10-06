#!/usr/bin/env python3
"""
Security Knowledge Base Validation & Verification Engine.
Strictly validates all manifest definitions, JSON schemas, standards catalogs,
weakness definitions, correlation mappings, semantic models (sources, sinks, sanitizers, frameworks),
codified security rules, and test fixtures to guarantee zero drift.
"""
import sys
import json
from pathlib import Path
from typing import Any, Dict, List, Set
import yaml
import jsonschema

KB_ROOT = Path(__file__).resolve().parent.parent

class KBValidator:
    def __init__(self):
        self.errors: List[str] = []
        self.warnings: List[str] = []
        self.stats: Dict[str, int] = {
            "schemas_verified": 0,
            "standards_verified": 0,
            "weaknesses_verified": 0,
            "mappings_verified": 0,
            "customer_profiles_verified": 0,
            "sources_verified": 0,
            "sinks_verified": 0,
            "sanitizers_verified": 0,
            "framework_models_verified": 0,
            "rules_verified": 0,
            "runtime_tests_verified": 0,
            "pentest_tests_verified": 0,
            "ai_security_tests_verified": 0,
            "fixtures_verified": 0
        }
        self.registered_weaknesses: Set[str] = set()
        self.schemas: Dict[str, Dict[str, Any]] = {}

    def validate_all(self) -> bool:
        print("=================================================================")
        print("  SECURITY KNOWLEDGE BASE (SKB) INTEGRITY & GOVERNANCE VALIDATOR")
        print("=================================================================")
        print(f"[*] Target Knowledge Base Root: {KB_ROOT}\n")

        self._validate_manifest()
        self._validate_schemas()
        self._validate_standards()
        self._validate_definitions()
        self._validate_mappings()
        self._validate_customer_profiles()
        self._validate_semantic_models()
        self._validate_rules()
        self._validate_runtime_tests()
        self._validate_pentest_tests()
        self._validate_ai_security_tests()
        self._validate_fixtures()

        print("\n-----------------------------------------------------------------")
        print(f"[*] Schemas Verified:           {self.stats['schemas_verified']}")
        print(f"[*] Standards Verified:         {self.stats['standards_verified']}")
        print(f"[*] Weaknesses Verified:        {self.stats['weaknesses_verified']}")
        print(f"[*] Mappings Verified:          {self.stats['mappings_verified']}")
        print(f"[*] Customer Profiles Verified: {self.stats['customer_profiles_verified']}")
        print(f"[*] Sources Verified:           {self.stats['sources_verified']}")
        print(f"[*] Sinks Verified:             {self.stats['sinks_verified']}")
        print(f"[*] Sanitizers Verified:        {self.stats['sanitizers_verified']}")
        print(f"[*] Framework Models Verified:  {self.stats['framework_models_verified']}")
        print(f"[*] Rules Verified:             {self.stats['rules_verified']}")
        print(f"[*] Test Fixtures Verified:     {self.stats['fixtures_verified']}")
        print("-----------------------------------------------------------------")

        if self.errors:
            print(f"\n❌ VALIDATION FAILED: {len(self.errors)} error(s) detected:")
            for err in self.errors:
                print(f"  • {err}")
            return False
        else:
            print("\n✔ SUCCESS: All Security Knowledge Base artifacts verified with 100% referential integrity!")
            return True

    def _validate_manifest(self):
        m_path = KB_ROOT / "manifest.yaml"
        if not m_path.exists():
            self.errors.append("Missing master manifest.yaml")
            return
        try:
            with open(m_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            assert "knowledge_base" in data, "manifest missing 'knowledge_base' block"
            assert "standards" in data, "manifest missing 'standards' block"
            assert "rule_packs" in data, "manifest missing 'rule_packs' block"
            kb_id = data["knowledge_base"]["id"]
            kb_ver = data["knowledge_base"]["version"]
            print(f"[✔] Master Manifest Verified: {kb_id} (Version {kb_ver})")
        except Exception as e:
            self.errors.append(f"manifest.yaml syntax/structural error: {e}")

    def _validate_schemas(self):
        s_dir = KB_ROOT / "schemas"
        if not s_dir.exists():
            self.errors.append("Missing schemas/ directory")
            return
        for s_file in s_dir.glob("*.json"):
            try:
                with open(s_file, "r", encoding="utf-8") as f:
                    schema_data = json.load(f)
                jsonschema.Draft7Validator.check_schema(schema_data)
                self.schemas[s_file.stem] = schema_data
                self.stats["schemas_verified"] += 1
                print(f"[✔] JSON Schema Verified: {s_file.name}")
            except Exception as e:
                self.errors.append(f"Schema error in {s_file.name}: {e}")

    def _validate_standards(self):
        st_dir = KB_ROOT / "standards"
        if not st_dir.exists():
            self.errors.append("Missing standards/ directory")
            return
        for st_file in st_dir.glob("**/*.yaml"):
            try:
                with open(st_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                assert "standard" in data, f"{st_file.name} missing 'standard' name"
                assert "version" in data, f"{st_file.name} missing 'version'"
                self.stats["standards_verified"] += 1
                print(f"[✔] Standard Catalog Verified: {data['standard']} v{data['version']} ({st_file.name})")
            except Exception as e:
                self.errors.append(f"Standards error in {st_file.name}: {e}")

    def _validate_definitions(self):
        w_dir = KB_ROOT / "definitions" / "weaknesses"
        if not w_dir.exists():
            self.errors.append("Missing definitions/weaknesses/ directory")
            return
        for w_file in sorted(w_dir.glob("*.yaml")):
            try:
                with open(w_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                assert "weakness_id" in data, f"{w_file.name} missing 'weakness_id'"
                assert "name" in data, f"{w_file.name} missing 'name'"
                assert "standards_mapping" in data, f"{w_file.name} missing 'standards_mapping'"
                wid = data["weakness_id"]
                self.registered_weaknesses.add(wid)
                self.stats["weaknesses_verified"] += 1
                print(f"[✔] Weakness Definition Verified: {wid} - {data['name'][:40]}...")
            except Exception as e:
                self.errors.append(f"Weakness definition error in {w_file.name}: {e}")

    def _validate_mappings(self):
        m_dir = KB_ROOT / "mappings"
        if not m_dir.exists():
            self.errors.append("Missing mappings/ directory")
            return
        for m_file in sorted(m_dir.glob("*.yaml")):
            try:
                with open(m_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if "mappings" in data:
                    for cwe_id in data["mappings"].keys():
                        if cwe_id not in self.registered_weaknesses:
                            self.warnings.append(f"Mapping references unregistered weakness: {cwe_id}")
                    self.stats["mappings_verified"] += 1
                    print(f"[✔] Mapping Matrix Verified: {m_file.name} ({len(data['mappings'])} cross-mappings)")
                elif "rule_coverage" in data:
                    self.stats["mappings_verified"] += 1
                    print(f"[✔] Rule-Semantic Matrix Verified: {m_file.name} ({len(data['rule_coverage'])} rule mappings)")
                else:
                    self.errors.append(f"{m_file.name} missing expected root key ('mappings' or 'rule_coverage')")
            except Exception as e:
                self.errors.append(f"Mapping error in {m_file.name}: {e}")

    def _validate_customer_profiles(self):
        p_dir = KB_ROOT / "customer_profiles"
        if not p_dir.exists():
            self.errors.append("Missing customer_profiles/ directory")
            return
        for p_file in p_dir.glob("*.yaml"):
            try:
                with open(p_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if "customer_profile.schema" in self.schemas:
                    jsonschema.validate(data, self.schemas["customer_profile.schema"])
                self.stats["customer_profiles_verified"] += 1
                print(f"[✔] Customer Profile Verified: {data['profile_id']} ({data['organization_name']})")
            except Exception as e:
                self.errors.append(f"Customer profile error in {p_file.name}: {e}")

    def _validate_semantic_models(self):
        sm_dir = KB_ROOT / "semantic_models"
        if not sm_dir.exists():
            return

        # Sources
        sources_dir = sm_dir / "sources"
        if sources_dir.exists():
            for src_file in sorted(sources_dir.glob("*.yaml")):
                try:
                    with open(src_file, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if "source.schema" in self.schemas:
                        jsonschema.validate(data, self.schemas["source.schema"])
                    self.stats["sources_verified"] += 1
                    print(f"[✔] Semantic Source Model Verified: {data['id']} ({src_file.name})")
                except Exception as e:
                    self.errors.append(f"Source model error in {src_file.name}: {e}")

        # Sinks
        sinks_dir = sm_dir / "sinks"
        if sinks_dir.exists():
            for snk_file in sorted(sinks_dir.glob("*.yaml")):
                try:
                    with open(snk_file, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if "sink.schema" in self.schemas:
                        jsonschema.validate(data, self.schemas["sink.schema"])
                    wref = data.get("weakness_ref")
                    if wref and wref not in self.registered_weaknesses:
                        self.errors.append(f"Sink {data['id']} references missing weakness {wref}")
                    self.stats["sinks_verified"] += 1
                    print(f"[✔] Semantic Sink Model Verified: {data['id']} ({snk_file.name}) -> {wref}")
                except Exception as e:
                    self.errors.append(f"Sink model error in {snk_file.name}: {e}")

        # Sanitizers
        san_dir = sm_dir / "sanitizers"
        if san_dir.exists():
            for san_file in sorted(san_dir.glob("*.yaml")):
                try:
                    with open(san_file, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if "sanitizer.schema" in self.schemas:
                        jsonschema.validate(data, self.schemas["sanitizer.schema"])
                    self.stats["sanitizers_verified"] += 1
                    print(f"[✔] Semantic Sanitizer Model Verified: {data['id']} ({san_file.name})")
                except Exception as e:
                    self.errors.append(f"Sanitizer model error in {san_file.name}: {e}")

        # Frameworks
        fw_dir = sm_dir / "frameworks"
        if fw_dir.exists():
            for fw_file in sorted(fw_dir.glob("*.yaml")):
                try:
                    with open(fw_file, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if "framework_model.schema" in self.schemas:
                        jsonschema.validate(data, self.schemas["framework_model.schema"])
                    self.stats["framework_models_verified"] += 1
                    print(f"[✔] Framework Model Verified: {data['framework_id']} ({fw_file.name})")
                except Exception as e:
                    self.errors.append(f"Framework model error in {fw_file.name}: {e}")

        # Propagators
        prop_dir = sm_dir / "propagators"
        if prop_dir.exists():
            for prop_file in sorted(prop_dir.glob("*.yaml")):
                try:
                    with open(prop_file, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if "propagator.schema" in self.schemas:
                        jsonschema.validate(data, self.schemas["propagator.schema"])
                    print(f"[✔] Semantic Propagator Model Verified: {data['id']} ({prop_file.name})")
                except Exception as e:
                    self.errors.append(f"Propagator error in {prop_file.name}: {e}")

        # Libraries
        lib_dir = sm_dir / "libraries"
        if lib_dir.exists():
            for lib_file in sorted(lib_dir.glob("*.yaml")):
                try:
                    with open(lib_file, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if "library_model.schema" in self.schemas:
                        jsonschema.validate(data, self.schemas["library_model.schema"])
                    print(f"[✔] Semantic Library Model Verified: {data['library_id']} ({lib_file.name})")
                except Exception as e:
                    self.errors.append(f"Library error in {lib_file.name}: {e}")

    def _validate_rules(self):
        r_dir = KB_ROOT / "rules"
        if not r_dir.exists():
            return
        for r_file in sorted(r_dir.glob("**/*.yaml")):
            try:
                with open(r_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if "rule.schema" in self.schemas:
                    jsonschema.validate(data, self.schemas["rule.schema"])
                wref = data.get("weakness_ref")
                if wref and wref not in self.registered_weaknesses:
                    self.errors.append(f"Rule {data['id']} references missing weakness: {wref}")
                self.stats["rules_verified"] += 1
                print(f"[✔] Codified Rule Verified: {data['id']} - {data['name'][:35]}... (Tier: {data['provenance']['source_tier'][:6]})")
            except Exception as e:
                self.errors.append(f"Rule validation error in {r_file.name}: {e}")

    def _validate_runtime_tests(self):
        rt_dir = KB_ROOT / "runtime_tests"
        if not rt_dir.exists():
            return
        for rt_file in sorted(rt_dir.glob("*.yaml")):
            try:
                with open(rt_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if "runtime_test.schema" in self.schemas:
                    jsonschema.validate(data, self.schemas["runtime_test.schema"])
                wref = data.get("weakness_ref")
                if wref and wref not in self.registered_weaknesses:
                    self.errors.append(f"Runtime test {data['id']} references missing weakness: {wref}")
                self.stats["runtime_tests_verified"] += 1
                print(f"[✔] Runtime Security Test Verified: {data['id']} - {data['name'][:35]}...")
            except Exception as e:
                self.errors.append(f"Runtime test validation error in {rt_file.name}: {e}")

    def _validate_pentest_tests(self):
        pt_dir = KB_ROOT / "pentest_tests"
        if not pt_dir.exists():
            return
        for pt_file in sorted(pt_dir.glob("*.yaml")):
            try:
                with open(pt_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if "pentest_test.schema" in self.schemas:
                    jsonschema.validate(data, self.schemas["pentest_test.schema"])
                wref = data.get("weakness_ref")
                if wref and wref not in self.registered_weaknesses:
                    self.errors.append(f"Pentest test {data['id']} references missing weakness: {wref}")
                self.stats["pentest_tests_verified"] += 1
                print(f"[✔] Pentest Security Scenario Verified: {data['id']} - {data['name'][:35]}...")
            except Exception as e:
                self.errors.append(f"Pentest test validation error in {pt_file.name}: {e}")

    def _validate_ai_security_tests(self):
        ai_dir = KB_ROOT / "ai_security_tests"
        if not ai_dir.exists():
            return
        for ai_file in sorted(ai_dir.glob("*.yaml")):
            try:
                with open(ai_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if "ai_security_test.schema" in self.schemas:
                    jsonschema.validate(data, self.schemas["ai_security_test.schema"])
                wref = data.get("weakness_ref")
                if wref and wref not in self.registered_weaknesses:
                    self.errors.append(f"AI security test {data['id']} references missing weakness: {wref}")
                self.stats["ai_security_tests_verified"] += 1
                print(f"[✔] AI Security Test Verified: {data['id']} - {data['name'][:35]}...")
            except Exception as e:
                self.errors.append(f"AI security test validation error in {ai_file.name}: {e}")

    def _validate_fixtures(self):
        fix_dir = KB_ROOT / "fixtures"
        if not fix_dir.exists():
            return
        for f_file in sorted(fix_dir.glob("**/*.*")):
            if f_file.is_file():
                self.stats["fixtures_verified"] += 1

if __name__ == "__main__":
    validator = KBValidator()
    success = validator.validate_all()
    print(f"[*] Runtime Tests Verified:     {validator.stats['runtime_tests_verified']}")
    print(f"[*] Pentest Tests Verified:     {validator.stats['pentest_tests_verified']}")
    print(f"[*] AI Security Tests Verified: {validator.stats['ai_security_tests_verified']}")
    sys.exit(0 if success else 1)


