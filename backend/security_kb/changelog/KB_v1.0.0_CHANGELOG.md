# Security Knowledge Base Changelog — Version 1.2.0

**Effective Date:** 2026-09-25  
**Governance Authority:** Chief Information Security Officer (CISO) / AppSec Architecture Group  
**Status:** APPROVED & RELEASED  
**Release Track:** Phase 2.5 Semantic Hardening & Behavioral Quality Baseline  
**Standards Baseline:**
- **MITRE CWE:** Version 4.20 (Released April 30, 2026)
- **OWASP Top 10:** Version 2025 (Current Primary) with 2021 Legacy Reference Mapping
- **OWASP ASVS:** Version 5.0.0 (Stable Reference)
- **OWASP WSTG:** Version 4.2 (Versioned Release)
- **OWASP API Security Top 10:** Version 2023 (Versioned Release)
- **NIST SSDF:** Version 1.1 (NIST Special Publication 800-218)

---

## 1. Scope of Release: Phase 2.5 Semantic Hardening & Operational Readiness

This release hardens the Security Knowledge Base (SKB) with the complete semantic modeling infrastructure necessary for deep, deterministic application analysis without engine hardcoding.

### Key Deliverables:

1. **Propagator Models Layer (`semantic_models/propagators/`)**:
   - `assignments.yaml` (`PROP-ASSIGN`): Variable declarations, assignments, and multi-step aliases (`const b = a; const c = b`).
   - `function_calls.yaml` (`PROP-CALLS`): Callee argument-to-parameter propagation.
   - `returns.yaml` (`PROP-RETURNS`): Return value to call site assignment & Promise awaiting.
   - `object_properties.yaml` (`PROP-OBJPROP`): Property mutation, field access (`req.body.user.id`), and spread operators.
   - `arrays.yaml` (`PROP-ARRAYS`): Array indexing, `Array.map` transformations, and spread elements.
   - `string_concat.yaml` (`PROP-STRCAT`): Binary string concatenation (`+` operator, `concat()`).
   - `templates.yaml` (`PROP-TEMPLATES`): JavaScript template literals and Python f-string quasis.
   - `wrappers.yaml` (`PROP-WRAPPERS`): Utility wrappers (`String()`, `toString()`, `trim()`, `encodeURIComponent()`).

2. **Expanded Sanitizer Coverage (`semantic_models/sanitizers/`)**:
   - `ssrf_sanitizers.yaml` (`SAN-SSRF-GUARD`): Strict domain allowlisting, HTTPS scheme validation, and RFC 1918 private IP blocking.
   - `command_sanitizers.yaml` (`SAN-CMD-SAFE`): Array invocation without shell (`execFile`, `spawn({shell:false})`, `shlex.quote`).
   - `auth_guards.yaml` (`SAN-AUTH-GUARD`): Authentication session verification (`await auth()`, `getServerSession()`, `Depends(get_current_user)`).
   - `authorization_guards.yaml` (`SAN-AUTHZ-GUARD`): Tenant isolation, resource ownership validation (`session.user.id === resource.ownerId`), and RBAC role checks.
   - `deserialization_controls.yaml` (`SAN-DESER-SAFE`): Safe logic-free parsing (`yaml.safe_load`, `JSON.parse`) and schema validation (Zod, Pydantic).

3. **Expanded Source Models (`semantic_models/sources/`)**:
   - `cli_arguments.yaml` (`SRC-CLI-ARGS`): `process.argv`, `sys.argv`, `argparse`.
   - `environment.yaml` (`SRC-ENV-VARS`): `process.env`, `os.environ`.
   - `file_inputs.yaml` (`SRC-FILE-IN`): `fs.readFile`, `open().read()`, multipart uploads.
   - `webhooks_and_queues.yaml` (`SRC-ASYNC-MSG`): Third-party webhooks, SQS, RabbitMQ.

4. **Expanded Sink Models (`semantic_models/sinks/`)**:
   - `deserialization_sinks.yaml` (`SNK-DESER-UNSAFE`): `pickle.loads`, `yaml.load`, `node-serialize`.
   - `code_execution_sinks.yaml` (`SNK-CODE-EXEC`): `eval`, `new Function()`, `vm.runInContext`.
   - `redirect_sinks.yaml` (`SNK-OPEN-REDIR`): `res.redirect()`, `NextResponse.redirect()`.

5. **Deepened Framework Models (`semantic_models/frameworks/`)**:
   - `nextjs.yaml`: Server Actions (`'use server'`), Route Handlers, Middleware, Request/Response objects, client/server boundaries, and `NEXT_PUBLIC_` isolation.
   - `express.yaml`: Router pipeline, request/response objects, middleware chains, and CORS policies.
   - `fastapi.yaml`: Dependency injection (`Depends`, `Security`), Pydantic validation boundaries, and request parameters.

6. **Library Semantic Models (`semantic_models/libraries/`)**:
   - `prisma.yaml`: `$queryRawUnsafe` (Sink) vs `$queryRaw` tagged template (Sanitizer).
   - `sequelize.yaml`: `sequelize.query` (Sink) vs `Model.findAll` (Sanitizer).
   - `sqlalchemy.yaml`: `session.execute(text())` (Sink) vs `select(Model)` (Sanitizer).
   - `axios.yaml` & `requests.yaml`: Outbound HTTP methods mapped to SSRF sinks.
   - `pg.yaml` & `subprocess.yaml`: Database and OS command execution mappings.

7. **Authentication & Authorization Ontology (`semantic_models/auth/auth_concepts.yaml`)**:
   - Codified entities: Identity, Role, Tenant, Resource, Permission, AuthN Guard, AuthZ Guard, Sensitive Operations.

8. **Rule-to-Semantic Coverage Matrix (`mappings/rule_semantic_matrix.yaml`)**:
   - 100% bidirectional verification that every codified rule is fully backed by Sources, Propagators, Sanitizers, Sinks, and Frameworks.

9. **Advanced Test Fixtures (`fixtures/semantic/`)**:
   - Cross-function taint flow (`source -> fnA -> fnB -> sink`).
   - Cross-file flow (`entrypoint.js -> service.js -> repository.js -> sink`).
   - Aliasing & nested object fields (`req.body.diagnostics.target -> alias1 -> alias2 -> sink`).
   - Framework Route to Service (`NextRequest -> service -> prisma.$queryRawUnsafe`).
   - Safe Framework case (`prisma.$queryRaw` tagged template).

10. **Dual Validation Engine**:
    - `validate_kb.py`: Structural and referential integrity validator (8 schemas, 6 standards, 12 weaknesses, 2 matrices, 1 profile, 6 sources, 8 sinks, 8 sanitizers, 3 frameworks, 8 propagators, 7 libraries, 6 rules, 22 fixtures -> 100% PASS).
    - `validate_semantics.py`: Behavioral semantic validator asserting safe-vs-unsafe distinctions, library mappings, auth concepts, and complete coverage -> 100% PASS.
