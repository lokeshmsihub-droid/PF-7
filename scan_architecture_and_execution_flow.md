# Comprehensive End-to-End Scan Architecture & Execution Flow

---

## 1. High-Level Executive / Manual Flow (The Mental Model)

Before diving into lines of code and abstract syntax trees, it is crucial to understand **what the security platform is achieving conceptually** and why each step exists.

### 1.1 The Problem It Solves
When developers or security auditors trigger a scan on a codebase (either a local directory or a remote GitHub URL), conventional security scanners suffer from three chronic problems:
1. **Source Code Leakage & Dirty State**: Ingesting code into persistent disks or unconstrained workers creates intellectual property leakage and state pollution.
2. **False Positive Storms**: Scanners report vulnerabilities that are demonstrably impossible to exploit (e.g., reporting a CVE for a library version that isn't actually installed in the vulnerable range, or flagging `yaml.load()` even though `BaseLoader` was used, or flagging vulnerabilities inside test fixture mocks).
3. **Metric Drift**: Different sections of an audit report contradict each other (e.g., Summary says 4 IaC issues, details list 3; or 100% compliance claimed despite critical RCEs).

### 1.2 The 7-Step Conceptual Journey of a Repository

```mermaid
graph TD
    A["1. User Request (URL or Path)"] --> B["2. Ephemeral Sandbox Creation (POSIX 0700)"]
    B --> C["3. Exclusion & Scan Quality Pre-filtering"]
    C --> D["4. Multi-Engine Parallel Execution (SAST, SCA, Secrets, IaC...)"]
    D --> E["5. Accuracy & Validation Layer (SCA Range, Taint Proof, Test Fixture Filter)"]
    E --> F["6. Semantic Correlation & Deduplication"]
    F --> G["7. Deterministic Risk, Compliance & Report Generation"]
    G --> H["8. Ephemeral Workspace Purge (Zero Source Retention)"]
```

1. **Intake & Identity Verification**: The platform accepts either a local filesystem path (`.` or `/path/to/repo`) or a remote Git URL (`https://github.com/org/repo.git`). It resolves commit metadata (SHA, author, commit message, timestamp) so findings are immutably tied to a specific point in time.
2. **Ephemeral Isolation**: The platform creates a temporary, sandboxed directory under `/tmp/platform-scans/{tenant_id}/{scan_id}` with strict `0700` permissions. If a Git URL was supplied, it clones shallowly (`--depth 1`). The entire scan operates inside this sandbox.
3. **Inspection & Exclusion Pre-filtering**: Before firing any scanner, the platform discovers all files and excludes non-code files (JPEG, PNG, MP4, minified bundles, `.git`, `node_modules`, `__pycache__`). This establishes the **Scan Quality Baseline** (e.g., 2,828 code files analyzed, 336 non-code files skipped, 100% code coverage).
4. **Multi-Capability Deep Scan**: Dedicated platform-owned engines analyze the codebase in parallel:
   - **SAST**: Parses source code into syntax trees (ASTs), tracks data flow from untrusted sources to dangerous sinks, and detects code vulnerabilities.
   - **SCA**: Parses manifest/lock files, cataloging all third-party libraries and matching them against CVE advisories.
   - **Secrets**: Scans for high-entropy tokens, API keys, and credentials, rejecting fake placeholders and documentation templates.
   - **IaC & Containers**: Inspects Terraform configurations, Dockerfiles, and rootfs images for misconfigurations and least-privilege violations.
   - **DAST / Pentest / AI Security**: Probes API endpoints, simulates vertical/horizontal privilege escalation, and checks AI agents for tool misuse and prompt injection.
5. **Accuracy & Validation Layer (The Reality Check)**:
   - Does the installed dependency actually fall inside the vulnerable interval? If not, mark `FALSE_POSITIVE`.
   - Does `yaml.load()` use an unsafe loader or `BaseLoader`?
   - Is a command injection parameter a static literal or dynamic untrusted input?
   - Is the vulnerable file in `tests/fixtures/`? If so, reclassify as `TEST_FIXTURE` and downgrade risk.
6. **Semantic Correlation & Deduplication**: If multiple engines detect the same root cause (e.g., IaC and Container both flagging missing non-root user in the same Dockerfile), they are fused into a single canonical finding with multi-source evidence.
7. **Single Source of Truth & Zero Retention**: Risk scores, compliance frameworks (SOC 2, ISO 27001, NIST SSDF), and audit reports are calculated from the single canonical findings set. Once the report is generated, the ephemeral workspace is immediately deleted from disk.

---

## 2. Technical Architecture & Component Interaction

The platform is designed around strict separation of concerns, unified data schemas, and deterministic validation.

### 2.1 Core Subsystems

```
┌────────────────────────────────────────────────────────────────────────┐
│                        ScanOrchestrator Facade                         │
└────────────────────────────────────────────────────────────────────────┘
       │                              │                            │
       ▼                              ▼                            ▼
┌──────────────┐             ┌──────────────────┐         ┌───────────────────┐
│ GitService & │             │ Capability       │         │ FindingValidation │
│ Workspace    │             │ Engines (x9)     │         │ Service           │
│              │             │                  │         │                   │
│ • Ephemeral  │             │ • SAST (AST/CFG) │         │ • SCA Validator   │
│   POSIX 0700 │             │ • SCA (OSV/CVE)  │         │ • SAST Validator  │
│ • Zero Ret.  │             │ • Secrets        │         │ • Env Classifier  │
│ • Git Meta   │             │ • IaC / Container│         │ • Correlator/Dedup│
└──────────────┘             └──────────────────┘         └───────────────────┘
                                      │                            │
                                      ▼                            ▼
                             ┌──────────────────┐         ┌───────────────────┐
                             │ Raw Findings     │────────▶│ Canonical Findings│
                             │ (Loose schema)   │         │ (Normalized SSoT) │
                             └──────────────────┘         └───────────────────┘
                                                                   │
                                                                   ▼
                                                          ┌───────────────────┐
                                                          │ RiskEngine &      │
                                                          │ ExposureNormalizer│
                                                          │                   │
                                                          │ • CVSS / EPSS     │
                                                          │ • SOC2 / ISO27001 │
                                                          │ • CLI / PDF Report│
                                                          └───────────────────┘
```

### 2.2 Data Contract: The `CanonicalFinding` Model
Every engine outputs findings that are normalized into a unified platform contract ([`CanonicalFinding`](file:///Users/lokesh/Documents/PF-7/backend/app/models/canonical_finding.py)):
- **Identity**: `id`, `condition_id` (e.g. `APP-CMDI-001`, `SCA-CVE-2024-21538`, `CKV_AWS_3`), `fingerprint`.
- **Classification**: `CONFIRMED`, `NEEDS_REVIEW`, `FALSE_POSITIVE`, `TEST_FIXTURE`, `SUPPRESSED`.
- **Severity & Confidence**: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` / `HIGH`, `MEDIUM`, `LOW`.
- **Coordinates**: File path, line number, column offset, byte offset.
- **Evidence**: Matched snippet, AST expression, taint trace (source -> sanitizer -> sink), CVSS v3.1 vector, EPSS score, CWE IDs.

---

## 3. Code-Wise Step-by-Step Execution Flow

### Step 1: Entry Point & URL Resolution
- **File**: [`backend/app/cli_scanner.py`](file:///Users/lokesh/Documents/PF-7/backend/app/cli_scanner.py) (CLI) & [`backend/app/services/scan_orchestrator.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/scan_orchestrator.py) (Service)
- **Method**: `ScanOrchestrator.run_scan(target, branch, scan_id, ...)`

```python
# backend/app/services/scan_orchestrator.py:121
with EphemeralWorkspace(tenant_id=self.tenant_id, scan_id=scan_id) as workspace:
    scan_target_path = target
    if GitService.is_git_url(target):
        repo_url = target
        meta = GitService.clone_repository(
            repo_url=target,
            target_dir=str(workspace.repo_dir),
            branch=branch,
            depth=1,
        )
        scan_target_path = str(workspace.repo_dir)
```

1. `GitService.is_git_url(target)` checks regex `^(https?://|git@)...` or owner/repo shorthand.
2. `EphemeralWorkspace` creates `/tmp/platform-scans/{tenant_id}/{scan_id}` with `0o700` POSIX permissions, preventing unauthorized local user access.
3. If remote, `GitService.clone_repository` performs a shallow clone (`--depth 1`) using GitHub token authentication if configured in connector settings.
4. If local, `GitService.resolve_metadata` runs `git rev-parse HEAD` and `git log -1` to capture author, commit message, and SHA.

---

### Step 2: Workspace Inspection & Scan Quality Baseline
- **File**: [`backend/app/services/exclusion_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/exclusion_service.py)
- **Method**: `ExclusionService.inspect_workspace(scan_target_path)`

Before scanning, files are discovered and classified:
1. **Excluded Binaries/Media**: `.png`, `.jpg`, `.mp4`, `.zip`, `.wasm`, `.pdf` are bypassed.
2. **Excluded VCS & Cache**: `.git/`, `.venv/`, `node_modules/`, `__pycache__/`, `.next/`.
3. **Excluded Minified Bundles**: `*.min.js`, `*.bundle.js`.
4. Output: `analyzable_files` (actual code/config files) and `exclusion_log`. This powers the **Scan Quality** section:
   - `Repository files discovered: 3,010`
   - `Analyzed Code/Config: 2,828 / 2,828`
   - `Skipped Non-Code: 336 (182 media/images, 154 VCS/cache)`
   - `Source Code Coverage: 100.0%`

---

### Step 3: Repository Profiling
- **File**: [`backend/app/services/repository_profiler.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/repository_profiler.py)
- **Method**: `RepositoryProfiler.profile(scan_target_path)`

The profiler walks the filesystem to build a semantic profile of the repository:
- **Languages detected**: Python, TypeScript, JavaScript, Terraform, Shell.
- **Manifests detected**: `package-lock.json`, `requirements.txt`, `poetry.lock`.
- **Infrastructure configs**: `Dockerfile`, `docker-compose.yml`, `*.tf`.
- **Application frameworks**: Next.js, FastAPI, Node.js, Express.
This profile dynamically drives capability engine applicability (e.g., if no Terraform files exist, IaC engine skips Terraform evaluation).

---

### Step 4: Multi-Capability Engine Execution

#### 4.1 Application Security (SAST)
- **File**: [`backend/engines/sast/engine.py`](file:///Users/lokesh/Documents/PF-7/backend/engines/sast/engine.py)
- **Components**:
  - `PythonASTAdapter`: Uses Python standard library `ast.parse(source_code)` to generate an abstract syntax tree.
  - `JavaScriptASTAdapter`: Bridges to Babel parser (`js_parser_bridge.js`) to parse modern JS/TS/JSX/TSX syntax.
  - `ASTNormalizer`: Maps Python and JavaScript nodes into unified `CanonicalNode` instances (`FunctionDef`, `Call`, `Assign`, `BinaryOp`, `Attribute`).
  - `StructuralAnalyzer`: Matches code patterns, Metavariables (e.g. `$EXEC($CMD)`), and Ellipsis expressions (`yaml.load(...)`).
  - `SemanticAnalyzer`: Constructs Control Flow Graphs (CFG), tracks local variables and symbol assignments, and verifies if tainted user input reaches a dangerous sink without passing through a sanitizer.
  - `InterproceduralAnalysisEngine`: Tracks data flow across function calls and module boundaries.
  - `EvidenceGraphBuilder`: Builds an ASCII taint graph showing:
    `Source: req.query.host` ──▶ `Variable: pingCmd` ──▶ `Sink: child_process.exec(pingCmd)`

#### 4.2 Dependency Security (SCA)
- **File**: [`backend/engines/sca/engine.py`](file:///Users/lokesh/Documents/PF-7/backend/engines/sca/engine.py)
- **Components**:
  - `CatalogerRegistry`: Native parsers for `package-lock.json` (v1, v2, v3), `requirements.txt`, `poetry.lock`, `go.mod`, `pom.xml`, etc.
  - Resolves each dependency into a `CanonicalComponent(name, version, ecosystem, locations)`.
  - Queries `AdvisoryDatabase` (populated with OSV, GitHub Advisory Database, and local CVE catalogs).
  - Evaluates vulnerability criteria:
    `VersionComparator.is_vulnerable(installed_version, vulnerable_range, patched_versions)`

#### 4.3 Secret Detection
- **File**: [`backend/engines/secrets/engine.py`](file:///Users/lokesh/Documents/PF-7/backend/engines/secrets/engine.py)
- Uses Shannon entropy calculation combined with targeted regex patterns (AWS keys `AKIA...`, GitHub PATs `ghp_...`, JWT tokens, Private Keys `-----BEGIN PRIVATE KEY-----`).
- Filters out placeholder strings (`"your-api-key-here"`, `"example"`, `"mock"`) to eliminate developer dummy data false positives.

#### 4.4 Infrastructure as Code (IaC) & Container Security
- **File**: [`backend/engines/iac/engine.py`](file:///Users/lokesh/Documents/PF-7/backend/engines/iac/engine.py)
- Parses Terraform AST blocks and evaluates security policies (e.g. `CKV_AWS_3`: unencrypted EBS volumes).
- Parses Dockerfiles evaluating root user execution (`CONTAINER-USER-ROOT`), missing `USER` instruction (`CONTAINER-MISSING-USER`), and exposed sensitive ports (`EXPOSE 22`).
- Inspects container rootfs packages (`/lib/apk/db/installed`) for vulnerable system libraries (e.g. cURL buffer overflows).

#### 4.5 AI & Agent Security
- **File**: [`backend/engines/ai_security/engine.py`](file:///Users/lokesh/Documents/PF-7/backend/engines/ai_security/engine.py)
- Audits autonomous LLM agent definitions:
  - Agent-User Privilege Mismatches (e.g., standard user agent having `execute_sql_query` tool access).
  - Cross-tenant RAG vector search boundaries.
  - Prompt injection vulnerabilities.

---

### Step 5: Finding Validation & Accuracy Layer
- **File**: [`backend/app/services/finding_validation_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/finding_validation_service.py)

Raw scanner findings pass through a 4-stage validation pipeline:

```mermaid
graph LR
    RF[Raw Findings] --> V1[1. SCA Advisory Validator]
    V1 --> V2[2. SAST Context Validator]
    V2 --> V3[3. Environment Classifier]
    V3 --> V4[4. Finding Correlator Engine]
    V4 --> CF[Single Canonical Collection]
```

1. **SCA Exact Affected-Range Validation**:
   - Compares the installed version against authoritative affected intervals using [`VersionComparator.satisfies_constraint`](file:///Users/lokesh/Documents/PF-7/backend/engines/sca/version.py).
   - If installed version is `>= fixed_version` or outside the affected interval (e.g., `axios 1.13.5` evaluated against `<1.7.4`), the finding is marked `FALSE_POSITIVE` with an explicit reason.
2. **SAST Loader & Taint Validation**:
   - Inspects PyYAML deserialization:
     - `yaml.load(data, Loader=yaml.SafeLoader)` ──▶ `SAFE_LOADER` (Low severity).
     - `yaml.load(data, Loader=yaml.BaseLoader)` ──▶ `NEEDS_REVIEW` (Hardening recommendation, Low severity, not CWE-502).
     - `yaml.load(data, Loader=yaml.UnsafeLoader)` or `pickle.loads` ──▶ `CONFIRMED` / Critical CWE-502.
   - Command injection:
     - Static string constants (e.g. `subprocess.run(["ls", "-la"])`) ──▶ `STATIC_LITERAL` (Low / Safe).
     - Dynamically formatted variables (e.g. `exec(f"ping {host}")`) ──▶ `DYNAMIC_VARIABLE` / High-risk CWE-78.
3. **Environment Classification (Production vs Test Fixture)**:
   - Scans filepath for `tests/`, `fixtures/`, `__tests__/`, `mock/`, `test_*.py`.
   - If present, classified as `TEST_FIXTURE`. Severities are isolated and risk-downgraded, preventing test mock assertions from failing production deployment gates.

---

### Step 6: Finding Correlation & Single Canonical Collection
- **File**: [`backend/app/services/finding_validation_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/finding_validation_service.py) (Method: `correlate_and_deduplicate`)

1. **Semantic Correlation Keying**:
   - Dependency Findings: `SCA_DEP:{file_path}:{package}:{cve}` (retains per-manifest isolation).
   - Dockerfile Checks: `IAC_DOCKER:{file_path}:{check_type}` (merges duplicate IaC and Container engine findings for the same Dockerfile).
   - Code Vulnerabilities: `CODE_VULN:{file_path}:{cwe_family}:{line_bucket}` (merges findings within a 5-line proximity window).
2. **Merging & Single Canonical Metrics**:
   - Highest severity and confidence are preserved.
   - All contributing engines are tracked in `correlation_sources`.
   - `ValidatedFindingsCollection` generates the single authoritative count:
     $$\text{Total Raw Findings} = \text{Confirmed} + \text{Needs Review} + \text{False Positives} + \text{Test Fixtures} + \text{Deduplicated}$$
     $$\text{Active Actionable Findings} = \text{Confirmed} + \text{Needs Review} + \text{Test Fixtures} = \sum \text{Severities} = \sum \text{Engine Totals}$$

---

### Step 7: Risk Scoring & Evidence-Backed Compliance Posture
- **Files**: [`backend/app/services/risk_engine.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/risk_engine.py) & [`backend/engines/exposure/exposure_normalizer.py`](file:///Users/lokesh/Documents/PF-7/backend/engines/exposure/exposure_normalizer.py)

1. **Deterministic Risk Score**:
   - Evaluates only canonical actionable findings.
   - Weighted by CVSS v3.1 base score, EPSS probability, CISA Known Exploited Vulnerabilities (KEV), and production asset reachability.
   - Generates bulletproof Risk Reasons:
     - Application-layer injection flaws are strictly bounded to non-test `SAST`.
     - Dependency package vulnerabilities are strictly bounded to `SCA`.
2. **Evidence-Backed Compliance Controls**:
   - Maps active findings directly against controls:
     - **SOC 2 CC7.4** & **ISO 27001 A.8.8** (Vulnerability Management): Failed if active Critical/High findings exist.
     - **NIST SSDF RV.1** (Third-party Vulnerabilities): Failed if unpatched SCA flaws exist.
     - **NIST SSDF PW.1** (Software Architecture & Injection Prevention): Failed if injection flaws exist.
   - Compliance percentage is dynamically calculated:
     $$\text{Compliance \%} = \frac{\text{Passing Controls}}{\text{Total Evaluated Controls}} \times 100$$
     (Eliminating unjustified 100% compliance reports).

---

### Step 8: Multi-Format Reporting & Ephemeral Cleanup
- **File**: [`backend/app/cli_scanner.py`](file:///Users/lokesh/Documents/PF-7/backend/app/cli_scanner.py) & [`backend/app/services/workspace_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/workspace_service.py)

1. **Report Rendering**:
   - Outputs the exact 10 canonical sections:
     1. Raw Findings
     2. Validation Result
     3. Final Actionable Findings
     4. Engine Summary
     5. Risk Assessment
     6. Risk Reasons
     7. Compliance
     8. Scan Quality
     9. Report Summary Table (Target breakdown with clean manifests)
     10. Security Findings (Active findings only; False Positives filtered out)
2. **Ephemeral Purge**:
   - When the `with EphemeralWorkspace(...)` block exits, `workspace.cleanup()` runs `shutil.rmtree()`, deleting the entire temporary sandbox.
   - Zero source code retention is guaranteed on the scanning host.

---

## 4. End-to-End Execution Trace Summary Table

| Phase | Core File / Function | Primary Input | Produced Output | Key Security / Accuracy Guarantee |
|---|---|---|---|---|
| **1. Intake** | `GitService.clone_repository` | Remote URL or local path | Local sandbox directory | POSIX `0700` isolation; zero persistent disk footprint. |
| **2. Quality** | `ExclusionService.inspect_workspace` | Sandbox directory | Code files vs excluded files | Excludes binaries/media/VCS; computes exact 100% coverage. |
| **3. Profiling** | `RepositoryProfiler.profile` | Sandbox directory | Languages, manifests, frameworks | Drives dynamic scanner activation. |
| **4. SAST AST** | `NativeSASTEngine.analyze` | Code files | AST nodes, CFG, Taint graphs | Syntax trees; source->sanitizer->sink taint verification. |
| **5. SCA Match** | `NativeSCAEngine.analyze` | Manifests / Lockfiles | Dependency components, CVEs | Decouples inventory from vulnerabilities; OSV preloading. |
| **6. Validate** | `FindingValidationService.validate` | Raw findings | Validated classifications | Exact version range checking; PyYAML loader tiers; test fixture isolation. |
| **7. Correlate** | `FindingCorrelatorEngine.correlate` | Validated findings | Deduplicated canonical collection | Fuses multi-engine duplicate detections; ensures 100% math consistency. |
| **8. Risk & Comp**| `RiskEngine` / `ExposureEngine` | Canonical findings | Risk score, Compliance % | Controls failed on actual findings (SOC 2, ISO 27001, NIST SSDF). |
| **9. Report** | `cli_scanner.py:render_report` | `ScanReport` | Terminal / Markdown / PDF | 10 canonical sections; filters out false positives. |
| **10. Cleanup**| `EphemeralWorkspace.__exit__` | Sandbox path | Deleted directory | Immediate zero source code retention purge. |

---

## 5. Production Sandbox Threat Model & Security Controls

A critical architectural distinction must be made regarding **POSIX `0700` (`rwx------`)**:

> **POSIX `0700` is an intentional Security Control (defense-in-depth measure), NOT a security vulnerability.**

### 5.1 What `0700` Actually Protects
When `os.chmod(self.workspace_dir, 0o700)` executes:
- **Owner (Worker Process)**: Read (`4`) + Write (`2`) + Execute (`1`) = `7`.
- **Group (Other Local Processes)**: `0` (Zero access).
- **Others (Untrusted OS Users)**: `0` (Zero access).

This prevents concurrent local processes, shared compute neighbors, or compromised non-root users from snooping on cloned source code, extracted credentials, or temporary artifacts.

### 5.2 The Real Threat Model: The "Dangerous Inside"
As the threat model highlights, `0700` protects the directory *from the outside*, but does not automatically restrict what happens *inside* the sandbox. If an attacker submits a malicious repository, they can attempt:
1. **Arbitrary Code Execution via Build Scripts**: Embedding hooks in `package.json` (`postinstall`), `setup.py`, `Makefile`, or `build.gradle`.
2. **Symlink / Path Traversal Escapes**: Placing a symlink in the repository pointing to `/etc/passwd`, `/proc/self/environ`, or another tenant's workspace.
3. **Storage Exhaustion (Zip Bombs / Huge Files)**: Committing multi-gigabyte generated files to exhaust worker `/tmp` space.
4. **Privileged Escalation**: Exploiting scanner flaws if the scanner worker runs as root (`UID 0`).

### 5.3 How Our Platform Defends Against These Threats

| Threat Vector | Naive Scanner Risk | Our Platform Defense & Implementation |
|---|---|---|
| **Untrusted Code Execution** | Running `npm install`, `pip install`, `make`, `docker build` | **Strict Zero-Execution Principle**: We NEVER execute repository code. SCA parses `package-lock.json` and `requirements.txt` purely as static text/JSON/TOML. SAST uses AST parsing (`ast.parse`, Babel bridge) without ever invoking Python/Node runtime evaluation. |
| **Symlink / Traversal Escape** | Scanner follows symlink outside `/tmp/platform-scans/...` | **Symlink Containment Guards**: Both `TargetDiscovery._evaluate_file` and `FileResolver._index` verify `p.resolve().is_relative_to(sandbox_root)`. Any symlink pointing outside the workspace is dropped. |
| **Resource & Storage Exhaustion** | Multi-GB repo fills temporary disk | **Per-File & Scan Quotas**: `DEFAULT_MAX_TARGET_BYTES = 1_000_000` (1MB max per code target). Shallow git clone (`--depth 1`) discards full history unless explicitly enabled. |
| **Multi-Tenant Crosstalk** | Predictable directory names allow race conditions | **Cryptographic UUIDv4 Per-Scan Isolation**: `/tmp/platform-scans/{tenant_id}/{UUIDv4}/` ensures no two scans can share, overwrite, or access each other's workspaces. |
| **Privilege Abuse** | Scanner process runs as `root` (UID 0) | **Least-Privilege Non-Root Execution**: Workers are designed to run under dedicated service users (e.g. `scanner:scanner`) with no `sudo` privileges. |
| **Data Retention & Residue** | Cloned code remains after failure | **Deterministic Context Purge**: `EphemeralWorkspace.__exit__` executes `shutil.rmtree` in a Python `finally` block, guaranteeing cleanup even if scan errors or timeouts occur. |

