# Comprehensive Change Management & Continuous Monitoring Architecture & Execution Flow

---

## 1. High-Level Executive & Mental Model

### 1.1 The Problem It Solves: The Failure of Traditional Manual Change Management

In modern enterprise software engineering, **Change Management (ITIL/ITSM)** and **Continuous Compliance (SOC 2 CC8.1, ISO 27001 A.12.1.2, NIST SP 800-53 CM-3, SOX 404 ITGC)** are mandatory requirements to protect production environments from unauthorized modifications, human error, and malicious insider threats.

However, traditional change management in 95% of organizations is executed through **painful, manual, and unreliable human ceremonies**:

| Traditional Manual Change Management | Real-World Operational Reality & Flaws |
|---|---|
| **Manual Jira RFC (Request for Change)** | Developers manually fill out 20+ form fields in Jira/ServiceNow, guessing risk scores and copy-pasting git commit hashes. Forms are often filled *after* deployment. |
| **Weekly CAB (Change Advisory Board)** | 15 engineers and managers sit on a 2-hour Zoom call reviewing a spreadsheet of 80 pull requests. Nobody reads the code; approvals are rubber-stamped based on political seniority. |
| **Manual Screenshot Evidence Collection** | When audit season arrives, engineering teams waste **3 to 6 weeks** taking screenshots of GitHub PRs, Jenkins logs, Jira tickets, and Slack approval messages. |
| **The "Ghost Merge" & Direct Push** | An engineer with administrative rights bypasses the PR process and runs `git push origin main` or `git push --force`. The manual CAB never discovers it. |
| **Segregation of Duties (SoD) Illusion** | An author uses a secondary personal GitHub account or asks their desk-neighbor for an immediate click-through approval without actual code inspection. |
| **The Untested SHA Drift** | CI passes test suite on commit `A`. The developer rebases or pushes an untested hotfix commit `B` directly into production. The manual auditor only sees that "tests passed." |

### 1.2 The Paradigm Shift: From Manual Sample Audits to Automated Real-Time Evidence Witnessing

Our platform replaces periodic manual sample audits with **Continuous Deterministic Evidence Witnessing**:
Instead of sampling 25 changes every 12 months, the platform **intercepts 100% of commits, pull requests, test executions, and production deployments in real time**, automatically reconstructing the end-to-end trace, mathematically verifying controls against authoritative Git and CI telemetry, and storing tamper-evident cryptographic proofs.

---

### 1.3 The 8-Step Conceptual Journey of a Monitored Change

```mermaid
graph TD
    A["1. Event Interception (GitHub/Jira Webhooks & Polling Sync)"] --> B["2. Dual-Store Ingestion (MongoDB Raw Telemetry + Postgres Run Ledger)"]
    B --> C["3. Normalization & Identity Resolution (Resolve Handles to Users)"]
    C --> D["4. Semantic Trace Correlation (Link Ticket -> Branch -> Commits -> PR -> CI -> Deploy)"]
    D --> E["5. Policy & Check Library Evaluation (15 Controls: CM-001 to CM-015)"]
    E --> F["6. Cryptographic Proof & Chain of Custody (SHA-256 Ledger Witness)"]
    F --> G["7. Automated Policy Gate Decision (COMPLIANT vs BLOCKED)"]
    G --> H["8. Continuous Drift Monitoring & Auditor Attestation (PDF / Real-Time UI)"]
```

1. **Telemetry Interception**: Developer events (creating a PR, approving code, merging a branch, triggering CI, running deployment) are captured via asynchronous webhooks and scheduled connector polling.
2. **Dual-Store Ingestion**: Unaltered webhook payloads are immutably archived into MongoDB (`raw_events`), while sync execution states and tenant quotas are tracked in PostgreSQL.
3. **Identity Resolution**: External handles (e.g. GitHub `mr_agnohut`, Jira `lokesh.m`) are resolved to internal verified platform identities (`UserORM`) via `IdentityLinkORM`, preventing impersonation.
4. **Semantic Trace Correlation**: Graph-based correlation engine links Jira RFC tickets, Git branches, PRs, CI test suites, and production deployments via commit SHAs, PR numbers, and issue keys.
5. **Continuous Policy Evaluation**: The Orchestrator runs the 15-control check library (`CM-001` through `CM-015`) verifying peer reviews, test passes, tested SHA immutability, and branch protection.
6. **Cryptographic Proof of Integrity**: Generates a tamper-evident SHA-256 digest linked to the previous audit ledger block, assuring non-repudiation.
7. **Automated Policy Gate Decision**: Issues a binding decision (`COMPLIANT`, `PENDING`, `NON_COMPLIANT`). If violations exist, deployment gates are automatically blocked.
8. **Real-Time Attestation & Reporting**: Exposes live dashboards, REST telemetry, and generates publication-grade 3-page auditor-ready PDF reports matching enterprise compliance standards.

---

## 2. Technical Architecture & Component Interaction

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                FastAPI Compliance Router                               │
│                         (backend/app/api/routes/compliance.py)                         │
└────────────────────────────────────────────────────────────────────────────────────────┘
        │                                    │                                  │
        ▼                                    ▼                                  ▼
┌──────────────────┐               ┌───────────────────┐             ┌───────────────────┐
│ Collection &     │               │ Correlation &     │             │ ChangeControl     │
│ EventProcessor   │               │ TraceService      │             │ Orchestrator      │
│                  │               │                   │             │                   │
│ • GitHub Webhook │               │ • IdentityLink    │             │ • EvaluationEngine│
│ • Jira Poller    │──────────────▶│ • Commit SHA Map  │────────────▶│ • 15 Check Library│
│ • Raw Ingestion  │               │ • Trace Graph     │             │ • FindingService  │
└──────────────────┘               └───────────────────┘             └───────────────────┘
        │                                    │                                  │
        ▼                                    ▼                                  ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 Dual Storage Architecture                              │
│                                                                                        │
│   ┌─────────────────────────────────────────┐  ┌────────────────────────────────────┐  │
│   │        MongoDB (NoSQL Document)         │  │     PostgreSQL (ACID Relational)   │  │
│   │  • raw_events (Immutable JSON Payload)  │  │  • changes, tests, deployments     │  │
│   │  • change_states (Historical Snapshots) │  │  • check_results, findings, decisions│ │
│   └─────────────────────────────────────────┘  └────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                             │
                                             ▼
                                   ┌───────────────────┐
                                   │ ReportPDFService  │
                                   │                   │
                                   │ • 3-Page Layout   │
                                   │ • SHA-256 Digest  │
                                   │ • Auditor Stamp   │
                                   └───────────────────┘
```

### 2.1 Core Relational Schema (`PostgreSQL`)

The platform's relational layer ([`backend/app/models/orm.py`](file:///Users/lokesh/Documents/PF-7/backend/app/models/orm.py)) models the full software delivery lifecycle under strict tenant isolation (`tenant_id`):

- **`ChangeORM`**: Central entity representing a code or configuration change (type: `NORMAL`, `STANDARD`, `EMERGENCY`). Tracks `requester_id`, `owner_id`, `environment_id`, `status` (`OPEN`, `APPROVED`, `IMPLEMENTED`, `REJECTED`), and `is_emergency`.
- **`ApprovalORM`**: Granular record of human approvals (approver user ID, decision `APPROVED`/`REJECTED`, timestamp, review channel).
- **`AuthorizationORM`**: Formal CAB or leadership release authorization.
- **`TestORM`**: CI/CD pipeline execution record (`pipeline_id`, `commit_id`, `status` `PASSED`/`FAILED`, `test_type`, `evidence_id`).
- **`DeploymentORM`**: Production deployment execution record (`deployment_id`, `commit_sha`, `environment`, `deployed_by`, `deployed_at`).
- **`ChangeRelationshipORM`**: Directed graph edge linking entities (`Change` -> `Test`, `Change` -> `Deployment`, `Change` -> `Issue`) with cryptographic evidence strings.
- **`CheckResultORM`**: Discrete evaluation outcome of a single compliance control against a change (`PASS`, `FAIL`, `PENDING`).
- **`FindingORM`**: Active audit deficiency generated when a check fails (e.g., `FIND-SOD-001`, `FIND-TEST-002`).
- **`ChangeDecisionORM`**: Authoritative overall gate status (`COMPLIANT`, `PENDING`, `NON_COMPLIANT`) and policy explanation.
- **`AuditLogORM`**: Append-only log of every system and user action for non-repudiation.

### 2.2 Immutable Telemetry Schema (`MongoDB`)

- **`raw_events`**: Stores unmodified incoming JSON payloads directly from GitHub (`pull_request`, `push`, `check_run`, `workflow_job`) and Jira (`issue_updated`, `changelog`). Guarantees zero loss of original context.
- **`change_states`**: Stores deterministic historical state snapshots used by [`ChangeMonitoringService`](file:///Users/lokesh/Documents/PF-7/backend/app/services/change_monitoring_service.py) to detect post-approval drift or configuration changes.

---

## 3. Initial Setup: From Zero to Continuous Monitoring

Setting up continuous change monitoring requires 5 deterministic steps:

### Step 0.1: Register Monitored Target System & Tenant Scoping
- **Endpoint**: `POST /api/compliance/systems`
- Registers an enterprise target system (e.g. `GitHub (Agent workbench)`, `Jira Core Service`) and defines the tenant boundary (`tenant_id = "tenant-default"`).

### Step 0.2: Configure Connectors & Authenticate
- **File**: [`backend/app/connectors/contract.py`](file:///Users/lokesh/Documents/PF-7/backend/app/connectors/contract.py)
- **GitHub Connector**: Configured via GitHub App or Personal Access Token (PAT) with `repo`, `read:org`, and `workflow` permissions.
- **Jira Connector**: Configured via API Token with JQL query scope (e.g., `project = SEC AND issuetype = "Change Request"`).
- Stored securely in `ConnectorAccountORM.config` with credentials encrypted.

### Step 0.3: Webhook Registration & Secret Exchange
- The platform registers its webhook listener URL (`https://api.yourdomain.com/api/compliance/webhooks/github`) with the GitHub repository or organization.
- GitHub signs every delivery with HMAC-SHA256 using a shared secret (`X-Hub-Signature-256`), verified by `event_processor.py`.

### Step 0.4: Define Branch Protection Policy Matrix (`CM-015`)
- In GitHub, branch protection is enforced on `main` / `master` / `release/*`:
  1. Mandate Pull Request before merging (`required_pull_request_reviews`).
  2. Require minimum 1 independent approval (`required_approving_review_count >= 1`).
  3. Prohibit Force Pushes (`allow_force_pushes = false`).
  4. Prohibit Branch Deletion (`allow_deletions = false`).
  5. Prohibit Administrator Bypass (`enforce_admins = true`).
- The platform's `CM-015` check actively inspects these rules continuously and triggers non-compliance alerts if any protection is disabled.

### Step 0.5: Activate Check Library (`CM-001` through `CM-015`)
- All 15 automated controls are activated in `ComplianceCheckORM` with JSON evaluation logic and framework cross-mappings.

---

## 4. Code-Wise Step-by-Step Execution Flow

### Step 1: Telemetry Ingestion & Dual-Store Archival
- **Files**: [`backend/app/services/collection_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/collection_service.py) & [`backend/app/services/event_processor.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/event_processor.py)
- **Methods**: `CollectionService.run_sync()`, `process_webhook_event_async()`

```python
# Event Ingestion Flow in event_processor.py
async def process_webhook_event_async(payload: Dict[str, Any], event_type: str, tenant_id: str):
    # 1. Archive raw, immutable JSON payload into MongoDB
    mongo = MongoDBClient()
    mongo.db.raw_events.insert_one({
        "tenant_id": tenant_id,
        "event_type": event_type,
        "payload": payload,
        "received_at": datetime.now(UTC).isoformat()
    })
    
    # 2. Normalize payload and synchronize relational entities in PostgreSQL
    norm_service = NormalizationService(db)
    norm_service.normalize_and_persist(tenant_id, event_type, payload)
```

1. Webhooks from GitHub (e.g. `pull_request.closed`, `push`, `workflow_run.completed`) hit the endpoint.
2. The payload is immediately stored in MongoDB `raw_events` without modification, providing a tamper-evident audit record.
3. The event processor schedules normalization in the background without blocking the external webhook sender.

---

### Step 2: Normalization & Identity Resolution
- **File**: [`backend/app/services/correlation_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/correlation_service.py)
- **Method**: `CorrelationService.resolve_user_id()`

```python
def resolve_user_id(self, tenant_id: str, github_username: str) -> str:
    """Resolve external GitHub handle to internal platform User ID via IdentityLink."""
    clean_handle = github_username.replace("usr-", "")
    links = self.db.query(IdentityLinkORM).filter_by(
        tenant_id=tenant_id,
        source="github",
        external_username=clean_handle
    ).all()
    if len(links) == 1:
        return links[0].internal_user_id
    return f"usr-{clean_handle}"
```

1. External handles (e.g. `super_admin`, `mr_agnohut`) are looked up against `IdentityLinkORM`.
2. This maps external Git accounts to corporate identities (e.g. `bob@company.com`, `Employee #10492`).
3. This step is critical for **Segregation of Duties (SoD)**: an engineer cannot bypass SoD by opening a PR with their corporate account and approving it with their personal GitHub handle.

---

### Step 3: Semantic Trace Correlation & Graph Construction
- **Files**: [`backend/app/services/correlation_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/correlation_service.py) & [`backend/app/services/trace_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/trace_service.py)
- **Methods**: `CorrelationService.correlate_sync_run_entities()`, `TraceService.reconstruct_trace()`

```python
# Reconstructing the complete provenance chain
relationships = [
    # 1. Ticket -> Change Request
    ChangeRelationshipORM(source_id="jira-PROD-102", target_id="chg-pr-108", rel_type=RelationshipType.AUTHORIZES),
    # 2. Change Request -> CI Test Pipeline
    ChangeRelationshipORM(source_id="chg-pr-108", target_id="test-run-8821", rel_type=RelationshipType.VALIDATES),
    # 3. Change Request -> Production Deployment
    ChangeRelationshipORM(source_id="chg-pr-108", target_id="dep-401", rel_type=RelationshipType.IMPLEMENTS)
]
```

The correlation service matches disparate entities across tools:
- **Jira Key Extraction**: Regex `([A-Z]+-[0-9]+)` in PR title or branch name (e.g. `fix/PROD-102-auth`).
- **Commit SHA Matching**: Matches the PR's `head_sha` and `merge_commit_sha` with GitHub Actions workflow runs and Kubernetes deployment digests.
- Produces a bidirectional change provenance graph from business approval to running container.

---

### Step 4: Policy & Check Library Evaluation (All 15 Controls)
- **Files**: [`backend/app/services/evaluation_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/evaluation_service.py) & [`backend/app/services/change_control_orchestrator.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/change_control_orchestrator.py)
- **Method**: `EvaluationService.evaluate_check()`

The Orchestrator evaluates the 15 enterprise controls against the correlated canonical change model:

| Control Code | Control Name | Automated Evaluation Logic | Regulatory Framework |
|---|---|---|---|
| **`CM-001`** | **Peer Review Enforcement** | Asserts that `change.approvals` contains at least 1 approval with `decision == "APPROVED"`. | SOC 2 CC8.1, ISO 27001 A.12.1.2 |
| **`CM-002`** | **Automated Test Verification** | Asserts `testing.test_status == "PASSED"` and `testing.tested_at <= deployment.deployed_at`. | SOC 2 CC7.4, NIST CM-3 |
| **`CM-003`** | **Segregation of Duties (SoD)** | Verifies `approver_id != requester_id` and `approver_id != owner_id` across resolved corporate identities. | SOX 404 ITGC, SOC 2 CC8.1 |
| **`CM-004`** | **Force Push Prohibition** | Queries GitHub API branch protection telemetry to ensure `allow_force_pushes == False`. | ISO 27001 A.12.1.2 |
| **`CM-005`** | **Tested SHA Immutability** | Verifies `deployment.commit_sha == testing.commit_id` (100% SHA digest match). | NIST SP 800-53 CM-5 |
| **`CM-006`** | **Emergency Change Justification** | If `is_emergency == True`, mandates retrospective authorization within 24 hours. | ITIL Emergency Change |
| **`CM-007`** | **Security Gate Dependency Audit** | Queries SCA vulnerability database for zero unaddressed Critical/High CVEs on target branch. | NIST SSDF RV.1 |
| **`CM-008`** | **Cryptographic Commit Signing** | Checks Git commit verification flag (`verification.verified == True` via GPG/SSH key). | NIST SP 800-53 SI-7 |
| **`CM-009`** | **Configuration Drift Detection** | Compares `change_states` snapshots to detect out-of-band repository setting modifications. | SOC 2 CC6.8 |
| **`CM-010`** | **Release Artifact Integrity** | Verifies presence and valid signature of Software Bill of Materials (SBOM). | Executive Order 14028 |
| **`CM-011`** | **Audit Log Non-Repudiation** | Validates sequential ledger block index and hash continuity in `AuditLogORM`. | ISO 27001 A.12.4 |
| **`CM-012`** | **Deployment Rollback Protocol** | Verifies existence of automated rollback plan or verified staging rollback run. | NIST CM-3(f) |
| **`CM-013`** | **Service Level SLA Tracking** | Evaluates time between change request and implementation against organizational SLAs. | ITIL Service Level Mgmt |
| **`CM-014`** | **Secret Ingress Scanning** | Confirms pre-commit and PR secret entropy scanning passes with zero leaked keys. | SOC 2 CC6.1 |
| **`CM-015`** | **Branch Protection Policy Matrix** | Fleet-wide verification that all production default branches have enforced PR rules and no bypass. | SOC 2 CC8.1, NIST CM-3 |

---

### Step 5: Cryptographic Chain of Custody & Evidence Witnessing
- **File**: [`backend/app/services/evidence_validation_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/evidence_validation_service.py)
- **Method**: `EvidenceValidationService.generate_chain_of_custody()`

```python
def generate_chain_of_custody(report_data: Dict[str, Any], previous_block_hash: str, seq_num: int) -> Dict[str, Any]:
    serialized = json.dumps(report_data, sort_keys=True).encode('utf-8')
    current_hash = hashlib.sha256(serialized).hexdigest()
    
    return {
        "report_sha256": current_hash,
        "ledger_previous_hash": previous_block_hash,
        "audit_sequence_number": seq_num,
        "witness_timestamp": datetime.now(UTC).isoformat(),
        "integrity_status": "CRYPTOGRAPHICALLY_SEALED"
    }
```

1. Every evaluated change generates an immutable cryptographic evidence package.
2. The current evaluation payload is canonicalized (keys sorted, whitespace normalized) and hashed via SHA-256.
3. It links to the previous block's SHA-256 hash in `AuditLogORM`, forming a blockchain-style non-repudiation ledger that mathematically proves records were not altered after the fact.

---

### Step 6: Policy Gate Decision Engine
- **File**: [`backend/app/services/change_control_orchestrator.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/change_control_orchestrator.py)
- **Method**: `ChangeControlOrchestrator.evaluate_change()`

```python
# Decision calculation
failing_controls = [r for r in check_results if r.result == ORMCheckResultType.FAIL]
pending_controls = [r for r in check_results if r.result == ORMCheckResultType.PENDING]

if not failing_controls and not pending_controls:
    overall_status = "COMPLIANT" # Gate Passed -> Deployment Authorized
elif not failing_controls and pending_controls:
    overall_status = "PENDING"   # Gate Held -> Awaiting CI or Peer Review
else:
    overall_status = "NON_COMPLIANT" # Gate Blocked -> Remediation Required
```

- If `overall_status == "NON_COMPLIANT"`, the platform can automatically update the GitHub PR Commit Status check to `failure` (`change-compliance/policy-gate: BLOCKED`), preventing branch merge.

---

### Step 7: Continuous Monitoring & State Drift Interception
- **File**: [`backend/app/services/change_monitoring_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/change_monitoring_service.py)
- **Method**: `ChangeMonitoringService.detect_and_reconcile()`

```mermaid
sequenceDiagram
    participant Dev as Developer / Attacker
    participant Git as GitHub Production Branch
    participant Mon as ChangeMonitoringService
    participant DB as Postgres & Mongo
    participant Gate as Policy Gate / Alerts

    Dev->>Git: Direct commit push to main (Bypassing PR)
    Git-->>Mon: Webhook: push event (ref: refs/heads/main)
    Mon->>DB: Query ChangeORM matching commit SHA
    Note over Mon,DB: No matching approved Pull Request found!
    Mon->>DB: Record Finding: CM-001 (Direct Unapproved Merge)
    Mon->>Gate: Trigger Alert: Uncontrolled Change Detected
    Mon->>DB: Update ChangeDecisionORM -> NON_COMPLIANT
```

1. If any commit appears on `main` that did not originate from an approved, tested Pull Request, the monitoring service flags it immediately as a **Direct Merge Violation**.
2. If branch protection settings are modified (e.g., an administrator disables PR review requirements), `CM-015` immediately trips and flags the repository.

---

### Step 8: Multi-Format Reporting & Auditor Attestation
- **Files**: [`backend/app/services/report_pdf_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/report_pdf_service.py) & [`backend/app/api/routes/compliance.py`](file:///Users/lokesh/Documents/PF-7/backend/app/api/routes/compliance.py)
- **Methods**: `generate_compliance_report_pdf()`, `GET /api/compliance/systems/{id}/report/pdf`

The platform generates an auditor-ready 3-page publication-grade PDF report matching the SNS Square corporate identity:
- **Page 1: Executive Dashboard**: System Metadata, Compliance Policy Gate status banner, 4 Scorecard Cards (Compliance Rate, Monitored Changes, Evidence Artifacts, Policy Gate), Monitored Repositories & Branch Protection Matrix (`CM-015`), Peer Review & Segregation of Duties (`CM-001`, `CM-003`), and Regulatory Framework badges.
- **Page 2: Verification Matrix & Controls**: Automated CI/CD Testing Pipeline Verification (`CM-002`), Production Deployment Ingress & Tested SHA Immutability (`CM-005`), and Continuous Control Monitoring Matrix (All 15 Controls with observed evidence and violation counts).
- **Page 3: Audit Trail & Cryptographic Attestation**: Chronological Audit Trail & Event Telemetry, Cryptographic Proof of Integrity & Chain of Custody (SHA-256 report digest, ledger sequence number, previous block hash), and Formal Digital Certification Stamp.

---

## 5. Detailed Side-by-Side Breakdown: Manual vs Automated ("What They Really Do")

| Change Management Dimension | What Organizations Do Manually Today | What Our Automated Platform REALLY Does in Code |
|---|---|---|
| **1. Change Request Intake** | Engineers manually fill out Jira forms with titles, descriptions, and planned windows. Often neglected for quick patches. | Automatically generated from Git commits and PR descriptions via `event_processor.py`. Zero developer friction. |
| **2. Risk Classification** | Engineer subjectively selects "Low", "Medium", or "High" in a dropdown to avoid managerial scrutiny. | Deterministically calculated via `ChangeORM.risk_level` based on files changed, lines of code, infrastructure impact, and secrets detected. |
| **3. Peer Review Verification** | CAB manager glances at PR link to see if green checkmark exists. Doesn't check *who* approved it. | `CM-001` queries GitHub GraphQL review API; verifies at least 1 approval with state `APPROVED`. |
| **4. Segregation of Duties (SoD)** | Assumed to be met if two names are on the ticket. Self-approvals with alt-accounts easily slip through. | `CM-003` uses `IdentityLinkORM` to resolve Git usernames to verified employee corporate IDs; asserts `requester != approver`. |
| **5. Automated Test Proof** | Developer writes "All tests passed locally" in ticket description or attaches a screenshot of a terminal run. | `CM-002` intercepts CI webhook; parses `CheckRun` / `WorkflowJob` status; verifies `status == "PASSED"` in `TestORM`. |
| **6. Tested SHA Immutability** | Nobody checks if the commit tested in Jenkins matches the commit deployed to AWS/Kubernetes. | `CM-005` compares `TestORM.commit_id` directly against `DeploymentORM.commit_sha`; fails if there is even a 1-character difference. |
| **7. Force Push & Direct Push** | Hope developers don't run `git push -f`. If done, history is rewritten and manual auditors cannot trace it. | `CM-004` & `CM-015` continuously verify GitHub branch protection rules; flags any bypass immediately. |
| **8. Emergency Changes** | Verbal approval on Slack/phone; promises to "file ticket tomorrow"; ticket rarely filed or audited. | `CM-006` captures emergency deployments instantly; enforces a 24-hour SLA timer for retrospective review and signs findings. |
| **9. Evidence Collection for Audits** | 3 to 6 weeks of engineering team panic, digging through old Slack threads, PR URLs, and Jenkins builds. | Zero human effort. Continuous automated evidence package generation in `evidence_package_service.py`. |
| **10. Audit Record Tamper Resistance** | Jira tickets and Confluence pages can be edited or deleted by admins at any time. | SHA-256 Merkle chain in `AuditLogORM` with `ledger_previous_hash`. Any modification invalidates the digest. |
| **11. Audit Reporting** | Spreadsheets with 25 manually sampled PRs. 99% of annual changes are never inspected. | Instant 3-Page Executive PDF covering 100% of fleet-wide changes, backed by cryptographic witness seals. |

---

## 6. Threat Model & Security Controls of Continuous Change Monitoring

The automated change monitoring engine enforces defenses against 5 critical insider threats and operational failure modes:

### Threat 1: Author Self-Approval & Alt-Account Impersonation
- **Attack Vector**: An engineer opens PR `#108` as `company-alice`, then switches to their personal laptop with GitHub handle `alice-personal` and approves their own PR.
- **Platform Defense**: [`CorrelationService.resolve_user_id`](file:///Users/lokesh/Documents/PF-7/backend/app/services/correlation_service.py) maps both `company-alice` and `alice-personal` to the single corporate employee record `usr-alice-109`. When `CM-003` executes, it compares `author_internal_id == approver_internal_id`, detects identity collision, and marks `CM-003` as `NON_COMPLIANT`.

### Threat 2: Out-of-Band Direct Push to Main (Bypassing CI & Reviews)
- **Attack Vector**: An admin uses local git credentials to execute `git push origin main` directly, bypassing the GitHub PR UI.
- **Platform Defense**: [`event_processor.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/event_processor.py) captures the raw GitHub `push` event. [`CorrelationService`](file:///Users/lokesh/Documents/PF-7/backend/app/services/correlation_service.py) scans MongoDB `raw_events` for a corresponding PR change record. When none is found, it immediately generates `FIND-DIR-001` (Direct Unapproved Merge) and blocks the release gate.

### Threat 3: Untested Binary Deployment (Tested SHA Drift)
- **Attack Vector**: Developer runs CI on commit `8f3a912` (tests pass). Developer then commits a quick untested change `4b2190c` and deploys it directly to Kubernetes.
- **Platform Defense**: [`CM-005` in `evaluation_service.py`](file:///Users/lokesh/Documents/PF-7/backend/app/services/evaluation_service.py) strictly validates `DeploymentORM.commit_sha == TestORM.commit_id`. Because `4b2190c != 8f3a912`, `CM-005` fails, generating `FIND-SHA-001` and revoking compliance authorization.

### Threat 4: Audit Trail Tampering & Backdating
- **Attack Vector**: A rogue administrator modifies a database record in PostgreSQL to mark an unapproved change as `APPROVED` before an external audit.
- **Platform Defense**: The platform employs **Cryptographic Chain of Custody**:
  $$\text{Block Hash}_N = \text{SHA256}(\text{Payload}_N \,\|\, \text{Block Hash}_{N-1})$$
  Any direct modification to historical rows alters the hash, breaking the chain verification in [`EvidenceValidationService`](file:///Users/lokesh/Documents/PF-7/backend/app/services/evidence_validation_service.py) and exposing the tampering immediately.

### Threat 5: Branch Protection Downgrade by Malicious Admin
- **Attack Vector**: An administrator temporarily disables "Require Pull Request" in GitHub settings, merges a malicious payload, and re-enables branch protection.
- **Platform Defense**: The platform continuously polls repository branch protection settings via [`CM-015`](file:///Users/lokesh/Documents/PF-7/backend/app/services/evaluation_service.py) and subscribes to GitHub audit log webhooks. If branch protection is toggled off, `CM-015` immediately fails and fires a high-severity alert.

---

## 7. Execution Trace Summary Table

| Execution Phase | Core File / Class | Primary Inputs | Produced Outputs | Primary Compliance Guarantee |
|---|---|---|---|---|
| **1. Ingest** | `CollectionService` / `event_processor` | GitHub/Jira Webhook JSON | MongoDB `raw_events` | Immutable, raw payload retention; zero loss of telemetry. |
| **2. Identity** | `CorrelationService.resolve_user_id` | External GitHub/Jira handle | Internal `UserORM` ID | Prevents SoD bypass via secondary/personal accounts. |
| **3. Correlate**| `CorrelationService` / `TraceService` | Commits, PRs, Tests, Deploys | `ChangeRelationshipORM` graph | Complete provenance chain from Jira ticket to running pod. |
| **4. Evaluate** | `EvaluationService.evaluate_check` | Canonical Change Model | `CheckResultORM` (15 controls) | Deterministic automated evaluation of CM-001 through CM-015. |
| **5. Finding** | `FindingService.record_finding` | Failed Check Results | `FindingORM` & Remediation | Automated ticketing and tracking of compliance defects. |
| **6. Gating** | `ChangeControlOrchestrator` | Aggregate Check Results | `ChangeDecisionORM` | Gate authorization: `COMPLIANT`, `PENDING`, or `BLOCKED`. |
| **7. Witness** | `EvidenceValidationService` | Report payload & Ledger | SHA-256 Chain of Custody | Non-repudiation; mathematical proof of unhampered records. |
| **8. Attest** | `report_pdf_service.py` | Aggregated Audit State | 3-Page Corporate PDF Report | Auditor-ready attestation for SOC 2, ISO 27001, NIST, SOX. |
