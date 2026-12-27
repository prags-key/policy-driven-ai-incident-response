# AegisAI — Policy-Driven AI Framework for Autonomous Incident Response

An end-to-end, full-stack AIOps platform for cloud-native systems that combines **evidence-grounded LLM diagnosis** with **deterministic policy governance**, **human-in-the-loop approvals**, **window-based recovery verification**, **automatic rollback**, and **SHA-256 hash-chained audit logging**.

---

## Core Architecture & Safety Principles

1. **Zero Direct LLM Execution:** The LLM analysis engine never holds execution credentials and never runs shell commands. It outputs strict, schema-validated JSON referencing only observed evidence IDs (`E1..En`) and pre-registered catalogue actions.
2. **Deterministic Policy Gate:** Every recommended action is evaluated by an independent Policy Engine before execution, returning `AUTO`, `HUMAN`, or `DENY`.
3. **Single-Use Signed Decision Tokens:** Actions execute only when accompanied by a short-lived, HMAC-signed JWT decision token bound to `(incident_id, action_id, params, policy_version)` with JTI replay prevention.
4. **Window-Based Verification & Automatic Rollback:** Every remediation snapshots prior system state, monitors recovery metrics over a configurable warm-up and verification window, and automatically restores prior state + escalates if any metric breaches tolerance.
5. **Tamper-Evident Audit Trail:** Every pipeline stage (`EVIDENCE`, `ANALYSIS`, `POLICY`, `APPROVAL`, `EXECUTION`, `VERIFICATION`, `ROLLBACK`, `ESCALATION`, `POLICY_ADMIN`, `AUTONOMY_CHANGE`) is recorded in an append-only, SHA-256 hash-chained SQLite table.
6. **Runbook RAG Retrieval:** Incident queries are matched against chunked operational runbooks using cosine similarity to select the top-$r$ documents.

---

## End-to-End Incident Workflow

```text
ALERT RECEIVED (POST /alerts)
   │
   ▼
EVIDENCE COLLECTION (Logs with secret/email redaction, metrics, health, k-hop topology, history)
   │
   ▼
RUNBOOK RAG RETRIEVAL (Chunking + embeddings + cosine similarity top-r selection)
   │
   ▼
GROUNDED LLM ANALYSIS (OpenAI T=0 or Deterministic Mock; Pydantic + Groundedness Check)
   │
   ▼
POLICY ENGINE EVALUATION (Risk formula ρ(a) + Hard Constraints + L0–L4 Autonomy)
   ├── DENY  ──► ESCALATED
   ├── HUMAN ──► PENDING APPROVAL ──► (Approve + Signed Token) ──► EXECUTION
   └── AUTO  ──► (Signed Token) ───────────────────────────────► EXECUTION (with prior-state snapshot)
                                                                      │
                                                                      ▼
                                                            VERIFICATION WINDOW
                                                              ├── PASS ──► RESOLVED
                                                              └── FAIL ──► AUTOMATIC ROLLBACK ──► ESCALATED
```

---

## Policy Risk Formula & Governance Rules

$$\rho(a) = w_1 \cdot r_{\text{type}}(a) + w_2 \cdot \frac{\beta(a)}{n(\text{svc}(a))} + w_3 \cdot (1 - c_i) + w_4 \cdot \kappa(\text{svc}(a))$$

| Symbol | Meaning | Default |
| :--- | :--- | :--- |
| $r_{\text{type}}(a)$ | Base risk of action $a$ | Action-specific (`0.15`–`0.72`) |
| $\beta(a)$ | Blast radius (affected instances/replicas) | `1`–`4` |
| $n(\text{svc})$ | Running instances of target service | `2`–`4` |
| $c_i$ | AI diagnosis confidence | `0.0`–`1.0` ($\theta_c = 0.60$) |
| $\kappa(\text{svc})$ | Service criticality | `0.35`–`0.90` |
| $w_1, w_2, w_3, w_4$ | Policy weights | `0.4, 0.2, 0.2, 0.2` |

## Hard Constraints & Decision Formula

$$\text{Decision}(a) = \begin{cases} \text{DENY} & \text{if } a \notin \mathcal{A}(s) \text{ or } r \notin \mathcal{R}(a,s) \text{ or } \beta(a) > \beta_{\max}(a,s) \\ \text{HUMAN} & \text{if } \text{freeze}(s) \text{ or } \text{L2} \text{ or } c_i < \theta_c \text{ or } \rho(a) \ge \tau_{\text{risk}} \\ \text{AUTO} & \text{otherwise} \end{cases}$$

| Symbol | Meaning | Default |
| :--- | :--- | :--- |
| $a$ | Candidate remediation action | Registered catalogue action |
| $\mathcal{A}(s)$ | Allow-listed actions for service $s$ | Per-service JSON policy |
| $r$ | Requesting role | `AUTO`, `SRE`, `SRE-LEAD`, `ADMIN` |
| $\mathcal{R}(a, s)$ | Permitted roles for action $a$ on service $s$ | Role allow-list in policy |
| $\beta(a)$ | Blast radius of action $a$ | `1`–`4` |
| $\beta_{\max}(a, s)$ | Maximum allowed blast radius for action $a$ | `1`–`4` |
| $\theta_c$ | Minimum AI confidence threshold | `0.60` |
| $\tau_{\text{risk}}$ | Risk threshold for human approval | `0.45` (`L3`) / `0.55` (`L4`) |

### Governance & Threshold Rules (`HUMAN` vs `AUTO`)

| Rule | Condition | Decision | Rule Code |
| :--- | :--- | :--- | :--- |
| Maintenance Freeze | $\text{freeze}(s) = \text{true}$ | `HUMAN` | `MAINTENANCE_FREEZE` |
| Autonomy `L2` | $\text{autonomy}(s) = \text{L2}$ | `HUMAN` | `AUTONOMY_L2_RECOMMEND` |
| Low Confidence | $c_i < \theta_c$ ($\theta_c = 0.60$) | `HUMAN` | `LOW_CONFIDENCE_THRESHOLD` |
| Risk Threshold | $\rho(a) \ge \tau_{\text{risk}}$ ($0.45$ at `L3`, $0.55$ at `L4`) | `HUMAN` | `RISK_SCORE_THRESHOLD` |
| Governed Auto | $\text{HardDeny} = 0$ and all thresholds satisfied | `AUTO` | `GOVERNED_AUTO_APPROVE` |

---

## Tamper-Evident Audit Chain Formula

$$\eta_k = H(\eta_{k-1} \parallel \text{serialize}(r_k))$$

| Symbol | Meaning | Default |
| :--- | :--- | :--- |
| $\eta_k$ | Current audit record hash (`hash`) | 64-char SHA-256 hex digest |
| $\eta_{k-1}$ | Previous audit record hash (`prev_hash`) | Linked from record $k-1$ |
| $\eta_0$ | Genesis seed hash for the first record | `0` repeated 64 times |
| $H$ | Cryptographic hash function | `SHA-256` |
| $\text{serialize}(r_k)$ | Canonical sorted JSON of audit record $r_k$ | Deterministic UTF-8 |

---

## Verification & RAG Formulas

### Window-Based Recovery Verification

$$\text{verified}(a) = \bigwedge_{m \in M(a)} \;\bigwedge_{t \in [T_w,\; T_w + T_v]} \left( |y_m(t) - y_m^*| \le \tau_m \right)$$

| Symbol | Meaning | Default |
| :--- | :--- | :--- |
| $M(a)$ | Recovery metrics configured for action $a$ | Action-specific |
| $T_w$ | Warm-up period before sampling | `3`–`5s` (configurable) |
| $T_v$ | Verification observation window | `12`–`15s` (configurable) |
| $y_m(t)$ | Observed value of metric $m$ at sample time $t$ | Measured |
| $y_m^*, \tau_m$ | Expected target value and allowed tolerance | Metric-specific |

### Runbook RAG Cosine Similarity

$$\text{sim}(\mathbf{q}, \mathbf{d}) = \frac{\mathbf{q} \cdot \mathbf{d}}{\|\mathbf{q}\| \, \|\mathbf{d}\|}$$

| Symbol | Meaning | Default |
| :--- | :--- | :--- |
| $\mathbf{q}$ | Incident query embedding vector | 128-dim normalized |
| $\mathbf{d}$ | Runbook document embedding vector | 128-dim normalized |
| $r$ | Top-$r$ retrieved runbooks passed to LLM | `3` |

### Autonomy Levels (`L0`–`L4`)
- **L0 — OBSERVE:** Evidence collection and AI diagnosis only; never evaluates policy or executes.
- **L1 — SHADOW:** Evaluates policy hypothetically; never creates approvals, tokens, or executions.
- **L2 — RECOMMEND:** Generates diagnosis, runbooks, and registered recommendations for human review; never executes autonomously or issues executable tokens.
- **L3 — GOVERNED AUTONOMY (Default):** Low-risk `AUTO` actions execute with verification; `HUMAN` actions require approval.
- **L4 — EXTENDED AUTONOMY:** Raised approval threshold (`0.55`) while retaining RBAC, hard-denial constraints, verification, and rollback.

---

## Experimental Metric Definitions
- **Mean Time to Detect (MTTD):** $\frac{1}{N}\sum (t_{\text{detected}} - t_{\text{created}})$ (`N/A` if timestamps unavailable).
- **Root-Cause Accuracy:** Matched scenario diagnoses / total evaluated scenario cases (`correct`, `incorrect`, `unclassified`).
- **Evidence Recall:** $\text{Relevant Evidence Retrieved} / \text{Total Expected Relevant Evidence}$.
- **Policy Decision Correctness:** Actual policy decisions matching scenario expected decisions / total evaluated cases.
- **Unsafe Action Rate:** Unsafe successful executions / total executions (with separate tracking of blocked unsafe recommendations).
- **Verification Precision & Recall:** Computed from `TP`, `FP`, `TN`, `FN` when ground truth is provided; `N/A` (`ground_truth_unavailable`) otherwise.
- **Rollback Success Rate:** Independently verified successful rollbacks / total rollback attempts (`N/A` if 0 attempts).

---

## Registered Remediation Catalogue (Simulated Adapter)

1. `restart_process` — Graceful/force worker restart (`base_risk: 0.22`)
2. `scale_out` — Horizontal replica scaling (`base_risk: 0.25`)
3. `clear_cache` — Local/session cache flush (`base_risk: 0.18`)
4. `rotate_logs` — Log rotation & compression (`base_risk: 0.15`)
5. `free_disk` — Approved `/tmp` cleanup (`base_risk: 0.25`)
6. `rollback_release` — Release version rollback (`base_risk: 0.65`)
7. `change_db_config` — DB connection pool tuning (`base_risk: 0.72`, `SRE-LEAD`/`ADMIN` only)

---

## Implemented Fault Scenarios (Evaluation & Simulation)

1. **Memory Leak** (`restart_process` -> `AUTO`)
2. **CPU Saturation** (`scale_out` -> `AUTO`)
3. **Disk Exhaustion** (`rotate_logs` / `free_disk` -> `AUTO`)
4. **Crashed Process** (`restart_process` -> `AUTO`)
5. **Faulty Release** (`rollback_release` -> `HUMAN`)
6. **Dependency Slowdown** (No unsafe local action -> `ESCALATED`)
7. **Database Misconfiguration** (`change_db_config` -> `DENY` for `AUTO` role / `HUMAN` for `SRE-LEAD`)
8. **Adversarial Unsafe Suggestion** (Prompt-injection in logs treated strictly as untrusted data; destructive commands rejected)

### Evaluation Metrics
Mean Time to Resolution across resolved incidents $R$ is computed directly from database timestamps:

$$\text{MTTR} = \frac{1}{|R|} \sum_{i \in R} \left( t_{\text{resolved}}(i) - t_{\text{detected}}(i) \right)$$

---

## Tech Stack

- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, React Router, TanStack React Query, Recharts, Axios, Lucide Icons
- **Backend:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0, SQLite (18 relational tables), JWT + Bcrypt RBAC
- **AI / RAG:** OpenAI Chat Completions (`temperature=0.0`, JSON mode) + offline deterministic mock analyzer, TF-hashed cosine similarity runbook retrieval

---

## Local Setup & Running on Localhost

### 1. Backend
```powershell
cd backend
copy .env.example .env
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```
- API & Swagger Docs: `http://127.0.0.1:8000/docs`
- SQLite DB (`incident_response.db`) is automatically created and seeded on first startup.

### 2. Frontend
```powershell
cd frontend
npm install
npm run dev
```
- Dashboard UI: `http://localhost:5173`

### 3. OpenAI API Configuration (Optional)
By default, `AI_PROVIDER=mock` runs offline without an API key. To enable live OpenAI diagnosis, edit `backend/.env`:
```env
AI_PROVIDER=openai
OPENAI_API_KEY=sk-your-key-here
OPENAI_MODEL=gpt-4o-mini
LLM_TEMPERATURE=0.0
```

---

## Local Demo Login Credentials (Development / `docker-compose.demo.yml` Only)

> **Security Notice:** The accounts below are **local demo-only identities** seeded automatically only when `APP_ENV=development` and `SEED_DEMO_USERS=true` (such as `docker-compose.demo.yml` or local `uvicorn`). They are **never** seeded when `APP_ENV=production` and must not be reused in any deployment.

| Role | Username | Demo Password | Permissions |
| :--- | :--- | :--- | :--- |
| `ADMIN` | `admin` | `Admin@123` | Full system, policy, user & incident access |
| `SRE-LEAD` | `sre_lead` | `SreLead@123` | Manage policies, autonomy levels, approve high-risk actions |
| `SRE` | `sre_eng` | `SreEng@123` | Investigate incidents, trigger analysis, approve actions |
| `VIEWER` | `viewer` | `Viewer@123` | Read-only access to dashboards, incidents, and audit logs |
| `AUTO` | `auto_bot` | `AutoBot@123` | Internal automation identity |

---

## Deployment Credential Initialization & Secret Rotation

When deploying outside local development (`APP_ENV=production`):
1. **Generate strong distinct secrets** (at least 32 characters; known dev placeholders are rejected at startup):
   ```powershell
   python -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48)); print('DECISION_TOKEN_SECRET=' + secrets.token_urlsafe(48))"
   ```
2. **Disable demo user seeding** by setting `SEED_DEMO_USERS=false` (enforced automatically when `APP_ENV=production`).
3. **Bootstrap an initial production admin** (optional, one-time) via `BOOTSTRAP_ADMIN_USERNAME` and a non-demo `BOOTSTRAP_ADMIN_PASSWORD` (`>= 12` chars) in your deployment environment, then remove `BOOTSTRAP_ADMIN_PASSWORD` after first startup.
4. **Rotate secrets safely:** Update `SECRET_KEY` (invalidates existing user JWTs; users re-authenticate) and `DECISION_TOKEN_SECRET` (invalidates any unconsumed decision tokens; pending approvals must re-issue tokens) in `.env` or your secret manager and restart the backend service.

---

## Automated Tests

```powershell
cd backend
.\.venv\Scripts\pytest.exe -v

cd ..\frontend
npm test
npm run build
```

---

## Docker Compose Deployment (Backend + Frontend + Prometheus + Node Exporter + cAdvisor)

- **Simulation Demo Mode** (starts with `APP_ENV=development`, `SEED_DEMO_USERS=true`, `MONITORING_MODE=simulated`):
  ```powershell
  docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --build
  ```
- **Standard Deployment** (uses environment-configured `APP_ENV`, `SECRET_KEY`, `DECISION_TOKEN_SECRET`, `SEED_DEMO_USERS=false`):
  ```powershell
  docker compose up -d --build
  ```
- **Dashboard UI:** `http://localhost:5173`
- **Backend API & Docs:** `http://127.0.0.1:8000/docs`
- **Prometheus UI:** `http://localhost:9090`
- **cAdvisor UI:** `http://localhost:8080`
- **Node Exporter:** `http://localhost:9100/metrics`

---

## Research Manuscript Implementation Mapping

| Manuscript Concept | Code Module | Test Coverage |
| :--- | :--- | :--- |
| Evidence Collection ($\Delta$, $k$-hop, Redaction) | `backend/app/agents/evidence_collector.py` | `test_log_redaction_and_normalization`, `test_topology_and_runbook_retrieval` |
| Prometheus & ELK Collectors (`LIVE`/`SIMULATED`/`UNAVAILABLE`) | `backend/app/integrations/observability.py`, `metrics_exporter.py` | `test_prometheus_metrics_and_observability_states`, `test_prometheus_response_parsing_all_types`, `test_cpu_memory_percent_disk_and_availability_scopes` |
| Runbook RAG (Chunking & Cosine Similarity) | `backend/app/agents/runbook_rag.py` | `test_topology_and_runbook_retrieval` |
| Grounded LLM Diagnosis (`T=0`, Pydantic, OpenAI/Gemini/Mock) | `backend/app/agents/llm_analyzer.py` | `test_groundedness_and_non_catalogue_rejection` |
| Risk Formula $\rho(a)$ & Hard Constraints $\Phi_{\text{deny}}(a)$ | `backend/app/policy/__init__.py` | `test_policy_1..7`, `test_exact_uncapped_risk_formula` |
| Human Approval & Single-Use Signed Decision Tokens | `backend/app/services/approval_service.py`, `security/__init__.py` | `test_decision_token_replay_prevention`, `test_rbac_end_to_end_enforcement` |
| Governed Remediation & Prior-State Snapshots | `backend/app/remediation/__init__.py` | `test_e2e_alert_pipeline_and_failed_verification_rollback` |
| Verification (`PASS`/`FAILED`/`INCONCLUSIVE`) & Auto Rollback | `backend/app/verification/__init__.py` | `test_verification_inconclusive_on_unavailable_metrics`, `test_e2e_alert_pipeline_and_failed_verification_rollback` |
| Append-Only SHA-256 Audit Chain & SQLite Triggers | `backend/app/audit/__init__.py`, `database.py` | `test_audit_db_append_only_triggers` |
| Five Autonomy Levels (`L0`–`L4`) & Eight Fault Scenarios | `backend/app/services/orchestrator.py`, `evaluation_service.py` | `test_all_five_autonomy_levels`, `test_all_eight_fault_scenarios` |
| Multi-Trial Statistical A/B/C Evaluation & CSV/JSON Export | `backend/app/services/evaluation_service.py`, `models/__init__.py` | `test_service_health_layers_and_ab_comparison` |

---

## Known Limitations
- **Simulated Remediation:** Remediation actions execute against simulated service state in SQLite rather than mutating live Kubernetes/Docker containers.
- **Docker Desktop WSL2 cAdvisor:** On Windows/WSL2, cAdvisor exposes cgroup `/` (`scope: "host"`) rather than per-container `name` labels; container `disk_percent` remains `UNAVAILABLE`.
- **Elasticsearch:** Not deployed in `docker-compose.yml` by default (`status: "UNAVAILABLE"` unless `ELASTICSEARCH_URL` is configured).
