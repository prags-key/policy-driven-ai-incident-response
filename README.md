# AegisAI — Policy-Driven AI Framework for Autonomous Incident Response

An end-to-end, full-stack AIOps platform for cloud-native systems that combines **evidence-grounded LLM diagnosis** with **deterministic policy governance**, **human-in-the-loop approvals**, **window-based recovery verification**, **automatic rollback**, and **SHA-256 hash-chained audit logging**.

---

## Core Architecture & Safety Principles

1. **Zero Direct LLM Execution:** The LLM analysis engine never holds execution credentials and never runs shell commands. It outputs strict, schema-validated JSON referencing only observed evidence IDs (`E1..En`) and pre-registered catalogue actions.
2. **Deterministic Policy Gate:** Every recommended action is evaluated by an independent Policy Engine before execution, returning `AUTO`, `HUMAN`, or `DENY`.
3. **Single-Use Signed Decision Tokens:** Actions execute only when accompanied by a short-lived, HMAC-signed JWT decision token bound to `(incident_id, action_id, params, policy_version)` with JTI replay prevention.
4. **Window-Based Verification & Automatic Rollback:** Every remediation snapshots prior system state, monitors recovery metrics over a configurable warm-up and verification window, and automatically restores prior state + escalates if any metric breaches tolerance.
5. **Tamper-Evident Audit Trail:** Every pipeline stage (`EVIDENCE`, `ANALYSIS`, `POLICY`, `APPROVAL`, `EXECUTION`, `VERIFICATION`, `ROLLBACK`, `ESCALATION`, `POLICY_ADMIN`, `AUTONOMY_CHANGE`) is recorded in an append-only SQLite table chained via SHA-256:

$$\eta_k = \text{SHA256}(\eta_{k-1} \parallel \text{canonical\_json}(r_k))$$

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

### Hard Constraints (Override Risk Score)
- **DENY** if action is not in the service allow-list, requesting role is not permitted, or $\beta(a) > \text{max\_blast\_radius}$.
- **HUMAN** if maintenance freeze is enabled, $c_i < 0.60$, or $\rho(a) \ge 0.45$ (`0.55` at `L4`).
- **AUTO** only when all hard constraints and thresholds pass.

### Autonomy Levels (`L0`–`L4`)
- **L0 — OBSERVE:** Evidence collection and AI diagnosis only.
- **L1 — SHADOW:** Full policy evaluation without execution.
- **L2 — RECOMMEND:** All eligible actions require human approval.
- **L3 — GOVERNED AUTONOMY (Default):** Low-risk `AUTO` actions execute with verification; others require approval.
- **L4 — EXTENDED AUTONOMY:** Raised approval threshold (`0.55`) for high-trust services.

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

## Demo Login Credentials

| Role | Username | Password | Permissions |
| :--- | :--- | :--- | :--- |
| `ADMIN` | `admin` | `Admin@123` | Full system, policy, user & incident access |
| `SRE-LEAD` | `sre_lead` | `SreLead@123` | Manage policies, autonomy levels, approve high-risk actions |
| `SRE` | `sre_eng` | `SreEng@123` | Investigate incidents, trigger analysis, approve actions |
| `VIEWER` | `viewer` | `Viewer@123` | Read-only access to dashboards, incidents, and audit logs |
| `AUTO` | `auto_bot` | `AutoBot@123` | Internal automation identity |

---

## Automated Tests

```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```
All 12 unit & integration tests verify log redaction, topology & runbook RAG, policy `AUTO`/`HUMAN`/`DENY` decisions, blast-radius/RBAC/freeze constraints, groundedness validation, decision-token replay prevention, failed-verification rollback, and SHA-256 audit hash-chain integrity.
