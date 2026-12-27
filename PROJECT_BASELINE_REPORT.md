# Project Baseline Audit Report

**Repository:** `https://github.com/prags-key/policy-driven-ai-incident-response`  
**Branch:** `main`  
**HEAD Commit:** `3c91c54` (`fix(audit): fix faulty_release mock priority, rollback restoration verification, L2 policy eval, and MTTD null handling`)  
**Audit Date:** 2026-12-27  

---

## 1. Git & Runtime Baseline
- **Working Tree:** Modified (`evaluation_service.py`, `verification/__init__.py`, `test_framework.py`, `EvaluationPage.tsx`, `backend/policies/*.json`) + untracked validation docs (`FINAL_VALIDATION_REPORT.md`, `METRIC_DEFINITIONS.md`, `EXPERIMENT_REPRODUCIBILITY.md`, `MANUSCRIPT_TRACEABILITY.md`) and untracked `policy-driven-ai-incident-response/` directory.
- **Running Docker Stack:**
  - `aegis-backend` (`Up`, `:8000`)
  - `aegis-frontend` (`Up`, `:5173`)
  - `aegis-prometheus` (`Up`, `:9090`)
  - `aegis-node-exporter` (`Up`, `:9100`)
  - `aegis-cadvisor` (`Up (healthy)`, `:8080`)
- **Automated Tests at Baseline:** Backend `26/26` `pytest` passing; Frontend `2/2` `node --test` passing; `tsc && vite build` passing.

---

## 2. Identified Issues & Gaps

| Severity | Affected File / Function | Evidence of Issue | Expected Behavior | Recommended Correction |
| :--- | :--- | :--- | :--- | :--- |
| **Medium** | `backend/app/api/routes.py` | Only `GET /health` exists; no dedicated `GET /ready` readiness probe checking DB + runbooks + policies. | Provide both `/health` (liveness) and `/ready` (readiness). | Add `GET /ready` verifying DB connectivity, seeded policies, and runbooks. |
| **Medium** | `backend/run_benchmark.py` (missing) | Benchmark experiments currently require calling `POST /evaluation/compare` via HTTP; no standalone CLI benchmark runner script exists. | Documented CLI command to run all 8 scenarios across `L0`/`L2`/`L3` and export CSV + JSON. | Add `backend/run_benchmark.py` wrapping `run_ab_comparison_experiment` and writing CSV/JSON reports. |
| **Low** | `policy-driven-ai-incident-response/` | Untracked directory present in repository root from earlier check. | Clean repository root without stray nested clone/folder. | Inspect and remove if empty/unused before final release. |
| **Low** | `docker-compose.yml` (WSL2 cAdvisor) | Docker Desktop WSL2 cAdvisor exposes host `/` cgroup only; container `disk_percent` is `UNAVAILABLE`. | Retain honest `scope: "host"` and `UNAVAILABLE` container disk status; document limitation. | Document in `OBSERVABILITY_REPORT.md` and `KNOWN_LIMITATIONS.md` (no code fabrication). |
| **Low** | `ELKLogCollector` (`observability.py`) | Elasticsearch is not deployed in `docker-compose.yml`; `ELASTICSEARCH_URL` is unset (`UNAVAILABLE`). | Keep explicit `UNAVAILABLE` state when unset; document setup. | Document in `OBSERVABILITY_REPORT.md` and `DEPLOYMENT_GUIDE.md`. |
| **Low** | `remediation/__init__.py` | Remediation executes via local simulation adapter (`SIMULATION_HANDLERS`). | Clearly label `SIMULATED` everywhere; never claim live Kubernetes mutation. | Document in `ARCHITECTURE.md` and `KNOWN_LIMITATIONS.md`. |

*(No Critical or High-severity defects remain open at baseline `3c91c54` + working-tree fixes.)*
