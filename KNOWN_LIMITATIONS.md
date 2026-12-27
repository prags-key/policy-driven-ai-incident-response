# Known Limitations

1. **Simulated Remediation Adapter:** All 7 remediation operations mutate simulated service state in SQLite rather than real Kubernetes pods, Docker containers, or cloud databases.
2. **Docker Desktop (WSL2) cAdvisor Scope:** On Windows/WSL2, cAdvisor exposes host/VM cgroup `/` (`scope: "host"`) rather than per-container `name` labels; container-level `disk_percent` remains `UNAVAILABLE`.
3. **Elasticsearch Not Deployed:** `ELKLogCollector` is implemented and tested for `UNAVAILABLE` fallback, but no Elasticsearch container is included in `docker-compose.yml`.
4. **Verification Precision & Recall Oracle:** Requires external `verification_ground_truth` labels; returns `null` (`N/A`) on unlabeled live runs.
5. **Mock vs. Live LLM Evaluation:** Automated benchmark runs (`EXP-639E0D87` and historical `EXP-2D21C20D`) used `AI_PROVIDER=mock` (`deterministic-mock-v1`) and must not be interpreted as live LLM evaluations; `openai` and `gemini` providers are integrated and configurable via `backend/.env`.
6. **SQLite Audit Threat Model:** SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers prevent application/SQL mutations, not OS-level file replacement by a privileged host administrator.
7. **Frontend Demo Quick-Fill:** `frontend/src/pages/LoginPage.tsx` includes local-demo quick-fill buttons corresponding to `DEMO_SEED_USERS` (`APP_ENV=development` + `SEED_DEMO_USERS=true` only); in `APP_ENV=production`, demo accounts are not seeded and operators must sign in with provisioned credentials.
8. **Not Production-Ready:** Intended strictly as a research and conference demonstration prototype.
