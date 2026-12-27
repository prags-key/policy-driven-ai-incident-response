# Known Limitations

1. **Simulated Remediation Adapter:** All 7 remediation operations mutate simulated service state in SQLite rather than real Kubernetes pods, Docker containers, or cloud databases.
2. **Docker Desktop (WSL2) cAdvisor Scope:** On Windows/WSL2, cAdvisor exposes host/VM cgroup `/` (`scope: "host"`) rather than per-container `name` labels; container-level `disk_percent` remains `UNAVAILABLE`.
3. **Elasticsearch Not Deployed:** `ELKLogCollector` is implemented and tested for `UNAVAILABLE` fallback, but no Elasticsearch container is included in `docker-compose.yml`.
4. **Verification Precision & Recall Oracle:** Requires external `verification_ground_truth` labels; returns `null` (`N/A`) on unlabeled live runs.
5. **Mock vs. Live LLM Evaluation:** Automated benchmark runs in this report used `AI_PROVIDER=mock` (`deterministic-mock-v1`); live `openai` and `gemini` providers are integrated and configurable via `backend/.env`.
6. **SQLite Audit Threat Model:** SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers prevent application/SQL mutations, not OS-level file replacement by a privileged host administrator.
7. **Not Production-Ready:** Intended strictly as a research and conference demonstration prototype.
