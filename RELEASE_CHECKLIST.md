# Release Checklist

- [x] Repository baseline audit completed (`PROJECT_BASELINE_REPORT.md`)
- [x] Critical and high-priority bugs resolved
- [x] Secret hardening & production startup guard implemented (`config.py`, `seed_service.py`, `.env.example`, `docker-compose.yml`, `docker-compose.demo.yml`)
- [x] All autonomy levels (`L0`–`L4`) tested (`test_all_five_autonomy_levels`, `test_autonomy_levels_execution_and_token_boundaries`)
- [x] Rollback success and failure tested (`test_e2e_alert_pipeline_and_failed_verification_rollback`, `test_rollback_mismatch_paths_and_token_security`)
- [x] Token, RBAC, and production secret validation tests passed (`28/28` pytest)
- [x] Audit-chain integrity verified (`183` Docker demo records `valid: true` in pre-release review; SQLite triggers tested in pytest)
- [x] All eight scenarios reproducible (`test_all_eight_fault_scenarios`)
- [x] Latest 48-trial benchmark (`EXP-639E0D87`, `2 trials × 8 scenarios × 3 modes`) and historical 24-trial baseline (`EXP-2D21C20D`) exported and reconciled
- [x] Metrics calculated from actual records (`evaluation_service.py`, `L0`/`L2` unsafe action rate `N/A` when `0` executions)
- [x] CSV and JSON exports validated (`/evaluation/export`, `evaluation/reports/`)
- [x] Mock and live LLM results separated (`provider`/`model` stored per run/trial; `EXP-639E0D87` clearly labeled `mock`)
- [x] Prometheus and monitoring sources validated (`aegis-backend`, `prometheus`, `node-exporter`, `cadvisor` UP)
- [x] Docker Compose base and demo configurations validated (`docker compose config -q`)
- [x] Frontend workflows, tests, and production build passed (`npm test` 2/2, `npm run build` 0 errors)
- [x] Nested `policy-driven-ai-incident-response/` directory inspected and safely excluded via `.gitignore`
- [x] Documentation suite reconciled (`TEST_REPORT.md`, `FINAL_PROJECT_COMPLETION_REPORT.md`, `V1_RELEASE_REVIEW.md`, `KNOWN_LIMITATIONS.md`, `V1_FINAL_SECURITY_REVIEW.md`)
- [ ] Final security review (`V1_FINAL_SECURITY_REVIEW.md`) reviewed by user before final tag/push
