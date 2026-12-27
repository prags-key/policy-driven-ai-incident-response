# Release Checklist

- [x] Repository baseline audit completed (`PROJECT_BASELINE_REPORT.md`)
- [x] Critical and high-priority bugs resolved
- [x] All autonomy levels (`L0`–`L4`) tested (`test_all_five_autonomy_levels`, `test_autonomy_levels_execution_and_token_boundaries`)
- [x] Rollback success and failure tested (`test_e2e_alert_pipeline_and_failed_verification_rollback`, `test_rollback_mismatch_paths_and_token_security`)
- [x] Token and RBAC security tests passed (`27/27` pytest)
- [x] Audit-chain integrity verified (`167` live records `valid: true`, SQLite triggers tested)
- [x] All eight scenarios reproducible (`test_all_eight_fault_scenarios`)
- [x] Benchmark runner works (`backend/run_benchmark.py` -> `EXP-2D21C20D`)
- [x] Metrics calculated from actual records (`evaluation_service.py`)
- [x] CSV and JSON exports validated (`/evaluation/export`)
- [x] Mock and live LLM results separated (`provider`/`model` stored per run/trial)
- [x] Prometheus and monitoring sources validated (`aegis-backend`, `prometheus`, `node-exporter`, `cadvisor` UP)
- [x] Docker Compose configuration & readiness validated (`docker compose config -q`, `GET /ready`)
- [x] Frontend workflows & tests passed (`npm test` 2/2, `npm run build` 0 errors)
- [x] Documentation suite completed
- [ ] Final completion report reviewed by user
- [ ] Release commit and tag created (awaiting user approval)
