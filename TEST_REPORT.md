# Automated Test & Quality Report

| Suite | Command | Result | Scope |
| :--- | :--- | :--- | :--- |
| Python Syntax Check | `.\.venv\Scripts\python.exe -m compileall -q app tests run_benchmark.py` | **PASSED** (`exit=0`) | All backend modules, tests, and CLI runner |
| Backend Unit & Integration Tests | `.\.venv\Scripts\pytest.exe -v` | **27/27 PASSED** (`18.72s`) | Redaction, RAG, Policy $\rho(a)$ & Hard Constraints, RBAC, L0–L4, 8 Scenarios, Rollback Mismatch, Token Security, Audit Triggers, Prometheus/ELK States, `/ready`, A/B/C Comparison |
| Frontend Unit Tests | `npm test` (`node --test tests/*.test.mjs`) | **2/2 PASSED** (`189.88ms`) | RBAC permission guards and page/endpoint wiring |
| Frontend Production Build | `npm run build` (`tsc && vite build`) | **PASSED** (`0` errors) | TypeScript strict check + Vite bundle (`813.76 kB` JS, `30.49 kB` CSS) |
| Docker Compose Validation | `docker compose config -q` | **PASSED** (`exit=0`) | 5 services (`backend`, `frontend`, `prometheus`, `node-exporter`, `cadvisor`) + healthchecks |
| CLI Benchmark Runner | `.\.venv\Scripts\python.exe run_benchmark.py --trials 1` | **PASSED** (`EXP-2D21C20D`) | Persisted JSON & CSV trial exports |
| Live Readiness Probe | `GET http://127.0.0.1:8000/ready` | **PASSED** (`200 OK`) | `{"status":"ready","database":"connected","services":5,"policies":5,"runbooks":7}` |
