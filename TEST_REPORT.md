# Automated Test & Quality Report

## 1. Latest Verification Results (Working Tree — Pre-Release Security & Doc Update)

| Suite | Command | Result | Scope & Environment |
| :--- | :--- | :--- | :--- |
| Python Syntax Check | `.\.venv\Scripts\python.exe -m compileall -q app tests run_benchmark.py` | **PASSED** (`exit=0`) | All backend modules, tests, and CLI runner |
| Backend Unit & Integration Tests | `.\.venv\Scripts\pytest.exe -v` | **30/30 PASSED** (`23.81s`) | Isolated simulation (`TestClient` + temp SQLite): Redaction, RAG, Policy $\rho(a)$ & Hard Constraints, RBAC, L0–L4, 8 Scenarios, Rollback Mismatch, Token Security, Audit Triggers, Prometheus/ELK States, `/ready`, A/B/C Comparison, Production Secret & Demo-Seed Guard, Top-1 RCA / Top-1 Action / Policy Decision Accuracy |
| Frontend Unit Tests | `npm test` (`node --test tests/*.test.mjs`) | **2/2 PASSED** (`136.28ms`) | RBAC permission guards and page/endpoint wiring |
| Frontend Production Build | `npm run build` (`tsc && vite build`) | **PASSED** (`10.05s`, `0` errors) | TypeScript strict check + Vite bundle (`815.57 kB` JS, `30.57 kB` CSS) |
| Docker Compose Validation (Base) | `docker compose config -q` | **PASSED** (`exit=0`) | 5 services (`backend`, `frontend`, `prometheus`, `node-exporter`, `cadvisor`) + healthchecks |
| Docker Compose Validation (Demo) | `docker compose -f docker-compose.yml -f docker-compose.demo.yml config -q` | **PASSED** (`exit=0`) | Simulation demo overlay (`APP_ENV=development`, `SEED_DEMO_USERS=true`, `MONITORING_MODE=simulated`) |

## 2. Benchmark & Live Integration Evidence (Distinguished by Mode)

| Check | Command / Endpoint | Evidence | Mode / Scope |
| :--- | :--- | :--- | :--- |
| **Latest 48-Trial Benchmark (with `root_cause_accuracy`, `top_1_accuracy`, `policy_decision_accuracy`)** | `.\.venv\Scripts\python.exe run_benchmark.py --service checkout-api --seed 42 --trials 2` | **PASSED** (`EXP-E3D65DD2`) | **Mock LLM** (`deterministic-mock-v1`), **Simulated** monitoring; `2 trials × 8 scenarios × 3 autonomy modes` = 48 trials (`evaluation/reports/benchmark_EXP-E3D65DD2.json` & `.csv`) |
| **Previous 48-Trial Benchmarks** | `.\.venv\Scripts\python.exe run_benchmark.py --service checkout-api --seed 42 --trials 2` | **PASSED** (`EXP-5C5B23E2`, `EXP-639E0D87`) | **Historical evidence** (`48` trials from earlier schema iterations) |
| **Historical Benchmark Baseline** | `.\.venv\Scripts\python.exe run_benchmark.py --trials 1` | **PASSED** (`EXP-2D21C20D`) | **Historical evidence** (`trials=1`, 24 trials total; Mock LLM, Simulated monitoring) |
| **Historical Commit Baseline** | `pytest -v` @ `3c91c54` | **25/25 PASSED** | **Historical baseline** prior to rollback-mismatch, `/ready`, and secret-validation tests |
| **Docker Simulation Demo** | `docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d` | **PASSED** (`INC-0039` AUTO, `INC-0040` HUMAN->APPROVED, `INC-0041` DENY; `183` audit records `valid: true`) | **Docker simulation demonstration** (`MONITORING_MODE=simulated`, Mock LLM) |
| **Live Readiness & Monitoring** | `GET http://127.0.0.1:8000/ready` | **PASSED** (`200 OK`, `services: 5, policies: 5, runbooks: 7`) | **Live container** (`aegis-backend`, `prometheus`, `node-exporter`, `cadvisor` UP; host-scope cAdvisor on WSL2) |
| **Live LLM Evaluation** | `AI_PROVIDER=openai` / `gemini` | **NOT RUN** in automated benchmark | Live LLM providers implemented & configurable via `.env`, not executed in `EXP-639E0D87` |
