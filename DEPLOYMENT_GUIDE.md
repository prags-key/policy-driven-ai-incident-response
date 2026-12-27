# Deployment Guide

## 1. Environment Configuration
Copy `backend/.env.example` to `backend/.env` and generate strong 256-bit secrets for `SECRET_KEY` and `DECISION_TOKEN_SECRET`:
```powershell
cd backend
copy .env.example .env
```
Key variables:
- `PROMETHEUS_URL=http://prometheus:9090` (in Docker) or `http://localhost:9090`
- `MONITORING_MODE=auto` (`auto`, `live`, or `simulated`)
- `ELASTICSEARCH_URL=` (optional; `UNAVAILABLE` if unset)
- `AI_PROVIDER=mock` (`mock`, `openai`, or `gemini`)

## 2. Docker Compose Deployment (Recommended Full Stack)
```powershell
docker compose up -d --build
```
Services started (with `prometheus` and `backend` health checks):
- **Frontend UI:** `http://localhost:5173`
- **Backend API & Swagger Docs:** `http://127.0.0.1:8000/docs`
- **Health & Readiness:** `GET /health` and `GET /ready`
- **Prometheus:** `http://localhost:9090`
- **cAdvisor:** `http://localhost:8080`
- **Node Exporter:** `http://localhost:9100/metrics`

## 3. Local Development Startup (Without Docker)
**Backend:**
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```
**Frontend:**
```powershell
cd frontend
npm install
npm run dev
```

## 4. Clean Database Initialization
SQLite (`incident_response.db`) initializes all 20 tables, SQLite append-only triggers, seed users, 5 services, 5 policies, 7 actions, and 7 runbooks automatically on first startup.
