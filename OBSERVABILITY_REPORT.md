# Observability & Monitoring Report

## Monitoring Sources Status

| Source | Deployed | Reachable | Fresh Data | Available Metrics & Scope | Unavailable Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Backend `/metrics`** | Yes (`aegis-backend:8000`) | Yes | Yes | HTTP counts/latency/errors, incidents, LLM/policy/remediation/verification/rollback counters, `aegis_service_health_status`, `aegis_service_dependency_health` (`BACKEND` / `APPLICATION_SERVICE`) | Returns `UNAVAILABLE` if unreachable |
| **Prometheus** | Yes (`aegis-prometheus:9090`) | Yes | Yes | Scrapes `prometheus`, `aegis-backend`, `node-exporter`, `cadvisor` | `PrometheusCollector` returns `UNAVAILABLE` in `live` mode |
| **Node Exporter** | Yes (`aegis-node-exporter:9100`) | Yes | Yes | `host_disk_percent` (`scope: "host"`, `%`) | `UNAVAILABLE` |
| **cAdvisor** | Yes (`aegis-cadvisor:8080`) | Yes | Yes | `cpu_percent` (`%`), `memory_percent` (`%`) at `scope: "host"` (Docker Desktop WSL2 `/` cgroup) | Per-container `disk_percent` remains `UNAVAILABLE` |
| **Elasticsearch (`ELKLogCollector`)** | No | No | No | `UNAVAILABLE` (`ELASTICSEARCH_URL` unset) | Falls back to `USER_PROVIDED` or `SIMULATED` logs |

## Data Quality Guarantees
- Every metric envelope includes `{value, unit, timestamp, source, scope, status, detail}`.
- Invalid (`NaN`, `+Inf`, `-Inf`), empty, timed-out, HTTP-error, malformed JSON, and stale (`>300s`) Prometheus responses return `ok: False, value: None` (never converted to `0`).
- Frontend `OverviewPage.tsx` and `IncidentDetailsPage.tsx` display `LIVE`, `SIMULATED`, and `UNAVAILABLE` badges explicitly.
