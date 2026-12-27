from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

# Low-cardinality application metrics (no unrestricted incident_id labels)
HTTP_REQUEST_COUNT = Counter(
    "aegis_http_requests_total",
    "Total HTTP requests processed by the backend",
    ["method", "path", "status"],
)
HTTP_REQUEST_DURATION = Histogram(
    "aegis_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "path"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.35, 0.5, 0.75, 1.0, 1.5, 2.5, 5.0, 10.0),
)
HTTP_ERROR_COUNT = Counter(
    "aegis_http_errors_total",
    "Total HTTP 5xx/4xx error responses",
    ["method", "path", "status"],
)

INCIDENT_COUNT = Counter(
    "aegis_incidents_total",
    "Total incidents ingested",
    ["service", "severity"],
)
INCIDENT_PROCESSING_DURATION = Histogram(
    "aegis_incident_processing_duration_seconds",
    "End-to-end incident pipeline processing duration",
    ["service"],
)
LLM_ANALYSIS_DURATION = Histogram(
    "aegis_llm_analysis_duration_seconds",
    "LLM incident diagnosis duration",
    ["provider"],
)
POLICY_DECISION_COUNT = Counter(
    "aegis_policy_decisions_total",
    "Policy engine decisions",
    ["decision", "autonomy_level"],
)
REMEDIATION_EXECUTION_COUNT = Counter(
    "aegis_remediation_executions_total",
    "Remediation executions attempted",
    ["action_id", "mode"],
)
REMEDIATION_FAILURE_COUNT = Counter(
    "aegis_remediation_failures_total",
    "Remediation execution failures",
    ["action_id"],
)
VERIFICATION_OUTCOME_COUNT = Counter(
    "aegis_verification_outcomes_total",
    "Verification window outcomes",
    ["outcome"],
)
ROLLBACK_COUNT = Counter(
    "aegis_rollbacks_total",
    "Automatic rollbacks executed",
    ["action_id"],
)
ACTIVE_OPEN_INCIDENTS = Gauge(
    "aegis_active_open_incidents",
    "Current count of open incidents",
)
BACKEND_HEALTH_GAUGE = Gauge(
    "aegis_backend_health",
    "Backend API process health (1=healthy)",
)
BACKEND_HEALTH_GAUGE.set(1.0)

SERVICE_HEALTH_GAUGE = Gauge(
    "aegis_service_health_status",
    "Monitored service health (1=HEALTHY, 0.5=DEGRADED, 0=DOWN)",
    ["service"],
)
SERVICE_DEPENDENCY_HEALTH_GAUGE = Gauge(
    "aegis_service_dependency_health",
    "Dependency health status for monitored service (1=all healthy, 0=degraded)",
    ["service"],
)


def set_service_health_metric(service_name: str, health_status: str, deps_healthy: bool = True) -> None:
    val = 1.0 if health_status == "HEALTHY" else (0.5 if health_status == "DEGRADED" else 0.0)
    SERVICE_HEALTH_GAUGE.labels(service=service_name).set(val)
    SERVICE_DEPENDENCY_HEALTH_GAUGE.labels(service=service_name).set(1.0 if deps_healthy else 0.0)


def render_prometheus_metrics():
    return generate_latest(), CONTENT_TYPE_LATEST
