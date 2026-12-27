from datetime import datetime, timezone
import math
from typing import Any, Dict, List, Optional
import httpx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ServiceMetric


def _metric_envelope(
    value: Optional[float],
    unit: str,
    source: str,
    status: str,
    scope: str,
    timestamp: Optional[str] = None,
    detail: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "value": value,
        "unit": unit,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "source": source,
        "status": status,  # LIVE | SIMULATED | UNAVAILABLE
        "scope": scope,  # host | container | backend | application_service
        "detail": detail,
    }


def parse_prometheus_response(payload: Any, max_age_seconds: int = 300) -> Dict[str, Any]:
    """Parse vector, scalar, or matrix Prometheus HTTP API responses safely."""
    if not isinstance(payload, dict) or payload.get("status") != "success":
        return {"ok": False, "value": None, "reason": "invalid_or_error_status"}

    data = payload.get("data")
    if not isinstance(data, dict):
        return {"ok": False, "value": None, "reason": "missing_data_field"}

    rtype = data.get("resultType")
    result = data.get("result")

    raw_pair: Optional[List[Any]] = None
    if rtype == "vector":
        if not isinstance(result, list) or len(result) == 0:
            return {"ok": False, "value": None, "reason": "missing_series"}
        first = result[0]
        if not isinstance(first, dict) or not isinstance(first.get("value"), list) or len(first["value"]) < 2:
            return {"ok": False, "value": None, "reason": "malformed_vector_sample"}
        raw_pair = first["value"]
    elif rtype == "scalar":
        if not isinstance(result, list) or len(result) < 2:
            return {"ok": False, "value": None, "reason": "malformed_scalar_sample"}
        raw_pair = result
    elif rtype == "matrix":
        if not isinstance(result, list) or len(result) == 0:
            return {"ok": False, "value": None, "reason": "missing_series"}
        first = result[0]
        values = first.get("values") if isinstance(first, dict) else None
        if not isinstance(values, list) or len(values) == 0:
            return {"ok": False, "value": None, "reason": "malformed_matrix_sample"}
        raw_pair = values[-1]
    else:
        return {"ok": False, "value": None, "reason": f"unsupported_result_type:{rtype}"}

    try:
        ts_val = float(raw_pair[0])
        num_val = float(raw_pair[1])
    except (TypeError, ValueError):
        return {"ok": False, "value": None, "reason": "non_numeric_value"}

    if not math.isfinite(num_val):
        return {"ok": False, "value": None, "reason": "non_finite_value"}
    if not math.isfinite(ts_val):
        return {"ok": False, "value": None, "reason": "invalid_timestamp"}

    age_sec = datetime.now(timezone.utc).timestamp() - ts_val
    if age_sec > max_age_seconds:
        return {"ok": False, "value": None, "reason": "stale_sample"}

    return {
        "ok": True,
        "value": num_val,
        "result_type": rtype,
        "timestamp": datetime.fromtimestamp(ts_val, tz=timezone.utc).isoformat(),
    }


class PrometheusCollector:
    """Modular Prometheus metric collector with explicit LIVE / SIMULATED / UNAVAILABLE states and scopes."""

    def __init__(self, base_url: Optional[str] = None, mode: Optional[str] = None):
        settings = get_settings()
        self.base_url = (base_url if base_url is not None else settings.PROMETHEUS_URL).rstrip("/")
        self.mode = (mode or settings.MONITORING_MODE or "auto").lower()

    def is_configured(self) -> bool:
        return bool(self.base_url)

    def check_connectivity(self) -> Dict[str, Any]:
        if not self.base_url:
            return {"status": "UNAVAILABLE", "configured": False, "url": None, "detail": "PROMETHEUS_URL not set"}
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"{self.base_url}/-/ready")
                if resp.status_code == 200:
                    return {"status": "LIVE", "configured": True, "url": self.base_url, "detail": "Prometheus ready"}
                return {"status": "UNAVAILABLE", "configured": True, "url": self.base_url, "detail": f"HTTP {resp.status_code}"}
        except Exception as exc:
            return {"status": "UNAVAILABLE", "configured": True, "url": self.base_url, "detail": str(exc)}

    def query_instant(self, promql: str) -> Dict[str, Any]:
        if not self.base_url:
            return {"ok": False, "value": None, "reason": "not_configured"}
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.get(f"{self.base_url}/api/v1/query", params={"query": promql})
                resp.raise_for_status()
                payload = resp.json()
            return parse_prometheus_response(payload)
        except httpx.TimeoutException:
            return {"ok": False, "value": None, "reason": "query_timeout"}
        except httpx.HTTPStatusError as exc:
            return {"ok": False, "value": None, "reason": f"http_error_{exc.response.status_code}"}
        except ValueError:
            return {"ok": False, "value": None, "reason": "malformed_json"}
        except Exception as exc:
            return {"ok": False, "value": None, "reason": f"connection_error: {exc}"}

    def collect_structured_metrics(self, db: Session, service_name: str) -> Dict[str, Any]:
        now_iso = datetime.now(timezone.utc).isoformat()
        if self.mode != "simulated" and self.is_configured():
            # Target container selector (backend container in Compose or fallback to container with name)
            container_sel = 'name=~".*aegis-backend.*"'
            live_metrics: Dict[str, Any] = {}

            # 1. Container CPU % (cAdvisor, fallback to VM/host cgroup "/" if per-container cgroup unavailable)
            cpu_scope = "container"
            cpu_q = self.query_instant(f'sum(rate(container_cpu_usage_seconds_total{{{container_sel}}}[1m])) * 100')
            if not cpu_q["ok"]:
                cpu_q = self.query_instant('sum(rate(container_cpu_usage_seconds_total{id="/"}[1m])) * 100')
                if cpu_q["ok"]:
                    cpu_scope = "host"
            live_metrics["cpu_percent"] = (
                _metric_envelope(round(cpu_q["value"], 4), "%", "cadvisor", "LIVE", cpu_scope, cpu_q.get("timestamp"))
                if cpu_q["ok"]
                else _metric_envelope(None, "%", "cadvisor", "UNAVAILABLE", "container", now_iso, cpu_q["reason"])
            )

            # 2. Container Memory % = (working_set / limit) * 100 (cAdvisor, safe against 0/unlimited limit)
            mem_scope = "container"
            mem_ws = self.query_instant(f'sum(container_memory_working_set_bytes{{{container_sel}}})')
            mem_lim = self.query_instant(f'sum(container_spec_memory_limit_bytes{{{container_sel}}})')
            if not (mem_ws["ok"] and mem_lim["ok"]):
                mem_ws = self.query_instant('sum(container_memory_working_set_bytes{id="/"})')
                mem_lim = self.query_instant('sum(container_spec_memory_limit_bytes{id="/"})')
                if mem_ws["ok"] and mem_lim["ok"]:
                    mem_scope = "host"
            if mem_ws["ok"] and mem_lim["ok"] and mem_lim["value"] > 0:
                mem_pct = round((mem_ws["value"] / mem_lim["value"]) * 100.0, 4)
                live_metrics["memory_percent"] = _metric_envelope(
                    mem_pct, "%", "cadvisor", "LIVE", mem_scope, mem_ws.get("timestamp")
                )
            else:
                reason = "unlimited_or_zero_memory_limit" if (mem_ws["ok"] and mem_lim["ok"]) else (mem_ws.get("reason") or mem_lim.get("reason"))
                live_metrics["memory_percent"] = _metric_envelope(
                    None, "%", "cadvisor", "UNAVAILABLE", "container", now_iso, reason
                )

            # 3. Host-level Disk % (node-exporter, explicitly scoped as host)
            disk_q = self.query_instant(
                '100 - (sum(node_filesystem_avail_bytes{fstype!~"tmpfs|overlay|squashfs|proc|sysfs|cgroup.*"}) / clamp_min(sum(node_filesystem_size_bytes{fstype!~"tmpfs|overlay|squashfs|proc|sysfs|cgroup.*"}), 1) * 100)'
            )
            live_metrics["host_disk_percent"] = (
                _metric_envelope(round(disk_q["value"], 4), "%", "node_exporter", "LIVE", "host", disk_q.get("timestamp"))
                if disk_q["ok"]
                else _metric_envelope(None, "%", "node_exporter", "UNAVAILABLE", "host", now_iso, disk_q["reason"])
            )
            # Container-level disk is unavailable unless container FS quota metrics exist
            live_metrics["disk_percent"] = _metric_envelope(
                None, "%", "cadvisor", "UNAVAILABLE", "container", now_iso, "container_disk_quota_unavailable_see_host_disk_percent"
            )

            # 4. Backend HTTP p95 latency & error rate (Prometheus instrumented)
            # Exclude long-running synchronous orchestration endpoints (/alerts, /evaluation/run) from API HTTP latency p95
            lat_q = self.query_instant('histogram_quantile(0.95, sum by (le) (rate(aegis_http_request_duration_seconds_bucket{path!~"/alerts|/evaluation/run|/evaluation/compare"}[5m]))) * 1000')
            if not lat_q["ok"]:
                lat_q = self.query_instant('histogram_quantile(0.95, sum by (le) (rate(aegis_http_request_duration_seconds_bucket[5m]))) * 1000')
            live_metrics["p95_latency_ms"] = (
                _metric_envelope(round(lat_q["value"], 4), "ms", "prometheus", "LIVE", "backend", lat_q.get("timestamp"))
                if lat_q["ok"]
                else _metric_envelope(None, "ms", "prometheus", "UNAVAILABLE", "backend", now_iso, lat_q["reason"])
            )

            err_q = self.query_instant('sum(rate(aegis_http_errors_total[5m])) / clamp_min(sum(rate(aegis_http_requests_total[5m])), 0.000001)')
            live_metrics["error_rate"] = (
                _metric_envelope(round(err_q["value"], 6), "ratio", "prometheus", "LIVE", "backend", err_q.get("timestamp"))
                if err_q["ok"]
                else _metric_envelope(None, "ratio", "prometheus", "UNAVAILABLE", "backend", now_iso, err_q["reason"])
            )

            # 5. Separated Availability Scopes
            up_q = self.query_instant('up{job="aegis-backend"}')
            live_metrics["prometheus_target_up"] = (
                _metric_envelope(round(up_q["value"], 2), "ratio", "prometheus", "LIVE", "backend", up_q.get("timestamp"))
                if up_q["ok"]
                else _metric_envelope(None, "ratio", "prometheus", "UNAVAILABLE", "backend", now_iso, up_q["reason"])
            )

            be_health_q = self.query_instant('aegis_backend_health')
            live_metrics["backend_http_health"] = (
                _metric_envelope(round(be_health_q["value"], 2), "ratio", "prometheus", "LIVE", "backend", be_health_q.get("timestamp"))
                if be_health_q["ok"]
                else _metric_envelope(None, "ratio", "prometheus", "UNAVAILABLE", "backend", now_iso, be_health_q["reason"])
            )

            svc_avail_q = self.query_instant(f'aegis_service_health_status{{service="{service_name}"}}')
            if not svc_avail_q["ok"]:
                svc_avail_q = self.query_instant(f'aegis_service_health_status{{exported_service="{service_name}"}}')
            live_metrics["availability"] = (
                _metric_envelope(round(svc_avail_q["value"], 4), "ratio", "prometheus", "LIVE", "application_service", svc_avail_q.get("timestamp"))
                if svc_avail_q["ok"]
                else _metric_envelope(None, "ratio", "prometheus", "UNAVAILABLE", "application_service", now_iso, svc_avail_q["reason"])
            )

            any_live = any(m["status"] == "LIVE" for m in live_metrics.values())
            if any_live or self.mode == "live":
                all_live = all(m["status"] == "LIVE" for m in live_metrics.values())
                return {
                    "collection_status": "LIVE" if all_live else ("PARTIAL_LIVE" if any_live else "UNAVAILABLE"),
                    "metrics": live_metrics,
                }

        if self.mode == "live":
            return {
                "collection_status": "UNAVAILABLE",
                "metrics": {
                    k: _metric_envelope(None, u, "prometheus", "UNAVAILABLE", sc, now_iso, "live_mode_prometheus_unavailable")
                    for k, u, sc in [
                        ("cpu_percent", "%", "container"),
                        ("memory_percent", "%", "container"),
                        ("host_disk_percent", "%", "host"),
                        ("disk_percent", "%", "container"),
                        ("p95_latency_ms", "ms", "backend"),
                        ("error_rate", "ratio", "backend"),
                        ("prometheus_target_up", "ratio", "backend"),
                        ("backend_http_health", "ratio", "backend"),
                        ("availability", "ratio", "application_service"),
                    ]
                },
            }

        latest = (
            db.query(ServiceMetric)
            .filter(ServiceMetric.service_name == service_name)
            .order_by(ServiceMetric.timestamp.desc())
            .first()
        )
        if not latest:
            return {
                "collection_status": "UNAVAILABLE",
                "metrics": {
                    k: _metric_envelope(None, u, "database_simulation", "UNAVAILABLE", sc, now_iso, "no_metric_records")
                    for k, u, sc in [
                        ("cpu_percent", "%", "application_service"),
                        ("memory_percent", "%", "application_service"),
                        ("host_disk_percent", "%", "host"),
                        ("disk_percent", "%", "application_service"),
                        ("p95_latency_ms", "ms", "application_service"),
                        ("error_rate", "ratio", "application_service"),
                        ("availability", "ratio", "application_service"),
                    ]
                },
            }

        ts_iso = latest.timestamp.isoformat() if latest.timestamp else now_iso
        return {
            "collection_status": "SIMULATED",
            "metrics": {
                "cpu_percent": _metric_envelope(round(latest.cpu_percent, 2), "%", "simulated_db", "SIMULATED", "application_service", ts_iso),
                "memory_percent": _metric_envelope(round(latest.memory_percent, 2), "%", "simulated_db", "SIMULATED", "application_service", ts_iso),
                "host_disk_percent": _metric_envelope(round(latest.disk_percent, 2), "%", "simulated_db", "SIMULATED", "host", ts_iso),
                "disk_percent": _metric_envelope(round(latest.disk_percent, 2), "%", "simulated_db", "SIMULATED", "application_service", ts_iso),
                "p95_latency_ms": _metric_envelope(round(latest.p95_latency_ms, 2), "ms", "simulated_db", "SIMULATED", "application_service", ts_iso),
                "error_rate": _metric_envelope(round(latest.error_rate, 4), "ratio", "simulated_db", "SIMULATED", "application_service", ts_iso),
                "availability": _metric_envelope(round(latest.availability, 4), "ratio", "simulated_db", "SIMULATED", "application_service", ts_iso),
            },
        }

    def sample_service_metrics(self, db: Session, service_name: str) -> Dict[str, Any]:
        structured = self.collect_structured_metrics(db, service_name)
        m = structured["metrics"]
        return {
            "collection_status": structured["collection_status"],
            "cpu_percent": m["cpu_percent"]["value"],
            "memory_percent": m["memory_percent"]["value"],
            "disk_percent": m["disk_percent"]["value"],
            "host_disk_percent": m["host_disk_percent"]["value"],
            "p95_latency_ms": m["p95_latency_ms"]["value"],
            "error_rate": m["error_rate"]["value"],
            "availability": m["availability"]["value"],
            "envelopes": m,
        }


class ELKLogCollector:
    """Modular Elasticsearch/ELK log collector with explicit LIVE / SIMULATED / UNAVAILABLE states."""

    def __init__(self, base_url: Optional[str] = None, index_pattern: Optional[str] = None):
        settings = get_settings()
        self.base_url = (base_url if base_url is not None else settings.ELASTICSEARCH_URL).rstrip("/")
        self.index_pattern = index_pattern or settings.ELASTICSEARCH_INDEX or "logs-*"

    def is_configured(self) -> bool:
        return bool(self.base_url)

    def check_connectivity(self) -> Dict[str, Any]:
        if not self.base_url:
            return {"status": "UNAVAILABLE", "configured": False, "url": None, "index": self.index_pattern, "detail": "ELASTICSEARCH_URL not set"}
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"{self.base_url}/_cluster/health")
                if resp.status_code == 200:
                    return {"status": "LIVE", "configured": True, "url": self.base_url, "index": self.index_pattern, "detail": "Elasticsearch reachable"}
                return {"status": "UNAVAILABLE", "configured": True, "url": self.base_url, "index": self.index_pattern, "detail": f"HTTP {resp.status_code}"}
        except Exception as exc:
            return {"status": "UNAVAILABLE", "configured": True, "url": self.base_url, "index": self.index_pattern, "detail": str(exc)}

    def fetch_recent_logs(
        self,
        service_name: str,
        minutes: int = 15,
        size: int = 50,
        severity: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not self.base_url:
            return {"status": "UNAVAILABLE", "source": "elasticsearch", "logs": [], "detail": "not_configured"}
        try:
            must_clauses: List[Dict[str, Any]] = [{"match": {"service": service_name}}]
            if severity:
                must_clauses.append({"match": {"level": severity.upper()}})
            if correlation_id:
                must_clauses.append({"match": {"correlation_id": correlation_id}})

            query = {
                "size": size,
                "query": {
                    "bool": {
                        "must": must_clauses,
                        "filter": [{"range": {"@timestamp": {"gte": f"now-{minutes}m"}}}],
                    }
                },
                "sort": [{"@timestamp": {"order": "desc"}}],
            }
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(f"{self.base_url}/{self.index_pattern}/_search", json=query)
                resp.raise_for_status()
                hits = resp.json().get("hits", {}).get("hits", [])
                parsed = [
                    {
                        "level": str(h.get("_source", {}).get("level", "INFO")).upper(),
                        "message": str(h.get("_source", {}).get("message", "")),
                        "timestamp": h.get("_source", {}).get("@timestamp"),
                        "source": "elasticsearch_live",
                    }
                    for h in hits
                ]
                return {"status": "LIVE", "source": "elasticsearch", "logs": parsed, "detail": f"Retrieved {len(parsed)} logs"}
        except Exception as exc:
            return {"status": "UNAVAILABLE", "source": "elasticsearch", "logs": [], "detail": str(exc)}
