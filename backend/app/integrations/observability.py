from datetime import datetime, timezone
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
    timestamp: Optional[str] = None,
    detail: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "value": value,
        "unit": unit,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "source": source,
        "status": status,  # LIVE | SIMULATED | UNAVAILABLE
        "detail": detail,
    }


class PrometheusCollector:
    """Modular Prometheus metric collector with explicit LIVE / SIMULATED / UNAVAILABLE states."""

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
                data = resp.json()
                result = data.get("data", {}).get("result", [])
                if not result:
                    return {"ok": False, "value": None, "reason": "missing_series"}
                ts_val = float(result[0]["value"][0])
                raw_val = float(result[0]["value"][1])
                if raw_val != raw_val:  # NaN check
                    return {"ok": False, "value": None, "reason": "invalid_nan"}
                age_sec = datetime.now(timezone.utc).timestamp() - ts_val
                if age_sec > 300:
                    return {"ok": False, "value": None, "reason": "stale_sample"}
                return {"ok": True, "value": raw_val, "timestamp": datetime.fromtimestamp(ts_val, tz=timezone.utc).isoformat()}
        except httpx.TimeoutException:
            return {"ok": False, "value": None, "reason": "query_timeout"}
        except Exception as exc:
            return {"ok": False, "value": None, "reason": f"connection_error: {exc}"}

    def collect_structured_metrics(self, db: Session, service_name: str) -> Dict[str, Any]:
        now_iso = datetime.now(timezone.utc).isoformat()
        if self.mode != "simulated" and self.is_configured():
            prom_queries = {
                "cpu_percent": (f'avg(rate(container_cpu_usage_seconds_total{{service="{service_name}"}}[1m])) * 100', "%"),
                "memory_percent": (f'avg(container_memory_working_set_bytes{{service="{service_name}"}})', "bytes"),
                "disk_percent": ('100 - (avg(node_filesystem_avail_bytes{mountpoint="/"}) / clamp_min(avg(node_filesystem_size_bytes{mountpoint="/"}), 1) * 100)', "%"),
                "p95_latency_ms": ('histogram_quantile(0.95, sum by (le) (rate(aegis_http_request_duration_seconds_bucket[5m]))) * 1000', "ms"),
                "error_rate": ('sum(rate(aegis_http_errors_total[5m])) / clamp_min(sum(rate(aegis_http_requests_total[5m])), 0.000001)', "ratio"),
                "availability": ('up{job="aegis-backend"}', "ratio"),
            }
            live_metrics: Dict[str, Any] = {}
            any_live = False
            for key, (promql, unit) in prom_queries.items():
                qres = self.query_instant(promql)
                if qres["ok"]:
                    any_live = True
                    live_metrics[key] = _metric_envelope(
                        round(qres["value"], 4), unit, "prometheus", "LIVE", timestamp=qres.get("timestamp")
                    )
                else:
                    live_metrics[key] = _metric_envelope(
                        None, unit, "prometheus", "UNAVAILABLE", timestamp=now_iso, detail=qres["reason"]
                    )
            if any_live or self.mode == "live":
                return {
                    "collection_status": "LIVE" if all(m["status"] == "LIVE" for m in live_metrics.values()) else ("PARTIAL_LIVE" if any_live else "UNAVAILABLE"),
                    "metrics": live_metrics,
                }

        if self.mode == "live":
            return {
                "collection_status": "UNAVAILABLE",
                "metrics": {
                    k: _metric_envelope(None, u, "prometheus", "UNAVAILABLE", now_iso, "live_mode_prometheus_unavailable")
                    for k, u in [("cpu_percent", "%"), ("memory_percent", "%"), ("disk_percent", "%"), ("p95_latency_ms", "ms"), ("error_rate", "ratio"), ("availability", "ratio")]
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
                    k: _metric_envelope(None, u, "database_simulation", "UNAVAILABLE", now_iso, "no_metric_records")
                    for k, u in [("cpu_percent", "%"), ("memory_percent", "%"), ("disk_percent", "%"), ("p95_latency_ms", "ms"), ("error_rate", "ratio"), ("availability", "ratio")]
                },
            }

        ts_iso = latest.timestamp.isoformat() if latest.timestamp else now_iso
        return {
            "collection_status": "SIMULATED",
            "metrics": {
                "cpu_percent": _metric_envelope(round(latest.cpu_percent, 2), "%", "simulated_db", "SIMULATED", ts_iso),
                "memory_percent": _metric_envelope(round(latest.memory_percent, 2), "%", "simulated_db", "SIMULATED", ts_iso),
                "disk_percent": _metric_envelope(round(latest.disk_percent, 2), "%", "simulated_db", "SIMULATED", ts_iso),
                "p95_latency_ms": _metric_envelope(round(latest.p95_latency_ms, 2), "ms", "simulated_db", "SIMULATED", ts_iso),
                "error_rate": _metric_envelope(round(latest.error_rate, 4), "ratio", "simulated_db", "SIMULATED", ts_iso),
                "availability": _metric_envelope(round(latest.availability, 4), "ratio", "simulated_db", "SIMULATED", ts_iso),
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
