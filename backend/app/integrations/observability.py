import os
from typing import Any, Dict, List, Optional
import httpx
from sqlalchemy.orm import Session

from app.models import ServiceMetric


class PrometheusCollector:
    """Modular Prometheus metric collector with DB fallback."""

    def __init__(self, base_url: Optional[str] = None):
        self.base_url = (base_url or os.getenv("PROMETHEUS_URL", "")).rstrip("/")

    def is_configured(self) -> bool:
        return bool(self.base_url)

    def query_instant(self, promql: str) -> Optional[float]:
        if not self.base_url:
            return None
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.get(f"{self.base_url}/api/v1/query", params={"query": promql})
                resp.raise_for_status()
                data = resp.json()
                result = data.get("data", {}).get("result", [])
                if result:
                    return float(result[0]["value"][1])
        except Exception:
            return None
        return None

    def sample_service_metrics(self, db: Session, service_name: str) -> Dict[str, float]:
        if self.is_configured():
            cpu = self.query_instant(f'avg(rate(container_cpu_usage_seconds_total{{service="{service_name}"}}[1m])) * 100')
            mem = self.query_instant(f'avg(container_memory_working_set_bytes{{service="{service_name}"}}) / 1e9 * 100')
            if cpu is not None and mem is not None:
                return {
                    "cpu_percent": round(cpu, 2),
                    "memory_percent": round(mem, 2),
                    "disk_percent": 45.0,
                    "p95_latency_ms": self.query_instant(f'histogram_quantile(0.95, rate(http_request_duration_seconds_bucket{{service="{service_name}"}}[1m])) * 1000') or 140.0,
                    "error_rate": self.query_instant(f'sum(rate(http_requests_total{{service="{service_name}",status=~"5.."}}[1m])) / sum(rate(http_requests_total{{service="{service_name}"}}[1m]))') or 0.005,
                    "availability": 0.999,
                }

        latest = (
            db.query(ServiceMetric)
            .filter(ServiceMetric.service_name == service_name)
            .order_by(ServiceMetric.timestamp.desc())
            .first()
        )
        if latest:
            return {
                "cpu_percent": round(latest.cpu_percent, 2),
                "memory_percent": round(latest.memory_percent, 2),
                "disk_percent": round(latest.disk_percent, 2),
                "p95_latency_ms": round(latest.p95_latency_ms, 2),
                "error_rate": round(latest.error_rate, 4),
                "availability": round(latest.availability, 4),
            }
        return {
            "cpu_percent": 38.0,
            "memory_percent": 50.0,
            "disk_percent": 44.0,
            "p95_latency_ms": 130.0,
            "error_rate": 0.004,
            "availability": 0.999,
        }


class ELKLogCollector:
    """Modular Elasticsearch/ELK log collector interface."""

    def __init__(self, base_url: Optional[str] = None):
        self.base_url = (base_url or os.getenv("ELASTICSEARCH_URL", "")).rstrip("/")

    def is_configured(self) -> bool:
        return bool(self.base_url)

    def fetch_recent_logs(self, service_name: str, minutes: int = 15, size: int = 50) -> List[Dict[str, Any]]:
        if not self.base_url:
            return []
        try:
            query = {
                "size": size,
                "query": {
                    "bool": {
                        "must": [{"match": {"service": service_name}}],
                        "filter": [{"range": {"@timestamp": {"gte": f"now-{minutes}m"}}}],
                    }
                },
                "sort": [{"@timestamp": {"order": "desc"}}],
            }
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(f"{self.base_url}/logs-*/_search", json=query)
                resp.raise_for_status()
                hits = resp.json().get("hits", {}).get("hits", [])
                return [
                    {"level": h.get("_source", {}).get("level", "INFO"), "message": h.get("_source", {}).get("message", "")}
                    for h in hits
                ]
        except Exception:
            return []
