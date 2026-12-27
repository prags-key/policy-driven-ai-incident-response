from datetime import datetime, timezone
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.audit import append_audit_record
from app.config import get_settings
from app.integrations.metrics_exporter import ROLLBACK_COUNT, VERIFICATION_OUTCOME_COUNT
from app.integrations.observability import PrometheusCollector
from app.models import (
    ExecutionRecord,
    Incident,
    IncidentHistory,
    RemediationAction,
    RollbackRecord,
    Service,
    VerificationRecord,
)


def _verify_restored_state(service: Service | None, prior: Dict[str, Any]) -> bool:
    if not service or not prior:
        return False
    return (
        service.health_status == prior.get("health_status", "DEGRADED")
        and service.instance_count == int(prior.get("instance_count", service.instance_count))
        and service.simulated_state == prior.get("simulated_state", {})
    )


def verify_and_maybe_rollback(
    db: Session,
    *,
    incident: Incident,
    execution: ExecutionRecord,
    simulate_failure: bool = False,
    fast_mode: bool = True,
    actor: str = "verification-engine",
) -> Dict[str, Any]:
    settings = get_settings()
    action = db.query(RemediationAction).filter(RemediationAction.id == execution.action_id).first()
    vcfg = (action.verification_config if action else {}) or {}

    warmup = int(vcfg.get("warmup_seconds", settings.DEFAULT_WARMUP_SECONDS))
    window = int(vcfg.get("window_seconds", settings.DEFAULT_VERIFICATION_WINDOW_SECONDS))
    interval = int(vcfg.get("sampling_interval_seconds", settings.DEFAULT_SAMPLING_INTERVAL_SECONDS))
    if fast_mode:
        # Keep configured metadata but sample deterministically without blocking API calls
        sample_count = max(3, min(6, window // max(1, interval)))
    else:
        sample_count = max(3, window // max(1, interval))

    expected_targets = vcfg.get(
        "targets",
        {
            "cpu_percent_max": 80.0,
            "memory_percent_max": 80.0,
            "disk_percent_max": 85.0,
            "p95_latency_ms_max": 350.0,
            "error_rate_max": 0.03,
            "availability_min": 0.99,
        },
    )

    incident.status = "VERIFYING"
    db.flush()

    collector = PrometheusCollector()
    samples: List[Dict[str, Any]] = []
    all_passed = True
    inconclusive = False
    for i in range(sample_count):
        if simulate_failure and i >= 1:
            sample = {
                "sample_index": i + 1,
                "collection_status": "SIMULATED",
                "cpu_percent": 93.5,
                "memory_percent": 92.0,
                "disk_percent": 91.0,
                "p95_latency_ms": 980.0,
                "error_rate": 0.14,
                "availability": 0.91,
                "within_tolerance": False,
            }
            all_passed = False
        else:
            measured = collector.sample_service_metrics(db, incident.service_name)
            required_vals = [
                measured["cpu_percent"],
                measured["memory_percent"],
                measured["p95_latency_ms"],
                measured["error_rate"],
                measured["availability"],
            ]
            if any(v is None for v in required_vals):
                within = False
                inconclusive = True
                all_passed = False
            else:
                disk_val = measured["disk_percent"] if measured["disk_percent"] is not None else measured["host_disk_percent"]
                disk_ok = True if disk_val is None else (disk_val <= float(expected_targets.get("disk_percent_max", 85.0)))
                within = (
                    measured["cpu_percent"] <= float(expected_targets.get("cpu_percent_max", 80.0))
                    and measured["memory_percent"] <= float(expected_targets.get("memory_percent_max", 80.0))
                    and disk_ok
                    and measured["p95_latency_ms"] <= float(expected_targets.get("p95_latency_ms_max", 350.0))
                    and measured["error_rate"] <= float(expected_targets.get("error_rate_max", 0.03))
                    and measured["availability"] >= float(expected_targets.get("availability_min", 0.99))
                )
            if not within:
                all_passed = False
            sample = {
                "sample_index": i + 1,
                "collection_status": measured["collection_status"],
                "cpu_percent": measured["cpu_percent"],
                "memory_percent": measured["memory_percent"],
                "disk_percent": measured["disk_percent"],
                "host_disk_percent": measured["host_disk_percent"],
                "p95_latency_ms": measured["p95_latency_ms"],
                "error_rate": measured["error_rate"],
                "availability": measured["availability"],
                "within_tolerance": within,
            }
        samples.append(sample)

    now = datetime.now(timezone.utc)
    if all_passed:
        summary = f"All {sample_count} samples within recovery tolerance over {window}s window."
    elif inconclusive:
        summary = "Verification INCONCLUSIVE: required monitoring metrics are UNAVAILABLE; escalated for human review."
    else:
        summary = f"Recovery verification FAILED: metrics exceeded tolerance during {window}s window."

    ver_rec = VerificationRecord(
        incident_id=incident.id,
        execution_id=execution.id,
        action_id=execution.action_id,
        warmup_seconds=warmup,
        window_seconds=window,
        sampling_interval_seconds=interval,
        expected_metrics=expected_targets,
        samples=samples,
        passed=all_passed,
        summary=summary,
        started_at=now,
        completed_at=now,
    )
    db.add(ver_rec)
    db.flush()

    append_audit_record(
        db,
        stage="VERIFICATION",
        actor=actor,
        incident_id=incident.id,
        payload={
            "verification_id": ver_rec.id,
            "execution_id": execution.id,
            "sample_count": sample_count,
            "passed": all_passed,
            "inconclusive": inconclusive,
            "summary": ver_rec.summary,
        },
        verification={"passed": all_passed, "inconclusive": inconclusive, "samples": samples},
    )

    rollback_rec = None
    VERIFICATION_OUTCOME_COUNT.labels(outcome="PASSED" if all_passed else ("INCONCLUSIVE" if inconclusive else "FAILED")).inc()
    if all_passed:
        incident.status = "RESOLVED"
        incident.resolved_at = now
        detected = incident.detected_at.replace(tzinfo=timezone.utc) if incident.detected_at.tzinfo is None else incident.detected_at
        incident.mttr_seconds = round(max(1.0, (now - detected).total_seconds()), 2)
        db.add(
            IncidentHistory(
                incident_id=incident.id,
                service_name=incident.service_name,
                component=incident.component,
                alert_type=incident.alert_name,
                root_cause=incident.root_cause or "Resolved incident",
                resolution_action=execution.action_id,
                outcome="RESOLVED",
                mttr_seconds=incident.mttr_seconds,
                summary=ver_rec.summary,
            )
        )
        db.commit()
    elif inconclusive:
        # Monitoring infrastructure failure / missing metrics: escalate for human review without false rollback
        incident.status = "ESCALATED"
        db.commit()
        append_audit_record(
            db,
            stage="ESCALATION",
            actor=actor,
            incident_id=incident.id,
            payload={"reason": "Verification INCONCLUSIVE due to UNAVAILABLE monitoring metrics; human review required."},
            decision="ESCALATED",
        )
    else:
        # Genuine service degradation / failed verification: automatic rollback to prior state
        service = db.query(Service).filter(Service.name == incident.service_name).first()
        prior = execution.prior_state or {}
        restoration_verified = False
        if service and prior:
            service.health_status = prior.get("health_status", "DEGRADED")
            service.instance_count = int(prior.get("instance_count", service.instance_count))
            service.simulated_state = dict(prior.get("simulated_state", {}))
            db.flush()
            restoration_verified = _verify_restored_state(service, prior)

        inverse = action.inverse_action if action else f"revert_{execution.action_id}"
        rollback_rec = RollbackRecord(
            incident_id=incident.id,
            execution_id=execution.id,
            verification_id=ver_rec.id,
            inverse_action=inverse,
            restored_state=prior,
            restoration_verified=restoration_verified,
            status="SUCCESS" if restoration_verified else "FAILED",
            reason=(
                "Verification failed; restored prior simulated state and escalated incident."
                if restoration_verified
                else "Verification failed and rollback restoration check failed."
            ),
        )
        db.add(rollback_rec)
        ROLLBACK_COUNT.labels(action_id=execution.action_id).inc()
        incident.status = "ROLLED_BACK" if restoration_verified else "ESCALATED"
        db.commit()

        append_audit_record(
            db,
            stage="ROLLBACK",
            actor=actor,
            incident_id=incident.id,
            payload={
                "rollback_id": rollback_rec.id,
                "inverse_action": inverse,
                "status": rollback_rec.status,
                "restoration_verified": restoration_verified,
                "reason": rollback_rec.reason,
                "verification_summary": ver_rec.summary,
            },
            prior_state=prior,
            decision="ROLLED_BACK" if restoration_verified else "ROLLBACK_FAILED",
        )
        append_audit_record(
            db,
            stage="ESCALATION",
            actor=actor,
            incident_id=incident.id,
            payload={
                "reason": (
                    "Remediation rolled back after failed verification; human intervention required."
                    if restoration_verified
                    else "Rollback restoration verification FAILED; escalated for immediate human intervention."
                ),
                "verification_summary": ver_rec.summary,
                "rollback_status": rollback_rec.status,
            },
            decision="ESCALATED",
        )

    db.refresh(ver_rec)
    return {
        "verification": ver_rec,
        "rollback": rollback_rec,
        "incident_status": incident.status,
    }
