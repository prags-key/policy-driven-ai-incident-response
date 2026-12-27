from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Tuple
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.audit import append_audit_record
from app.integrations.metrics_exporter import REMEDIATION_EXECUTION_COUNT, set_service_health_metric
from app.models import ExecutionRecord, Incident, RemediationAction, Service, ServiceMetric
from app.security import verify_and_consume_decision_token


def _validate_params(action: RemediationAction, params: Dict[str, Any]) -> None:
    schema = action.parameter_schema or {}
    required = schema.get("required", [])
    properties = schema.get("properties", {})
    for req in required:
        if req not in params:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Missing required parameter '{req}' for action '{action.id}'",
            )
    for key, val in params.items():
        if key in properties:
            expected_type = properties[key].get("type")
            if expected_type == "integer" and not isinstance(val, int):
                raise HTTPException(status_code=400, detail=f"Parameter '{key}' must be integer")
            if expected_type == "boolean" and not isinstance(val, bool):
                raise HTTPException(status_code=400, detail=f"Parameter '{key}' must be boolean")
            if expected_type == "string" and not isinstance(val, str):
                raise HTTPException(status_code=400, detail=f"Parameter '{key}' must be string")


def _snapshot_service_state(service: Service) -> Dict[str, Any]:
    return {
        "service_name": service.name,
        "health_status": service.health_status,
        "instance_count": service.instance_count,
        "simulated_state": deepcopy(service.simulated_state or {}),
        "captured_at": datetime.now(timezone.utc).isoformat(),
    }


def _sim_restart_process(service: Service, params: Dict[str, Any]) -> Dict[str, Any]:
    state = deepcopy(service.simulated_state or {})
    state["last_restart_instance"] = params.get("instance", f"{service.name}-1")
    state["restart_count"] = int(state.get("restart_count", 0)) + 1
    state["process_status"] = "RUNNING"
    service.simulated_state = state
    service.health_status = "HEALTHY"
    return {"message": f"Simulated graceful restart of {state['last_restart_instance']} completed."}


def _sim_scale_out(service: Service, params: Dict[str, Any]) -> Dict[str, Any]:
    add_replicas = int(params.get("replicas", 1))
    service.instance_count = max(1, service.instance_count + add_replicas)
    state = deepcopy(service.simulated_state or {})
    state["scaled_replicas"] = service.instance_count
    service.simulated_state = state
    service.health_status = "HEALTHY"
    return {"message": f"Simulated scale_out by +{add_replicas} replicas (total={service.instance_count})."}


def _sim_clear_cache(service: Service, params: Dict[str, Any]) -> Dict[str, Any]:
    state = deepcopy(service.simulated_state or {})
    state["cache_cleared_scope"] = params.get("scope", "local")
    service.simulated_state = state
    return {"message": f"Simulated cache clear (scope={state['cache_cleared_scope']}) completed."}


def _sim_rotate_logs(service: Service, params: Dict[str, Any]) -> Dict[str, Any]:
    state = deepcopy(service.simulated_state or {})
    state["log_retention_days"] = int(params.get("retention_days", 3))
    state["disk_freed_mb"] = 4096
    service.simulated_state = state
    service.health_status = "HEALTHY"
    return {"message": f"Simulated log rotation (retention={state['log_retention_days']}d, freed=4096MB)."}


def _sim_free_disk(service: Service, params: Dict[str, Any]) -> Dict[str, Any]:
    state = deepcopy(service.simulated_state or {})
    state["cleaned_target"] = params.get("target", "/tmp")
    state["disk_freed_mb"] = 2048
    service.simulated_state = state
    service.health_status = "HEALTHY"
    return {"message": f"Simulated disk cleanup on {state['cleaned_target']} (freed=2048MB)."}


def _sim_rollback_release(service: Service, params: Dict[str, Any]) -> Dict[str, Any]:
    state = deepcopy(service.simulated_state or {})
    target = params.get("target_version", "previous-stable")
    state["active_version"] = target
    service.simulated_state = state
    service.health_status = "HEALTHY"
    return {"message": f"Simulated release rollback to {target} completed."}


def _sim_change_db_config(service: Service, params: Dict[str, Any]) -> Dict[str, Any]:
    state = deepcopy(service.simulated_state or {})
    pool = int(params.get("max_pool_size", 50))
    state["db_max_pool_size"] = pool
    service.simulated_state = state
    service.health_status = "HEALTHY"
    return {"message": f"Simulated DB pool config updated to max_pool_size={pool}."}


SIMULATION_HANDLERS: Dict[str, Callable[[Service, Dict[str, Any]], Dict[str, Any]]] = {
    "restart_process": _sim_restart_process,
    "scale_out": _sim_scale_out,
    "clear_cache": _sim_clear_cache,
    "rotate_logs": _sim_rotate_logs,
    "free_disk": _sim_free_disk,
    "rollback_release": _sim_rollback_release,
    "change_db_config": _sim_change_db_config,
}


def execute_governed_action(
    db: Session,
    *,
    incident_id: str,
    action_id: str,
    decision_token: str,
    override_params: Dict[str, Any] | None = None,
    actor: str = "governed-execution-engine",
) -> ExecutionRecord:
    # 1. Verify signed decision token and prevent replay
    token_payload = verify_and_consume_decision_token(
        decision_token,
        expected_incident_id=incident_id,
        expected_action_id=action_id,
        consume=True,
    )

    # 2. Check action exists in registry
    action = db.query(RemediationAction).filter(RemediationAction.id == action_id).first()
    if not action or not action.is_enabled or action_id not in SIMULATION_HANDLERS:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Unregistered or disabled action: '{action_id}'")

    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    service = db.query(Service).filter(Service.name == incident.service_name).first()
    if not service:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service not found")

    # 3. Validate parameters
    params = override_params if override_params is not None else token_payload.get("params", {})
    _validate_params(action, params)

    # 4. Prevent concurrent/duplicate execution for the same incident in REMEDIATING/VERIFYING
    if incident.status in ("REMEDIATING", "VERIFYING"):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Incident already has an active remediation")

    # 5. Snapshot prior state
    prior_state = _snapshot_service_state(service)
    incident.status = "REMEDIATING"
    db.flush()

    # 6. Execute via simulation adapter
    handler = SIMULATION_HANDLERS[action_id]
    output = handler(service, params)
    set_service_health_metric(service.name, service.health_status)
    post_state = _snapshot_service_state(service)

    # Record healthy post-remediation metric sample for simulation
    db.add(
        ServiceMetric(
            service_name=service.name,
            cpu_percent=38.0,
            memory_percent=52.0,
            disk_percent=45.0,
            network_mbps=95.0,
            p95_latency_ms=135.0,
            error_rate=0.005,
            availability=0.999,
        )
    )

    exec_rec = ExecutionRecord(
        incident_id=incident.id,
        action_id=action.id,
        params=params,
        actor=token_payload.get("actor", actor),
        policy_decision=token_payload.get("decision", "AUTO"),
        token_jti=token_payload["jti"],
        prior_state=prior_state,
        post_state=post_state,
        status="SUCCESS",
        output=output,
    )
    db.add(exec_rec)
    REMEDIATION_EXECUTION_COUNT.labels(action_id=action.id, mode="simulated").inc()
    db.commit()
    db.refresh(exec_rec)

    append_audit_record(
        db,
        stage="EXECUTION",
        actor=actor,
        incident_id=incident.id,
        payload={
            "execution_id": exec_rec.id,
            "action_id": action.id,
            "params": params,
            "output": output,
            "token_jti": token_payload["jti"],
        },
        decision=exec_rec.policy_decision,
        prior_state=prior_state,
    )
    return exec_rec
