import time
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from app.agents.evidence_collector import collect_evidence_bundle
from app.agents.llm_analyzer import analyze_incident
from app.agents.runbook_rag import retrieve_relevant_runbooks
from app.audit import append_audit_record
from app.config import get_settings
from app.integrations.metrics_exporter import INCIDENT_COUNT, INCIDENT_PROCESSING_DURATION
from app.models import Incident, Service
from app.policy import evaluate_policy
from app.remediation import execute_governed_action
from app.security import create_decision_token
from app.services.approval_service import create_approval_request
from app.verification import verify_and_maybe_rollback


def run_incident_pipeline(
    db: Session,
    *,
    incident: Incident,
    scenario_key: Optional[str] = None,
    raw_log_lines: Optional[list] = None,
    requesting_role: str = "AUTO",
    simulate_verification_failure: bool = False,
) -> Dict[str, Any]:
    settings = get_settings()
    t_start = time.perf_counter()
    INCIDENT_COUNT.labels(service=incident.service_name, severity=incident.severity).inc()

    # Stage 1: Evidence Collection
    bundle = collect_evidence_bundle(db, incident, scenario_key=scenario_key, raw_log_lines=raw_log_lines)

    # Stage 2: Runbook Retrieval
    query_text = f"{incident.alert_name} {incident.description} {incident.component}"
    runbooks = retrieve_relevant_runbooks(db, query_text)

    # Stage 3: LLM Analysis + Groundedness Validation
    analysis = analyze_incident(db, incident, bundle, runbooks)
    if not analysis.groundedness_passed or incident.status == "ESCALATED":
        append_audit_record(
            db,
            stage="ESCALATION",
            actor="orchestrator",
            incident_id=incident.id,
            payload={"reason": "Groundedness validation failed or repeated invalid AI output"},
            decision="ESCALATED",
        )
        return {"incident_status": incident.status, "analysis_id": analysis.id, "stage": "ESCALATED"}

    service = db.query(Service).filter(Service.name == incident.service_name).first()
    autonomy_level = service.autonomy_level if service else "L3"

    # L0 Observe: evidence collection & diagnosis only; never evaluate policy or execute
    if autonomy_level == "L0":
        return {
            "incident_status": incident.status,
            "analysis_id": analysis.id,
            "autonomy_level": "L0",
            "executed": False,
            "token_issued": False,
            "stage": "L0_OBSERVE",
        }

    candidates = analysis.candidate_actions
    if not candidates:
        incident.status = "ESCALATED"
        db.commit()
        append_audit_record(
            db,
            stage="ESCALATION",
            actor="orchestrator",
            incident_id=incident.id,
            payload={"reason": "No safe candidate remediation action recommended (e.g. dependency slowdown)"},
            decision="ESCALATED",
        )
        return {
            "incident_status": incident.status,
            "analysis_id": analysis.id,
            "autonomy_level": autonomy_level,
            "executed": False,
            "token_issued": False,
            "stage": "ESCALATED",
        }

    primary = candidates[0]
    policy_res = evaluate_policy(
        db,
        incident_id=incident.id,
        service_name=incident.service_name,
        action_id=primary.action_id,
        params=primary.params,
        confidence=analysis.confidence,
        requesting_role=requesting_role,
    )

    primary.policy_decision = policy_res["decision"]
    primary.risk_score = policy_res["risk_score"]
    primary.blast_radius = policy_res["blast_radius"]
    primary.applicable_rule = policy_res["applicable_rule"]
    primary.policy_reason = policy_res["reason"]
    primary.policy_version = policy_res["policy_version"]
    db.commit()

    # L1 Shadow: evaluate policy hypothetically; never create approval, issue token, or execute
    if autonomy_level == "L1":
        return {
            "incident_status": incident.status,
            "analysis_id": analysis.id,
            "autonomy_level": "L1",
            "policy_decision": policy_res["decision"],
            "executed": False,
            "token_issued": False,
            "stage": "L1_SHADOW",
        }

    decision = policy_res["decision"]
    if decision == "DENY":
        incident.status = "ESCALATED"
        db.commit()
        append_audit_record(
            db,
            stage="ESCALATION",
            actor="orchestrator",
            incident_id=incident.id,
            payload={"reason": policy_res["reason"], "rule": policy_res["applicable_rule"]},
            decision="ESCALATED",
        )
        return {
            "incident_status": incident.status,
            "analysis_id": analysis.id,
            "autonomy_level": autonomy_level,
            "policy": policy_res,
            "executed": False,
            "token_issued": False,
            "stage": "DENY",
        }

    # L2 Recommend: record recommendation for human review; never execute autonomously or issue executable token
    if autonomy_level == "L2":
        approval = create_approval_request(
            db,
            incident=incident,
            candidate_action=primary,
            policy_result=policy_res,
            confidence=analysis.confidence,
        )
        return {
            "incident_status": incident.status,
            "analysis_id": analysis.id,
            "autonomy_level": "L2",
            "policy": policy_res,
            "approval_id": approval.id,
            "recommendations": [{"action_id": c.action_id, "params": c.params, "rationale": c.rationale} for c in candidates],
            "executed": False,
            "token_issued": False,
            "stage": "L2_RECOMMEND",
        }

    if decision == "HUMAN":
        approval = create_approval_request(
            db,
            incident=incident,
            candidate_action=primary,
            policy_result=policy_res,
            confidence=analysis.confidence,
        )
        return {
            "incident_status": incident.status,
            "analysis_id": analysis.id,
            "autonomy_level": autonomy_level,
            "policy": policy_res,
            "approval_id": approval.id,
            "executed": False,
            "token_issued": False,
            "stage": "PENDING_APPROVAL",
        }

    # Decision == AUTO
    if incident.auto_remediation_attempts >= settings.MAX_AUTO_REMEDIATION_ATTEMPTS:
        incident.status = "ESCALATED"
        db.commit()
        append_audit_record(
            db,
            stage="ESCALATION",
            actor="orchestrator",
            incident_id=incident.id,
            payload={"reason": "Max automatic remediation attempts exceeded"},
            decision="ESCALATED",
        )
        return {"incident_status": incident.status, "stage": "ESCALATED"}

    incident.auto_remediation_attempts += 1
    db.commit()

    tok = create_decision_token(
        incident_id=incident.id,
        action_id=primary.action_id,
        params=primary.params,
        policy_version=policy_res["policy_version"],
        decision="AUTO",
        actor="AUTO",
    )
    exec_rec = execute_governed_action(
        db,
        incident_id=incident.id,
        action_id=primary.action_id,
        decision_token=tok["token"],
        actor="AUTO",
    )
    ver_res = verify_and_maybe_rollback(
        db,
        incident=incident,
        execution=exec_rec,
        simulate_failure=simulate_verification_failure,
        fast_mode=True,
    )
    INCIDENT_PROCESSING_DURATION.labels(service=incident.service_name).observe(time.perf_counter() - t_start)
    return {
        "incident_status": ver_res["incident_status"],
        "analysis_id": analysis.id,
        "policy": policy_res,
        "execution_id": exec_rec.id,
        "verification_passed": ver_res["verification"].passed,
        "stage": ver_res["incident_status"],
    }
