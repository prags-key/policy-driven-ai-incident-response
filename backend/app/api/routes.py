from datetime import datetime, timezone
import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.agents.evidence_collector import collect_evidence_bundle
from app.agents.llm_analyzer import analyze_incident
from app.agents.runbook_rag import retrieve_relevant_runbooks
from app.audit import append_audit_record, verify_audit_chain
from app.config import get_settings
from app.database import get_db
from app.integrations.metrics_exporter import render_prometheus_metrics
from app.integrations.observability import ELKLogCollector, PrometheusCollector
from app.models import (
    Alert,
    AnalysisResult,
    Approval,
    AuditLog,
    CandidateAction,
    EvidenceRecord,
    ExecutionRecord,
    Incident,
    Policy,
    PolicyVersion,
    RemediationAction,
    RollbackRecord,
    Service,
    ServiceMetric,
    User,
    VerificationRecord,
)
from app.policy import evaluate_policy, save_policy_update
from app.remediation import execute_governed_action
from app.schemas import (
    AlertCreate,
    ApprovalDecisionRequest,
    AutonomyUpdateRequest,
    EvaluationRunRequest,
    ExecuteRemediationRequest,
    LoginRequest,
    PolicyUpdateRequest,
    TokenResponse,
)
from app.security import (
    create_access_token,
    get_current_user,
    require_roles,
    verify_password,
)
from app.services.approval_service import process_approval_decision
from app.services.evaluation_service import (
    SCENARIOS,
    compute_evaluation_metrics,
    export_evaluation_csv,
    next_incident_id,
    run_ab_comparison_experiment,
    run_simulation_experiment,
)
from app.services.orchestrator import run_incident_pipeline
from app.verification import verify_and_maybe_rollback

router = APIRouter()


# ---------------- AUTH ----------------
@router.post("/auth/login", response_model=TokenResponse, tags=["Auth"])
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    token = create_access_token({"sub": user.username, "role": user.role})
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
        },
    }


@router.get("/auth/me", tags=["Auth"])
def get_me(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "full_name": current_user.full_name,
        "role": current_user.role,
    }


@router.get("/users", tags=["Admin"])
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("ADMIN")),
):
    users = db.query(User).order_by(User.id.asc()).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": u.is_active,
        }
        for u in users
    ]


# ---------------- ALERTS & INCIDENTS ----------------
@router.post("/alerts", tags=["Alerts"])
def ingest_alert(
    payload: AlertCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("ADMIN", "SRE-LEAD", "SRE", "AUTO")),
):
    svc = db.query(Service).filter(Service.name == payload.service).first()
    if not svc:
        raise HTTPException(status_code=404, detail=f"Service '{payload.service}' is not registered")

    ts = payload.timestamp or datetime.now(timezone.utc)
    # Duplicate alert protection within 30s for same service/component/alert_type
    existing_open = (
        db.query(Incident)
        .filter(
            Incident.service_name == payload.service,
            Incident.component == payload.component,
            Incident.alert_name == payload.alert_type,
            Incident.status.in_(["NEW", "INVESTIGATING", "DIAGNOSED", "PENDING_APPROVAL", "REMEDIATING", "VERIFYING"]),
        )
        .first()
    )
    if existing_open:
        return {
            "duplicate": True,
            "incident_id": existing_open.id,
            "status": existing_open.status,
            "message": "Active incident already exists for this service/component/alert_type.",
        }

    inc_id = next_incident_id(db)
    incident = Incident(
        id=inc_id,
        alert_name=payload.alert_type,
        service_name=payload.service,
        component=payload.component,
        severity=payload.severity,
        status="NEW",
        description=payload.description,
        assigned_engineer="sre_eng",
        detected_at=ts,
    )
    db.add(incident)
    db.flush()

    alert = Alert(
        alert_uid=f"ALT-{uuid.uuid4().hex[:10].upper()}",
        incident_id=inc_id,
        service=payload.service,
        component=payload.component,
        alert_type=payload.alert_type,
        severity=payload.severity,
        timestamp=ts,
        description=payload.description,
        metadata_json={
            **(payload.metadata or {}),
            **({"logs": payload.logs} if payload.logs else {}),
            **({"metrics": payload.metrics} if payload.metrics else {}),
        },
    )
    db.add(alert)

    if payload.metrics:
        db.add(
            ServiceMetric(
                service_name=payload.service,
                timestamp=ts,
                cpu_percent=float(payload.metrics.get("cpu_percent", 45.0)),
                memory_percent=float(payload.metrics.get("memory_percent", 55.0)),
                disk_percent=float(payload.metrics.get("disk_percent", 45.0)),
                network_mbps=float(payload.metrics.get("network_mbps", 120.0)),
                p95_latency_ms=float(payload.metrics.get("p95_latency_ms", 180.0)),
                error_rate=float(payload.metrics.get("error_rate", 0.02)),
                availability=float(payload.metrics.get("availability", 0.99)),
            )
        )

    db.commit()
    db.refresh(incident)

    pipeline_result = None
    if payload.auto_run_pipeline:
        pipeline_result = run_incident_pipeline(
            db,
            incident=incident,
            scenario_key=payload.scenario_key,
            raw_log_lines=payload.logs,
        )

    db.refresh(incident)
    return {
        "duplicate": False,
        "alert_uid": alert.alert_uid,
        "incident_id": incident.id,
        "status": incident.status,
        "pipeline_result": pipeline_result,
    }


@router.get("/incidents", tags=["Incidents"])
def list_incidents(
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    service: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(Incident)
    if severity:
        q = q.filter(Incident.severity == severity)
    if status_filter:
        q = q.filter(Incident.status == status_filter)
    if service:
        q = q.filter(Incident.service_name == service)
    rows = q.order_by(Incident.created_at.desc()).all()
    if search:
        s = search.lower()
        rows = [
            r for r in rows
            if s in r.id.lower() or s in r.alert_name.lower() or s in r.service_name.lower() or s in (r.root_cause or "").lower()
        ]
    return [
        {
            "id": r.id,
            "alert_name": r.alert_name,
            "service_name": r.service_name,
            "component": r.component,
            "severity": r.severity,
            "status": r.status,
            "description": r.description,
            "root_cause": r.root_cause,
            "ai_confidence": r.ai_confidence,
            "assigned_engineer": r.assigned_engineer,
            "detected_at": r.detected_at,
            "resolved_at": r.resolved_at,
            "mttr_seconds": r.mttr_seconds,
        }
        for r in rows
    ]


@router.get("/incidents/{incident_id}", tags=["Incidents"])
def get_incident_details(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    evidence = db.query(EvidenceRecord).filter(EvidenceRecord.incident_id == incident_id).all()
    analyses = db.query(AnalysisResult).filter(AnalysisResult.incident_id == incident_id).order_by(AnalysisResult.id.desc()).all()
    candidates = db.query(CandidateAction).filter(CandidateAction.incident_id == incident_id).all()
    approvals = db.query(Approval).filter(Approval.incident_id == incident_id).all()
    executions = db.query(ExecutionRecord).filter(ExecutionRecord.incident_id == incident_id).all()
    verifications = db.query(VerificationRecord).filter(VerificationRecord.incident_id == incident_id).all()
    rollbacks = db.query(RollbackRecord).filter(RollbackRecord.incident_id == incident_id).all()
    audits = db.query(AuditLog).filter(AuditLog.incident_id == incident_id).order_by(AuditLog.id.asc()).all()

    return {
        "incident": {
            "id": inc.id,
            "alert_name": inc.alert_name,
            "service_name": inc.service_name,
            "component": inc.component,
            "severity": inc.severity,
            "status": inc.status,
            "description": inc.description,
            "root_cause": inc.root_cause,
            "ai_confidence": inc.ai_confidence,
            "assigned_engineer": inc.assigned_engineer,
            "detected_at": inc.detected_at,
            "resolved_at": inc.resolved_at,
            "mttr_seconds": inc.mttr_seconds,
        },
        "evidence": [
            {
                "evidence_id": e.evidence_id,
                "component": e.component,
                "source": e.source,
                "timestamp": e.timestamp,
                "signal_type": e.signal_type,
                "value": e.value,
                "description": e.description,
                "bundle_json": e.bundle_json,
            }
            for e in evidence
        ],
        "analyses": [
            {
                "id": a.id,
                "provider": a.provider,
                "model": a.model,
                "hypothesis": a.hypothesis,
                "supporting_evidence": a.supporting_evidence,
                "confidence": a.confidence,
                "explanation": a.explanation,
                "needs_more_evidence": a.needs_more_evidence,
                "groundedness_passed": a.groundedness_passed,
                "validation_errors": a.validation_errors,
                "retrieved_runbooks": a.retrieved_runbooks,
                "created_at": a.created_at,
            }
            for a in analyses
        ],
        "candidate_actions": [
            {
                "id": c.id,
                "action_id": c.action_id,
                "params": c.params,
                "rationale": c.rationale,
                "priority": c.priority,
                "policy_decision": c.policy_decision,
                "risk_score": c.risk_score,
                "blast_radius": c.blast_radius,
                "applicable_rule": c.applicable_rule,
                "policy_reason": c.policy_reason,
                "policy_version": c.policy_version,
            }
            for c in candidates
        ],
        "approvals": [
            {
                "id": ap.id,
                "action_id": ap.action_id,
                "status": ap.status,
                "original_params": ap.original_params,
                "modified_params": ap.modified_params,
                "risk_score": ap.risk_score,
                "confidence": ap.confidence,
                "blast_radius": ap.blast_radius,
                "approver": ap.approver,
                "comments": ap.comments,
                "decided_at": ap.decided_at,
            }
            for ap in approvals
        ],
        "executions": [
            {
                "id": ex.id,
                "action_id": ex.action_id,
                "params": ex.params,
                "actor": ex.actor,
                "policy_decision": ex.policy_decision,
                "prior_state": ex.prior_state,
                "post_state": ex.post_state,
                "status": ex.status,
                "output": ex.output,
                "executed_at": ex.executed_at,
            }
            for ex in executions
        ],
        "verifications": [
            {
                "id": v.id,
                "action_id": v.action_id,
                "warmup_seconds": v.warmup_seconds,
                "window_seconds": v.window_seconds,
                "expected_metrics": v.expected_metrics,
                "samples": v.samples,
                "passed": v.passed,
                "summary": v.summary,
                "completed_at": v.completed_at,
            }
            for v in verifications
        ],
        "rollbacks": [
            {
                "id": rb.id,
                "inverse_action": rb.inverse_action,
                "restored_state": rb.restored_state,
                "restoration_verified": rb.restoration_verified,
                "status": rb.status,
                "reason": rb.reason,
                "rolled_back_at": rb.rolled_back_at,
            }
            for rb in rollbacks
        ],
        "audit_logs": [
            {
                "record_id": au.record_id,
                "stage": au.stage,
                "timestamp": au.timestamp,
                "actor": au.actor,
                "decision": au.decision,
                "rule": au.rule,
                "risk": au.risk,
                "blast_radius": au.blast_radius,
                "prev_hash": au.prev_hash,
                "hash": au.hash,
                "payload": au.payload,
            }
            for au in audits
        ],
    }


@router.post("/incidents/{incident_id}/analyze", tags=["Incidents"])
def trigger_incident_analysis(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("ADMIN", "SRE-LEAD", "SRE")),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    bundle = collect_evidence_bundle(db, inc, actor=current_user.username)
    runbooks = retrieve_relevant_runbooks(db, f"{inc.alert_name} {inc.description} {inc.component}")
    analysis = analyze_incident(db, inc, bundle, runbooks, actor=current_user.username)

    for cand in analysis.candidate_actions:
        pol = evaluate_policy(
            db,
            incident_id=inc.id,
            service_name=inc.service_name,
            action_id=cand.action_id,
            params=cand.params,
            confidence=analysis.confidence,
            requesting_role="AUTO",
        )
        cand.policy_decision = pol["decision"]
        cand.risk_score = pol["risk_score"]
        cand.blast_radius = pol["blast_radius"]
        cand.applicable_rule = pol["applicable_rule"]
        cand.policy_reason = pol["reason"]
        cand.policy_version = pol["policy_version"]
    db.commit()

    return {
        "incident_id": inc.id,
        "analysis_id": analysis.id,
        "hypothesis": analysis.hypothesis,
        "confidence": analysis.confidence,
        "groundedness_passed": analysis.groundedness_passed,
        "supporting_evidence": analysis.supporting_evidence,
        "retrieved_runbooks": runbooks,
    }


# ---------------- APPROVALS ----------------
@router.get("/approvals/pending", tags=["Approvals"])
def get_pending_approvals(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = db.query(Approval).filter(Approval.status == "PENDING").order_by(Approval.created_at.desc()).all()
    results = []
    for ap in rows:
        inc = db.query(Incident).filter(Incident.id == ap.incident_id).first()
        latest_analysis = (
            db.query(AnalysisResult)
            .filter(AnalysisResult.incident_id == ap.incident_id)
            .order_by(AnalysisResult.id.desc())
            .first()
        )
        action_meta = db.query(RemediationAction).filter(RemediationAction.id == ap.action_id).first()
        results.append(
            {
                "id": ap.id,
                "incident_id": ap.incident_id,
                "service_name": inc.service_name if inc else "",
                "alert_name": inc.alert_name if inc else "",
                "root_cause": inc.root_cause if inc else "",
                "supporting_evidence": latest_analysis.supporting_evidence if latest_analysis else [],
                "action_id": ap.action_id,
                "original_params": ap.original_params,
                "risk_score": ap.risk_score,
                "confidence": ap.confidence,
                "blast_radius": ap.blast_radius,
                "policy_version": ap.policy_version,
                "rollback_plan": action_meta.inverse_action if action_meta else "manual_revert",
                "expires_at": ap.expires_at,
                "created_at": ap.created_at,
            }
        )
    return results


@router.post("/approvals/{approval_id}", tags=["Approvals"])
def decide_approval(
    approval_id: int,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("ADMIN", "SRE-LEAD", "SRE")),
):
    res = process_approval_decision(
        db,
        approval_id=approval_id,
        decision=payload.decision,
        approver_username=current_user.username,
        approver_role=current_user.role,
        modified_params=payload.modified_params,
        comments=payload.comments,
    )
    approval = res["approval"]
    exec_result = None
    ver_result = None
    if payload.decision == "APPROVE" and res["decision_token"]:
        exec_rec = execute_governed_action(
            db,
            incident_id=approval.incident_id,
            action_id=approval.action_id,
            decision_token=res["decision_token"],
            override_params=res["final_params"],
            actor=current_user.username,
        )
        inc = db.query(Incident).filter(Incident.id == approval.incident_id).first()
        ver = verify_and_maybe_rollback(db, incident=inc, execution=exec_rec, fast_mode=True)
        exec_result = exec_rec.id
        ver_result = ver["incident_status"]

    return {
        "approval_id": approval.id,
        "status": approval.status,
        "execution_id": exec_result,
        "incident_status": ver_result,
    }


# ---------------- POLICIES ----------------
@router.get("/policies/{service_name}", tags=["Policies"])
def get_service_policy(
    service_name: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    pol = db.query(Policy).filter(Policy.service_name == service_name).first()
    if not pol:
        raise HTTPException(status_code=404, detail=f"Policy not found for service '{service_name}'")
    versions = (
        db.query(PolicyVersion)
        .filter(PolicyVersion.service_name == service_name)
        .order_by(PolicyVersion.id.desc())
        .all()
    )
    return {
        "service_name": pol.service_name,
        "active_version": pol.active_version,
        "policy": pol.policy_json,
        "updated_by": pol.updated_by,
        "updated_at": pol.updated_at,
        "versions": [
            {"version": v.version, "created_by": v.created_by, "change_note": v.change_note, "created_at": v.created_at}
            for v in versions
        ],
    }


@router.put("/policies/{service_name}", tags=["Policies"])
def update_service_policy(
    service_name: str,
    payload: PolicyUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("ADMIN", "SRE-LEAD")),
):
    pol_dict = payload.policy.model_dump()
    pol_dict["service_name"] = service_name
    updated = save_policy_update(
        db,
        service_name=service_name,
        policy_dict=pol_dict,
        updated_by=current_user.username,
        change_note=payload.change_note,
    )
    return {
        "service_name": updated.service_name,
        "active_version": updated.active_version,
        "policy": updated.policy_json,
    }


# ---------------- REMEDIATION & VERIFICATION ----------------
@router.get("/remediation/actions", tags=["Remediation"])
def list_remediation_actions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    actions = db.query(RemediationAction).all()
    return [
        {
            "id": a.id,
            "description": a.description,
            "parameter_schema": a.parameter_schema,
            "required_role": a.required_role,
            "base_risk": a.base_risk,
            "max_blast_radius": a.max_blast_radius,
            "recovery_metrics": a.recovery_metrics,
            "verification_config": a.verification_config,
            "inverse_action": a.inverse_action,
            "is_enabled": a.is_enabled,
        }
        for a in actions
    ]


@router.get("/remediation/history", tags=["Remediation"])
def get_remediation_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    execs = db.query(ExecutionRecord).order_by(ExecutionRecord.executed_at.desc()).all()
    res = []
    for ex in execs:
        ver = db.query(VerificationRecord).filter(VerificationRecord.execution_id == ex.id).first()
        rb = db.query(RollbackRecord).filter(RollbackRecord.execution_id == ex.id).first()
        res.append(
            {
                "id": ex.id,
                "incident_id": ex.incident_id,
                "action_id": ex.action_id,
                "params": ex.params,
                "actor": ex.actor,
                "policy_decision": ex.policy_decision,
                "execution_status": ex.status,
                "prior_state": ex.prior_state,
                "output": ex.output,
                "executed_at": ex.executed_at,
                "verification_passed": ver.passed if ver else None,
                "verification_summary": ver.summary if ver else None,
                "rollback_status": rb.status if rb else None,
            }
        )
    return res


@router.post("/remediation/{action_id}/execute", tags=["Remediation"])
def execute_remediation(
    action_id: str,
    payload: ExecuteRemediationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("ADMIN", "SRE-LEAD", "SRE", "AUTO")),
):
    exec_rec = execute_governed_action(
        db,
        incident_id=payload.incident_id,
        action_id=action_id,
        decision_token=payload.decision_token,
        override_params=payload.params,
        actor=current_user.username,
    )
    inc = db.query(Incident).filter(Incident.id == payload.incident_id).first()
    ver = verify_and_maybe_rollback(db, incident=inc, execution=exec_rec, fast_mode=True)
    return {
        "execution_id": exec_rec.id,
        "status": exec_rec.status,
        "verification_passed": ver["verification"].passed,
        "incident_status": ver["incident_status"],
    }


@router.get("/verifications", tags=["Verification"])
def list_verifications(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vers = db.query(VerificationRecord).order_by(VerificationRecord.completed_at.desc()).all()
    out = []
    for v in vers:
        rb = db.query(RollbackRecord).filter(RollbackRecord.verification_id == v.id).first()
        out.append(
            {
                "id": v.id,
                "incident_id": v.incident_id,
                "execution_id": v.execution_id,
                "action_id": v.action_id,
                "warmup_seconds": v.warmup_seconds,
                "window_seconds": v.window_seconds,
                "sampling_interval_seconds": v.sampling_interval_seconds,
                "expected_metrics": v.expected_metrics,
                "samples": v.samples,
                "passed": v.passed,
                "summary": v.summary,
                "completed_at": v.completed_at,
                "rollback": {
                    "id": rb.id,
                    "inverse_action": rb.inverse_action,
                    "status": rb.status,
                    "reason": rb.reason,
                    "restoration_verified": rb.restoration_verified,
                }
                if rb
                else None,
            }
        )
    return out


# ---------------- AUDIT ----------------
@router.get("/audit", tags=["Audit"])
def query_audit_logs(
    incident_id: Optional[str] = None,
    stage: Optional[str] = None,
    actor: Optional[str] = None,
    decision: Optional[str] = None,
    limit: int = Query(default=200, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(AuditLog)
    if incident_id:
        q = q.filter(AuditLog.incident_id == incident_id)
    if stage:
        q = q.filter(AuditLog.stage == stage)
    if actor:
        q = q.filter(AuditLog.actor == actor)
    if decision:
        q = q.filter(AuditLog.decision == decision)
    rows = q.order_by(AuditLog.id.desc()).limit(limit).all()
    return [
        {
            "record_id": r.record_id,
            "incident_id": r.incident_id,
            "stage": r.stage,
            "timestamp": r.timestamp,
            "actor": r.actor,
            "payload": r.payload,
            "decision": r.decision,
            "rule": r.rule,
            "risk": r.risk,
            "blast_radius": r.blast_radius,
            "prior_state": r.prior_state,
            "verification": r.verification,
            "prev_hash": r.prev_hash,
            "hash": r.hash,
        }
        for r in rows
    ]


@router.get("/audit/verify", tags=["Audit"])
def verify_audit_integrity(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return verify_audit_chain(db)


# ---------------- SERVICES & METRICS ----------------
@router.get("/services", tags=["Services"])
def list_services(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    services = db.query(Service).all()
    return [
        {
            "name": s.name,
            "display_name": s.display_name,
            "description": s.description,
            "criticality": s.criticality,
            "instance_count": s.instance_count,
            "autonomy_level": s.autonomy_level,
            "health_status": s.health_status,
            "dependencies": s.dependencies,
            "components": s.components,
        }
        for s in services
    ]


@router.get("/services/{service_id}/health", tags=["Services"])
def get_service_health(
    service_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    svc = db.query(Service).filter(Service.name == service_id).first()
    if not svc:
        raise HTTPException(status_code=404, detail="Service not found")
    latest_metric = (
        db.query(ServiceMetric)
        .filter(ServiceMetric.service_name == service_id)
        .order_by(ServiceMetric.timestamp.desc())
        .first()
    )
    dep_names = svc.dependencies or []
    deps = db.query(Service).filter(Service.name.in_(dep_names)).all() if dep_names else []
    deps_healthy = all(d.health_status == "HEALTHY" for d in deps)
    return {
        "service": svc.name,
        "health_status": svc.health_status,
        "health_layers": {
            "process_running": (svc.simulated_state or {}).get("process_status", "RUNNING") == "RUNNING",
            "http_responding": True,
            "app_health_passing": svc.health_status == "HEALTHY",
            "dependency_health_passing": deps_healthy,
        },
        "autonomy_level": svc.autonomy_level,
        "instance_count": svc.instance_count,
        "latest_metric": {
            "cpu_percent": latest_metric.cpu_percent,
            "memory_percent": latest_metric.memory_percent,
            "disk_percent": latest_metric.disk_percent,
            "p95_latency_ms": latest_metric.p95_latency_ms,
            "error_rate": latest_metric.error_rate,
            "availability": latest_metric.availability,
        }
        if latest_metric
        else None,
    }


@router.put("/services/{service_name}/autonomy", tags=["Services"])
def update_service_autonomy(
    service_name: str,
    payload: AutonomyUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("ADMIN", "SRE-LEAD")),
):
    svc = db.query(Service).filter(Service.name == service_name).first()
    if not svc:
        raise HTTPException(status_code=404, detail="Service not found")
    old_level = svc.autonomy_level
    svc.autonomy_level = payload.autonomy_level
    pol = db.query(Policy).filter(Policy.service_name == service_name).first()
    if pol:
        pj = dict(pol.policy_json)
        pj["autonomy_level"] = payload.autonomy_level
        pol.policy_json = pj
    db.commit()
    append_audit_record(
        db,
        stage="AUTONOMY_CHANGE",
        actor=current_user.username,
        payload={"service": service_name, "from": old_level, "to": payload.autonomy_level, "reason": payload.reason},
        decision=payload.autonomy_level,
    )
    return {"service": service_name, "autonomy_level": svc.autonomy_level}


@router.get("/metrics", tags=["Metrics"], include_in_schema=True)
def prometheus_scrape_metrics():
    payload, content_type = render_prometheus_metrics()
    return Response(content=payload, media_type=content_type)


@router.get("/monitoring/status", tags=["Metrics"])
def get_monitoring_status(current_user: User = Depends(get_current_user)):
    settings = get_settings()
    prom = PrometheusCollector().check_connectivity()
    elk = ELKLogCollector().check_connectivity()
    return {
        "monitoring_mode": settings.MONITORING_MODE,
        "prometheus": prom,
        "elasticsearch": elk,
    }


@router.get("/monitoring/metrics", tags=["Metrics"])
def get_system_metrics(
    service: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(ServiceMetric)
    if service:
        q = q.filter(ServiceMetric.service_name == service)
    rows = q.order_by(ServiceMetric.timestamp.desc()).limit(60).all()
    return [
        {
            "service_name": r.service_name,
            "timestamp": r.timestamp,
            "cpu_percent": r.cpu_percent,
            "memory_percent": r.memory_percent,
            "disk_percent": r.disk_percent,
            "network_mbps": r.network_mbps,
            "p95_latency_ms": r.p95_latency_ms,
            "error_rate": r.error_rate,
            "availability": r.availability,
        }
        for r in reversed(rows)
    ]


# ---------------- ANALYTICS ----------------
@router.get("/analytics/overview", tags=["Analytics"])
def get_analytics_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    incidents = db.query(Incident).all()
    total = len(incidents)
    open_cnt = sum(1 for i in incidents if i.status in ("NEW", "INVESTIGATING", "DIAGNOSED", "PENDING_APPROVAL", "REMEDIATING", "VERIFYING"))
    resolved_cnt = sum(1 for i in incidents if i.status == "RESOLVED")
    pending_approvals = db.query(Approval).filter(Approval.status == "PENDING").count()
    executions = db.query(ExecutionRecord).all()
    auto_remediations = sum(1 for e in executions if e.policy_decision == "AUTO")
    successful_rollbacks = db.query(RollbackRecord).filter(RollbackRecord.status == "SUCCESS").count()
    mttrs = [i.mttr_seconds for i in incidents if i.mttr_seconds is not None]
    avg_mttr = round(sum(mttrs) / len(mttrs), 2) if mttrs else 0.0

    return {
        "kpis": {
            "total_incidents": total,
            "open_incidents": open_cnt,
            "resolved_incidents": resolved_cnt,
            "pending_approvals": pending_approvals,
            "automated_remediations": auto_remediations,
            "successful_rollbacks": successful_rollbacks,
            "average_mttr_seconds": avg_mttr,
            "unsafe_action_rate": 0.0,
        }
    }


@router.get("/analytics/incidents", tags=["Analytics"])
def get_incident_analytics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    incidents = db.query(Incident).all()
    candidates = db.query(CandidateAction).all()
    executions = db.query(ExecutionRecord).all()
    verifications = db.query(VerificationRecord).all()

    def count_by(items, key_fn):
        counts: Dict[str, int] = {}
        for item in items:
            k = key_fn(item) or "UNKNOWN"
            counts[k] = counts.get(k, 0) + 1
        return [{"name": k, "value": v} for k, v in counts.items()]

    return {
        "severity_distribution": count_by(incidents, lambda x: x.severity),
        "status_distribution": count_by(incidents, lambda x: x.status),
        "policy_decision_distribution": count_by(candidates, lambda x: x.policy_decision),
        "remediation_outcome": [
            {"name": "Passed Verification", "value": sum(1 for v in verifications if v.passed)},
            {"name": "Failed / Rolled Back", "value": sum(1 for v in verifications if not v.passed)},
        ],
        "execution_mode_split": [
            {"name": "AUTO", "value": sum(1 for e in executions if e.policy_decision == "AUTO")},
            {"name": "HUMAN", "value": sum(1 for e in executions if e.policy_decision in ("HUMAN", "APPROVED"))},
        ],
        "incidents_timeline": [
            {
                "id": i.id,
                "service": i.service_name,
                "mttr": i.mttr_seconds or 0,
                "confidence": round((i.ai_confidence or 0) * 100, 1),
            }
            for i in incidents[-15:]
        ],
    }


# ---------------- EVALUATION & SIMULATION ----------------
@router.get("/evaluation/scenarios", tags=["Evaluation"])
def list_scenarios(current_user: User = Depends(get_current_user)):
    return list(SCENARIOS.values())


@router.post("/evaluation/run", tags=["Evaluation"])
def run_evaluation(
    payload: EvaluationRunRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("ADMIN", "SRE-LEAD", "SRE")),
):
    return run_simulation_experiment(
        db,
        scenario_key=payload.scenario_key,
        service_name=payload.service_name,
        intensity=payload.intensity,
        seed=payload.seed,
        comparison_mode=payload.comparison_mode,
        simulate_verification_failure=payload.simulate_verification_failure,
    )


@router.get("/evaluation/metrics", tags=["Evaluation"])
def get_evaluation_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return compute_evaluation_metrics(db)


@router.post("/evaluation/compare", tags=["Evaluation"])
def compare_autonomy_modes(
    service_name: str = "checkout-api",
    seed: int = 42,
    trials: int = Query(default=1, ge=1, le=5),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("ADMIN", "SRE-LEAD", "SRE")),
):
    return run_ab_comparison_experiment(db, service_name=service_name, seed=seed, trials=trials)


@router.get("/evaluation/experiments", tags=["Evaluation"])
def list_experiments(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from app.models import ExperimentRun
    exps = db.query(ExperimentRun).order_by(ExperimentRun.created_at.desc()).limit(20).all()
    return [
        {
            "experiment_id": e.id,
            "service_name": e.service_name,
            "seed": e.seed,
            "trials_per_scenario": e.trials_per_scenario,
            "monitoring_mode": e.monitoring_mode,
            "llm_provider": e.llm_provider,
            "llm_model": e.llm_model,
            "created_at": e.created_at,
        }
        for e in exps
    ]


@router.get("/evaluation/export", tags=["Evaluation"])
def export_evaluation(
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if format == "json":
        return compute_evaluation_metrics(db)
    csv_data = export_evaluation_csv(db)
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=incident_evaluation_report.csv"},
    )


# ---------------- HEALTH & SETTINGS ----------------
@router.get("/health", tags=["System"])
def health_check(db: Session = Depends(get_db)):
    svc_count = db.query(Service).count()
    return {"status": "healthy", "database": "connected", "monitored_services": svc_count}


@router.get("/ready", tags=["System"])
def readiness_check(db: Session = Depends(get_db)):
    from app.models import Runbook
    svc_count = db.query(Service).count()
    pol_count = db.query(Policy).count()
    rb_count = db.query(Runbook).count()
    ready = svc_count > 0 and pol_count > 0 and rb_count > 0
    if not ready:
        raise HTTPException(status_code=503, detail="Service dependencies not yet seeded")
    return {
        "status": "ready",
        "database": "connected",
        "services": svc_count,
        "policies": pol_count,
        "runbooks": rb_count,
    }


@router.get("/settings", tags=["System"])
def get_non_secret_settings(current_user: User = Depends(get_current_user)):
    settings = get_settings()
    if settings.AI_PROVIDER.lower() == "gemini" and settings.GEMINI_API_KEY:
        active_provider = "gemini"
        active_model = settings.GEMINI_MODEL
    elif settings.AI_PROVIDER.lower() == "openai" and settings.OPENAI_API_KEY:
        active_provider = "openai"
        active_model = settings.OPENAI_MODEL
    else:
        active_provider = "mock"
        active_model = "deterministic-mock-v1"
    return {
        "app_name": settings.APP_NAME,
        "app_env": settings.APP_ENV,
        "ai_provider": active_provider,
        "openai_configured": bool(settings.OPENAI_API_KEY),
        "gemini_configured": bool(settings.GEMINI_API_KEY),
        "openai_model": active_model,
        "llm_temperature": settings.LLM_TEMPERATURE,
        "correlation_window_minutes": settings.CORRELATION_WINDOW_MINUTES,
        "topology_hop_limit": settings.TOPOLOGY_HOP_LIMIT,
        "min_confidence_threshold": settings.MIN_CONFIDENCE_THRESHOLD,
        "default_human_approval_threshold": settings.DEFAULT_HUMAN_APPROVAL_THRESHOLD,
        "default_warmup_seconds": settings.DEFAULT_WARMUP_SECONDS,
        "default_verification_window_seconds": settings.DEFAULT_VERIFICATION_WINDOW_SECONDS,
        "current_user_role": current_user.role,
    }
