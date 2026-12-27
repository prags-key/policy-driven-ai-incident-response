from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.audit import append_audit_record
from app.config import get_settings
from app.models import Approval, CandidateAction, Incident, Policy
from app.security import create_decision_token, role_has_permission


def create_approval_request(
    db: Session,
    *,
    incident: Incident,
    candidate_action: CandidateAction,
    policy_result: Dict[str, Any],
    confidence: float,
) -> Approval:
    settings = get_settings()
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=settings.APPROVAL_TIMEOUT_SECONDS)

    approval = Approval(
        incident_id=incident.id,
        candidate_action_id=candidate_action.id,
        action_id=candidate_action.action_id,
        original_params=candidate_action.params,
        status="PENDING",
        risk_score=policy_result["risk_score"],
        confidence=confidence,
        blast_radius=policy_result["blast_radius"],
        policy_version=policy_result["policy_version"],
        expires_at=expires_at,
    )
    db.add(approval)
    incident.status = "PENDING_APPROVAL"
    db.commit()
    db.refresh(approval)

    append_audit_record(
        db,
        stage="APPROVAL",
        actor="approval-service",
        incident_id=incident.id,
        payload={
            "approval_id": approval.id,
            "action_id": approval.action_id,
            "status": "PENDING",
            "expires_at": expires_at.isoformat(),
        },
        decision="PENDING",
        risk=approval.risk_score,
        blast_radius=approval.blast_radius,
    )
    return approval


def process_approval_decision(
    db: Session,
    *,
    approval_id: int,
    decision: str,
    approver_username: str,
    approver_role: str,
    modified_params: Optional[Dict[str, Any]] = None,
    comments: str = "",
) -> Dict[str, Any]:
    if not role_has_permission(approver_role, ["SRE", "SRE-LEAD", "ADMIN"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only authorized SRE, SRE-LEAD, or ADMIN users can approve or reject actions.",
        )

    approval = db.query(Approval).filter(Approval.id == approval_id).first()
    if not approval:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")

    if approval.status != "PENDING":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Approval is already {approval.status}")

    now = datetime.now(timezone.utc)
    expires_at = approval.expires_at.replace(tzinfo=timezone.utc) if approval.expires_at.tzinfo is None else approval.expires_at
    if now > expires_at:
        approval.status = "EXPIRED"
        incident = db.query(Incident).filter(Incident.id == approval.incident_id).first()
        if incident:
            incident.status = "ESCALATED"
        db.commit()
        append_audit_record(
            db,
            stage="ESCALATION",
            actor="approval-service",
            incident_id=approval.incident_id,
            payload={"approval_id": approval.id, "reason": "Approval request timed out"},
            decision="ESCALATED",
        )
        raise HTTPException(status_code=status.HTTP_408_REQUEST_TIMEOUT, detail="Approval request expired and was escalated")

    incident = db.query(Incident).filter(Incident.id == approval.incident_id).first()
    final_params = dict(approval.original_params or {})

    if modified_params:
        policy_row = db.query(Policy).filter(Policy.service_name == incident.service_name).first()
        rule_cfg = (policy_row.policy_json.get("actions", {}).get(approval.action_id, {}) if policy_row else {})
        permitted_overrides = set(rule_cfg.get("permitted_param_overrides", []))
        for k, v in modified_params.items():
            if k not in permitted_overrides:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Parameter '{k}' modification is not permitted by policy. Allowed: {sorted(permitted_overrides)}",
                )
            final_params[k] = v
        approval.modified_params = modified_params

    approval.approver = approver_username
    approval.comments = comments
    approval.decided_at = now

    decision_token_info = None
    if decision == "APPROVE":
        approval.status = "APPROVED"
        decision_token_info = create_decision_token(
            incident_id=approval.incident_id,
            action_id=approval.action_id,
            params=final_params,
            policy_version=approval.policy_version,
            decision="HUMAN",
            actor=approver_username,
        )
        approval.decision_token_jti = decision_token_info["jti"]
    else:
        approval.status = "REJECTED"
        if incident:
            incident.status = "ESCALATED"

    db.commit()
    db.refresh(approval)

    append_audit_record(
        db,
        stage="APPROVAL",
        actor=approver_username,
        incident_id=approval.incident_id,
        payload={
            "approval_id": approval.id,
            "action_id": approval.action_id,
            "original_params": approval.original_params,
            "modified_params": approval.modified_params,
            "comments": comments,
        },
        decision=approval.status,
        risk=approval.risk_score,
        blast_radius=approval.blast_radius,
    )

    return {
        "approval": approval,
        "final_params": final_params,
        "decision_token": decision_token_info["token"] if decision_token_info else None,
    }
