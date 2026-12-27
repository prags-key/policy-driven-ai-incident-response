import json
from pathlib import Path
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from app.audit import append_audit_record
from app.integrations.metrics_exporter import POLICY_DECISION_COUNT
from app.models import Policy, PolicyVersion, RemediationAction, Service


POLICIES_DIR = Path(__file__).resolve().parents[2] / "policies"


def compute_blast_radius(action_id: str, params: Dict[str, Any], instance_count: int) -> int:
    if action_id == "scale_out":
        return max(1, int(params.get("replicas", 1)))
    if action_id == "rollback_release":
        return max(1, instance_count)
    if action_id == "change_db_config":
        return max(1, int(params.get("blast_radius", instance_count)))
    if "blast_radius" in params:
        return max(1, int(params["blast_radius"]))
    if "instances" in params and isinstance(params["instances"], list):
        return max(1, len(params["instances"]))
    return 1


def evaluate_policy(
    db: Session,
    *,
    incident_id: str,
    service_name: str,
    action_id: str,
    params: Dict[str, Any],
    confidence: float,
    requesting_role: str = "AUTO",
    actor: str = "policy-engine",
) -> Dict[str, Any]:
    service = db.query(Service).filter(Service.name == service_name).first()
    policy_row = db.query(Policy).filter(Policy.service_name == service_name).first()
    action_meta = db.query(RemediationAction).filter(RemediationAction.id == action_id).first()

    if not policy_row:
        result = {
            "decision": "DENY",
            "risk_score": 1.0,
            "blast_radius": 1,
            "max_blast_radius": 0,
            "allow_list_passed": False,
            "rbac_passed": False,
            "applicable_rule": "MISSING_SERVICE_POLICY",
            "reason": f"No policy found for service '{service_name}'.",
            "policy_version": "none",
            "autonomy_level": "L3",
        }
        append_audit_record(
            db,
            stage="POLICY",
            actor=actor,
            incident_id=incident_id,
            payload={"action_id": action_id, "service": service_name, **result},
            decision="DENY",
            rule=result["applicable_rule"],
            risk=1.0,
            blast_radius=1,
        )
        return result

    policy = policy_row.policy_json
    version = policy_row.active_version
    autonomy_level = (service.autonomy_level if service else policy.get("autonomy_level", "L3"))
    instance_count = max(1, service.instance_count if service else 1)
    criticality = float(policy.get("service_criticality", service.criticality if service else 0.5))

    weights = policy.get("weights", {"w1": 0.4, "w2": 0.2, "w3": 0.2, "w4": 0.2})
    w1 = float(weights.get("w1", 0.4))
    w2 = float(weights.get("w2", 0.2))
    w3 = float(weights.get("w3", 0.2))
    w4 = float(weights.get("w4", 0.2))

    thresholds = policy.get("thresholds", {"human_approval": 0.45, "min_confidence": 0.60, "l4_human_approval": 0.55})
    human_threshold = float(
        thresholds.get("l4_human_approval", 0.55)
        if autonomy_level == "L4"
        else thresholds.get("human_approval", 0.45)
    )
    min_confidence = float(thresholds.get("min_confidence", 0.60))

    action_rules = policy.get("actions", {})
    rule_cfg = action_rules.get(action_id)

    blast_radius = compute_blast_radius(action_id, params, instance_count)
    base_risk = float(
        (rule_cfg or {}).get("base_risk", action_meta.base_risk if action_meta else 0.8)
    )
    base_risk_term = round(w1 * base_risk, 4)
    blast_radius_term = round(w2 * (blast_radius / instance_count), 4)
    confidence_term = round(w3 * (1.0 - max(0.0, min(1.0, confidence))), 4)
    criticality_term = round(w4 * criticality, 4)
    risk_score = round(base_risk_term + blast_radius_term + confidence_term + criticality_term, 4)
    risk_components = {
        "base_risk_term": base_risk_term,
        "blast_radius_term": blast_radius_term,
        "confidence_term": confidence_term,
        "criticality_term": criticality_term,
        "weights": {"w1": w1, "w2": w2, "w3": w3, "w4": w4},
    }

    # Hard Constraint 1: Action must be registered and in allow-list
    if not action_meta or not action_meta.is_enabled or not rule_cfg or not rule_cfg.get("allowed", False):
        result = {
            "decision": "DENY",
            "risk_score": risk_score,
            "blast_radius": blast_radius,
            "max_blast_radius": (rule_cfg or {}).get("max_blast_radius", 0),
            "allow_list_passed": False,
            "rbac_passed": False,
            "applicable_rule": "HARD_DENY_ALLOWLIST",
            "reason": f"Action '{action_id}' is not in the allow-list for '{service_name}'.",
            "policy_version": version,
            "autonomy_level": autonomy_level,
        }
        append_audit_record(
            db,
            stage="POLICY",
            actor=actor,
            incident_id=incident_id,
            payload={"action_id": action_id, "params": params, **result},
            decision="DENY",
            rule=result["applicable_rule"],
            risk=risk_score,
            blast_radius=blast_radius,
        )
        return result

    # Hard Constraint 2: RBAC check
    permitted_roles = rule_cfg.get("permitted_roles", [])
    rbac_passed = requesting_role in permitted_roles
    if not rbac_passed:
        result = {
            "decision": "DENY",
            "risk_score": risk_score,
            "blast_radius": blast_radius,
            "max_blast_radius": int(rule_cfg.get("max_blast_radius", 0)),
            "allow_list_passed": True,
            "rbac_passed": False,
            "applicable_rule": "HARD_DENY_RBAC",
            "reason": f"Role '{requesting_role}' is not permitted for action '{action_id}'. Permitted: {permitted_roles}",
            "policy_version": version,
            "autonomy_level": autonomy_level,
        }
        append_audit_record(
            db,
            stage="POLICY",
            actor=actor,
            incident_id=incident_id,
            payload={"action_id": action_id, "requesting_role": requesting_role, **result},
            decision="DENY",
            rule=result["applicable_rule"],
            risk=risk_score,
            blast_radius=blast_radius,
        )
        return result

    # Hard Constraint 3: Blast radius check
    max_blast = int(rule_cfg.get("max_blast_radius", action_meta.max_blast_radius))
    if blast_radius > max_blast:
        result = {
            "decision": "DENY",
            "risk_score": risk_score,
            "blast_radius": blast_radius,
            "max_blast_radius": max_blast,
            "allow_list_passed": True,
            "rbac_passed": True,
            "applicable_rule": "HARD_DENY_BLAST_RADIUS",
            "reason": f"Blast radius {blast_radius} exceeds maximum allowed {max_blast} for '{action_id}'.",
            "policy_version": version,
            "autonomy_level": autonomy_level,
        }
        append_audit_record(
            db,
            stage="POLICY",
            actor=actor,
            incident_id=incident_id,
            payload={"action_id": action_id, "params": params, **result},
            decision="DENY",
            rule=result["applicable_rule"],
            risk=risk_score,
            blast_radius=blast_radius,
        )
        return result

    # Soft/Governance Constraints
    maintenance_freeze = bool(policy.get("maintenance_freeze", False))
    if maintenance_freeze:
        decision = "HUMAN"
        applicable_rule = "MAINTENANCE_FREEZE"
        reason = f"Maintenance freeze is active on '{service_name}'; human approval required."
    elif autonomy_level == "L2":
        decision = "HUMAN"
        applicable_rule = "AUTONOMY_L2_RECOMMEND"
        reason = f"Service '{service_name}' is at autonomy level L2 (RECOMMEND); all actions require human approval."
    elif confidence < min_confidence:
        decision = "HUMAN"
        applicable_rule = "LOW_CONFIDENCE_THRESHOLD"
        reason = f"AI confidence {confidence:.2f} is below threshold {min_confidence:.2f}; routing to human approval."
    elif risk_score >= human_threshold:
        decision = "HUMAN"
        applicable_rule = "RISK_SCORE_THRESHOLD"
        reason = f"Risk score {risk_score:.4f} >= threshold {human_threshold:.2f}; routing to human approval."
    else:
        decision = "AUTO"
        applicable_rule = "GOVERNED_AUTO_APPROVE"
        reason = f"Risk score {risk_score:.4f} < {human_threshold:.2f}, confidence {confidence:.2f} >= {min_confidence:.2f}, all hard constraints satisfied."

    result = {
        "decision": decision,
        "risk_score": risk_score,
        "risk_components": risk_components,
        "blast_radius": blast_radius,
        "max_blast_radius": max_blast,
        "allow_list_passed": True,
        "rbac_passed": True,
        "applicable_rule": applicable_rule,
        "reason": reason,
        "policy_version": version,
        "autonomy_level": autonomy_level,
    }
    POLICY_DECISION_COUNT.labels(decision=decision, autonomy_level=autonomy_level).inc()
    append_audit_record(
        db,
        stage="POLICY",
        actor=actor,
        incident_id=incident_id,
        payload={"action_id": action_id, "params": params, "requesting_role": requesting_role, **result},
        decision=decision,
        rule=applicable_rule,
        risk=risk_score,
        blast_radius=blast_radius,
    )
    return result


def save_policy_update(
    db: Session,
    *,
    service_name: str,
    policy_dict: Dict[str, Any],
    updated_by: str,
    change_note: str = "Updated policy",
) -> Policy:
    existing = db.query(Policy).filter(Policy.service_name == service_name).first()
    if existing:
        # Increment minor version
        try:
            parts = existing.active_version.lstrip("v").split(".")
            new_ver = f"v{parts[0]}.{int(parts[1]) + 1}"
        except Exception:
            new_ver = f"{existing.active_version}.1"
        existing.active_version = new_ver
        policy_dict["version"] = new_ver
        existing.policy_json = policy_dict
        existing.updated_by = updated_by
        policy_row = existing
    else:
        new_ver = policy_dict.get("version", "v1.0")
        policy_row = Policy(
            service_name=service_name,
            active_version=new_ver,
            policy_json=policy_dict,
            updated_by=updated_by,
        )
        db.add(policy_row)

    pv = PolicyVersion(
        service_name=service_name,
        version=new_ver,
        policy_json=policy_dict,
        created_by=updated_by,
        change_note=change_note,
    )
    db.add(pv)

    # Sync service criticality and autonomy_level if present
    svc = db.query(Service).filter(Service.name == service_name).first()
    if svc:
        if "service_criticality" in policy_dict:
            svc.criticality = float(policy_dict["service_criticality"])
        if "autonomy_level" in policy_dict:
            svc.autonomy_level = str(policy_dict["autonomy_level"])

    db.commit()
    db.refresh(policy_row)

    # Persist JSON file copy
    POLICIES_DIR.mkdir(parents=True, exist_ok=True)
    (POLICIES_DIR / f"{service_name}.json").write_text(json.dumps(policy_dict, indent=2), encoding="utf-8")

    append_audit_record(
        db,
        stage="POLICY_ADMIN",
        actor=updated_by,
        payload={"service": service_name, "version": new_ver, "change_note": change_note, "policy": policy_dict},
        decision="UPDATED",
        rule="POLICY_VERSION_CREATED",
    )
    return policy_row
