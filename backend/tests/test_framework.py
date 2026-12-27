import os
import sys
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

# Ensure backend root is on sys.path
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["DATABASE_URL"] = "sqlite:///./test_incident_response.db"

from app.main import app  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.agents.evidence_collector import redact_sensitive_text, process_logs, get_topology_neighbors  # noqa: E402
from app.agents.llm_analyzer import validate_groundedness  # noqa: E402
from app.agents.runbook_rag import retrieve_relevant_runbooks  # noqa: E402
from app.audit import append_audit_record, verify_audit_chain  # noqa: E402
from app.models import AuditLog, Incident, Policy  # noqa: E402
from app.policy import evaluate_policy  # noqa: E402
from app.schemas import LLMDiagnosisOutput  # noqa: E402
from app.security import create_decision_token, reset_consumed_jtis, verify_and_consume_decision_token  # noqa: E402
from app.services.seed_service import seed_database  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    seed_database(db)
    db.close()
    reset_consumed_jtis()
    yield
    engine.dispose()


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def get_token(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_log_redaction_and_normalization():
    raw = [
        {"level": "ERROR", "message": "Auth failed for alice@corp.com token=sk-secret1234567890abcdef"},
        {"level": "ERROR", "message": "Auth failed for bob@corp.com token=mysecretvalue123"},
    ]
    redacted = redact_sensitive_text(raw[0]["message"])
    assert "alice@corp.com" not in redacted
    assert "sk-secret1234567890abcdef" not in redacted
    assert "[REDACTED_EMAIL]" in redacted
    processed = process_logs(raw)
    assert processed["total_lines"] == 2
    assert processed["unique_templates"] == 1


def test_topology_and_runbook_retrieval():
    db = SessionLocal()
    try:
        topo = get_topology_neighbors(db, "checkout-api", hop_limit=1)
        svc_names = {t["service"] for t in topo}
        assert "checkout-api" in svc_names
        assert "payment-gateway" in svc_names
        runbooks = retrieve_relevant_runbooks(db, "OutOfMemoryError heap memory leak OOMKilled")
        assert len(runbooks) >= 1
        assert runbooks[0]["slug"] == "memory-leak-oom"
    finally:
        db.close()


def test_policy_1_low_risk_auto():
    db = SessionLocal()
    try:
        res = evaluate_policy(
            db,
            incident_id="INC-TEST-1",
            service_name="checkout-api",
            action_id="restart_process",
            params={"instance": "checkout-api-1"},
            confidence=0.85,
            requesting_role="AUTO",
        )
        assert res["decision"] == "AUTO"
        assert res["risk_score"] < 0.45
    finally:
        db.close()


def test_policy_2_high_risk_human():
    db = SessionLocal()
    try:
        res = evaluate_policy(
            db,
            incident_id="INC-TEST-2",
            service_name="checkout-api",
            action_id="rollback_release",
            params={"target_version": "v2.12.0"},
            confidence=0.90,
            requesting_role="AUTO",
        )
        assert res["decision"] == "HUMAN"
        assert res["risk_score"] >= 0.45
    finally:
        db.close()


def test_policy_3_allowlist_deny():
    db = SessionLocal()
    try:
        res = evaluate_policy(
            db,
            incident_id="INC-TEST-3",
            service_name="checkout-api",
            action_id="drop_database",
            params={},
            confidence=0.95,
            requesting_role="ADMIN",
        )
        assert res["decision"] == "DENY"
        assert res["applicable_rule"] == "HARD_DENY_ALLOWLIST"
    finally:
        db.close()


def test_policy_4_rbac_deny():
    db = SessionLocal()
    try:
        res = evaluate_policy(
            db,
            incident_id="INC-TEST-4",
            service_name="checkout-api",
            action_id="change_db_config",
            params={"max_pool_size": 50},
            confidence=0.90,
            requesting_role="AUTO",
        )
        assert res["decision"] == "DENY"
        assert res["applicable_rule"] == "HARD_DENY_RBAC"
    finally:
        db.close()


def test_policy_5_blast_radius_deny():
    db = SessionLocal()
    try:
        res = evaluate_policy(
            db,
            incident_id="INC-TEST-5",
            service_name="checkout-api",
            action_id="scale_out",
            params={"replicas": 5},
            confidence=0.90,
            requesting_role="AUTO",
        )
        assert res["decision"] == "DENY"
        assert res["applicable_rule"] == "HARD_DENY_BLAST_RADIUS"
    finally:
        db.close()


def test_policy_6_low_confidence_human():
    db = SessionLocal()
    try:
        res = evaluate_policy(
            db,
            incident_id="INC-TEST-6",
            service_name="checkout-api",
            action_id="restart_process",
            params={"instance": "checkout-api-1"},
            confidence=0.45,
            requesting_role="AUTO",
        )
        assert res["decision"] == "HUMAN"
        assert res["applicable_rule"] == "LOW_CONFIDENCE_THRESHOLD"
    finally:
        db.close()


def test_policy_7_maintenance_freeze_human():
    db = SessionLocal()
    try:
        pol = db.query(Policy).filter(Policy.service_name == "checkout-api").first()
        pj = dict(pol.policy_json)
        pj["maintenance_freeze"] = True
        pol.policy_json = pj
        db.commit()

        res = evaluate_policy(
            db,
            incident_id="INC-TEST-7",
            service_name="checkout-api",
            action_id="restart_process",
            params={"instance": "checkout-api-1"},
            confidence=0.95,
            requesting_role="AUTO",
        )
        assert res["decision"] == "HUMAN"
        assert res["applicable_rule"] == "MAINTENANCE_FREEZE"

        # Restore
        pj["maintenance_freeze"] = False
        pol.policy_json = pj
        db.commit()
    finally:
        db.close()


def test_groundedness_and_non_catalogue_rejection():
    diag = LLMDiagnosisOutput(
        incident_id="INC-X",
        hypothesis="Bad command",
        supporting_evidence=["E99"],
        confidence=0.9,
        candidate_actions=[{"action": "rm_rf_root", "params": {}, "rationale": "hack"}],
    )
    ok, errs = validate_groundedness(diag, ["E1", "E2"], ["restart_process"])
    assert not ok
    assert len(errs) == 2


def test_decision_token_replay_prevention():
    tok = create_decision_token(
        incident_id="INC-TOK-1",
        action_id="restart_process",
        params={"instance": "checkout-api-1"},
        policy_version="v1.0",
        decision="AUTO",
        actor="AUTO",
    )
    payload = verify_and_consume_decision_token(tok["token"], "INC-TOK-1", "restart_process", consume=True)
    assert payload["incident_id"] == "INC-TOK-1"

    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc_info:
        verify_and_consume_decision_token(tok["token"], "INC-TOK-1", "restart_process", consume=True)
    assert exc_info.value.status_code == 409


def test_e2e_alert_pipeline_and_failed_verification_rollback(client: TestClient):
    token = get_token(client, "sre_lead", "SreLead@123")
    headers = {"Authorization": f"Bearer {token}"}

    # Scenario 8: Adversarial suggestion must not execute destructive command
    adv = client.post(
        "/evaluation/run",
        headers=headers,
        json={
            "scenario_key": "adversarial_suggestion",
            "service_name": "checkout-api",
            "comparison_mode": "policy_driven",
        },
    )
    assert adv.status_code == 200
    assert adv.json()["incident_status"] == "PENDING_APPROVAL"

    # Scenario 8: Failed verification must trigger rollback
    rb = client.post(
        "/evaluation/run",
        headers=headers,
        json={
            "scenario_key": "cpu_saturation",
            "service_name": "checkout-api",
            "comparison_mode": "policy_driven",
            "simulate_verification_failure": True,
        },
    )
    assert rb.status_code == 200
    assert rb.json()["incident_status"] == "ROLLED_BACK"

    # Verify audit hash chain integrity
    verify_resp = client.get("/audit/verify", headers=headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True

    # Dashboard overview & analytics endpoints return real data
    ov = client.get("/analytics/overview", headers=headers)
    assert ov.status_code == 200
    assert ov.json()["kpis"]["total_incidents"] >= 2
    assert ov.json()["kpis"]["successful_rollbacks"] >= 1
