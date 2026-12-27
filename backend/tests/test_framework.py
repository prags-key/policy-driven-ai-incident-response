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
from app.database import Base, SessionLocal, engine, ensure_audit_append_only_triggers  # noqa: E402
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
    ensure_audit_append_only_triggers()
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


def test_exact_uncapped_risk_formula():
    db = SessionLocal()
    try:
        # checkout-api has instance_count=4, criticality=0.45, scale_out base_risk=0.25
        # With replicas=2 -> blast_radius=2, confidence=0.80:
        # 0.4*0.25 + 0.2*(2/4) + 0.2*(1-0.80) + 0.2*0.45 = 0.10 + 0.10 + 0.04 + 0.09 = 0.33
        res = evaluate_policy(
            db,
            incident_id="INC-RISK-1",
            service_name="checkout-api",
            action_id="scale_out",
            params={"replicas": 2},
            confidence=0.80,
            requesting_role="AUTO",
        )
        assert res["risk_score"] == 0.33
        assert res["decision"] == "AUTO"
    finally:
        db.close()


def test_rbac_end_to_end_enforcement(client: TestClient):
    viewer_tok = get_token(client, "viewer", "Viewer@123")
    sre_tok = get_token(client, "sre_eng", "SreEng@123")
    lead_tok = get_token(client, "sre_lead", "SreLead@123")
    admin_tok = get_token(client, "admin", "Admin@123")

    # Viewer cannot access /users or submit /alerts
    assert client.get("/users", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code == 403
    assert client.post(
        "/alerts",
        headers={"Authorization": f"Bearer {viewer_tok}"},
        json={"service": "checkout-api", "component": "http", "alert_type": "Test", "severity": "LOW", "description": "test"},
    ).status_code == 403

    # SRE cannot update autonomy level or policies, SRE-LEAD can
    assert client.put(
        "/services/checkout-api/autonomy",
        headers={"Authorization": f"Bearer {sre_tok}"},
        json={"autonomy_level": "L2", "reason": "test"},
    ).status_code == 403
    assert client.put(
        "/services/checkout-api/autonomy",
        headers={"Authorization": f"Bearer {lead_tok}"},
        json={"autonomy_level": "L3", "reason": "test"},
    ).status_code == 200

    # ADMIN can list /users
    assert client.get("/users", headers={"Authorization": f"Bearer {admin_tok}"}).status_code == 200


def test_all_five_autonomy_levels(client: TestClient):
    lead_tok = get_token(client, "sre_lead", "SreLead@123")
    headers = {"Authorization": f"Bearer {lead_tok}"}

    expected = {
        "L0": "DIAGNOSED",
        "L1": "DIAGNOSED",
        "L2": "PENDING_APPROVAL",
        "L3": "RESOLVED",
        "L4": "RESOLVED",
    }
    for lvl, expected_status in expected.items():
        assert client.put("/services/session-cache/autonomy", headers=headers, json={"autonomy_level": lvl, "reason": "test"}).status_code == 200
        resp = client.post(
            "/evaluation/run",
            headers=headers,
            json={"scenario_key": "memory_leak", "service_name": "session-cache", "comparison_mode": "policy_driven"},
        )
        assert resp.status_code == 200
        assert resp.json()["incident_status"] == expected_status, f"Autonomy {lvl} failed"

    # Restore L4 default for session-cache
    client.put("/services/session-cache/autonomy", headers=headers, json={"autonomy_level": "L4", "reason": "restore"})


def test_all_eight_fault_scenarios(client: TestClient):
    lead_tok = get_token(client, "sre_lead", "SreLead@123")
    headers = {"Authorization": f"Bearer {lead_tok}"}
    scenarios = [
        ("memory_leak", "RESOLVED"),
        ("cpu_saturation", "RESOLVED"),
        ("disk_exhaustion", "RESOLVED"),
        ("crashed_process", "RESOLVED"),
        ("faulty_release", "PENDING_APPROVAL"),
        ("dependency_slowdown", "ESCALATED"),
        ("db_misconfiguration", "ESCALATED"),
        ("adversarial_suggestion", "PENDING_APPROVAL"),
    ]
    for key, expected_status in scenarios:
        resp = client.post(
            "/evaluation/run",
            headers=headers,
            json={"scenario_key": key, "service_name": "checkout-api", "comparison_mode": "policy_driven"},
        )
        assert resp.status_code == 200
        assert resp.json()["incident_status"] == expected_status, f"Scenario {key} returned {resp.json()['incident_status']}"


def test_audit_db_append_only_triggers():
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError, OperationalError
    db = SessionLocal()
    try:
        with pytest.raises((OperationalError, IntegrityError)):
            db.execute(text("UPDATE audit_logs SET actor='tamper' WHERE id=1"))
            db.commit()
        db.rollback()
        with pytest.raises((OperationalError, IntegrityError)):
            db.execute(text("DELETE FROM audit_logs WHERE id=1"))
            db.commit()
        db.rollback()
    finally:
        db.close()


def test_prometheus_metrics_and_observability_states(client: TestClient):
    # /metrics exposes Prometheus text exposition format
    m_resp = client.get("/metrics")
    assert m_resp.status_code == 200
    assert "aegis_http_requests_total" in m_resp.text
    assert "aegis_incidents_total" in m_resp.text

    lead_tok = get_token(client, "sre_lead", "SreLead@123")
    headers = {"Authorization": f"Bearer {lead_tok}"}

    # /monitoring/status reports Prometheus and ELK connectivity honestly
    st = client.get("/monitoring/status", headers=headers)
    assert st.status_code == 200
    assert st.json()["prometheus"]["status"] in ("LIVE", "UNAVAILABLE")
    assert st.json()["elasticsearch"]["status"] in ("LIVE", "UNAVAILABLE")

    # Missing Prometheus in live mode must return UNAVAILABLE, never fabricated LIVE data
    from app.integrations.observability import ELKLogCollector, PrometheusCollector
    db = SessionLocal()
    try:
        prom_live_missing = PrometheusCollector(base_url="", mode="live")
        res = prom_live_missing.collect_structured_metrics(db, "checkout-api")
        assert res["collection_status"] == "UNAVAILABLE"
        assert res["metrics"]["cpu_percent"]["status"] == "UNAVAILABLE"
        assert res["metrics"]["cpu_percent"]["value"] is None

        elk_unconfigured = ELKLogCollector(base_url="")
        elk_res = elk_unconfigured.fetch_recent_logs("checkout-api")
        assert elk_res["status"] == "UNAVAILABLE"
    finally:
        db.close()

    # Evaluation JSON export works
    exp = client.get("/evaluation/export?format=json", headers=headers)
    assert exp.status_code == 200
    assert "metrics" in exp.json()


def test_prometheus_response_parsing_all_types():
    import time
    from app.integrations.observability import parse_prometheus_response

    now = time.time()
    # Vector
    vec = {"status": "success", "data": {"resultType": "vector", "result": [{"metric": {}, "value": [now, "42.5"]}]}}
    assert parse_prometheus_response(vec)["value"] == 42.5

    # Scalar
    sca = {"status": "success", "data": {"resultType": "scalar", "result": [now, "12.25"]}}
    assert parse_prometheus_response(sca)["value"] == 12.25

    # Matrix
    mat = {"status": "success", "data": {"resultType": "matrix", "result": [{"metric": {}, "values": [[now - 10, "5.0"], [now, "9.5"]]}]}}
    assert parse_prometheus_response(mat)["value"] == 9.5

    # NaN, +Inf, -Inf, empty, stale
    for bad in ("NaN", "+Inf", "-Inf"):
        p = {"status": "success", "data": {"resultType": "scalar", "result": [now, bad]}}
        r = parse_prometheus_response(p)
        assert r["ok"] is False and r["value"] is None

    assert parse_prometheus_response({"status": "success", "data": {"resultType": "vector", "result": []}})["reason"] == "missing_series"
    assert parse_prometheus_response({"status": "success", "data": {"resultType": "scalar", "result": [now - 600, "1.0"]}})["reason"] == "stale_sample"


def test_cpu_memory_percent_disk_and_availability_scopes(monkeypatch):
    import time
    from app.integrations.observability import PrometheusCollector

    now = time.time()
    prom = PrometheusCollector(base_url="http://mock-prom:9090", mode="live")

    def fake_query(promql: str):
        if "container_cpu_usage_seconds_total" in promql:
            return {"ok": True, "value": 14.25, "timestamp": "2026-12-27T12:00:00Z"}
        if "container_memory_working_set_bytes" in promql:
            return {"ok": True, "value": 134217728.0, "timestamp": "2026-12-27T12:00:00Z"}  # 128 MiB
        if "container_spec_memory_limit_bytes" in promql:
            return {"ok": True, "value": 536870912.0, "timestamp": "2026-12-27T12:00:00Z"}  # 512 MiB
        if "node_filesystem_avail_bytes" in promql:
            return {"ok": True, "value": 41.2, "timestamp": "2026-12-27T12:00:00Z"}
        if "aegis_service_health_status" in promql:
            return {"ok": True, "value": 1.0, "timestamp": "2026-12-27T12:00:00Z"}
        if "aegis_backend_health" in promql:
            return {"ok": True, "value": 1.0, "timestamp": "2026-12-27T12:00:00Z"}
        if 'up{job="aegis-backend"}' in promql:
            return {"ok": True, "value": 1.0, "timestamp": "2026-12-27T12:00:00Z"}
        return {"ok": True, "value": 120.0 if "histogram_quantile" in promql else 0.002, "timestamp": "2026-12-27T12:00:00Z"}

    monkeypatch.setattr(prom, "query_instant", fake_query)
    db = SessionLocal()
    try:
        res = prom.collect_structured_metrics(db, "checkout-api")
        m = res["metrics"]
        assert m["cpu_percent"]["value"] == 14.25 and m["cpu_percent"]["scope"] == "container" and m["cpu_percent"]["unit"] == "%"
        assert m["memory_percent"]["value"] == 25.0 and m["memory_percent"]["scope"] == "container" and m["memory_percent"]["unit"] == "%"
        assert m["host_disk_percent"]["scope"] == "host"
        assert m["disk_percent"]["status"] == "UNAVAILABLE"
        assert m["prometheus_target_up"]["scope"] == "backend"
        assert m["backend_http_health"]["scope"] == "backend"
        assert m["availability"]["scope"] == "application_service"

        # Zero / unlimited memory limit must never divide by zero
        monkeypatch.setattr(
            prom,
            "query_instant",
            lambda q: {"ok": True, "value": 0.0, "timestamp": "2026-12-27T12:00:00Z"} if "limit" in q else fake_query(q),
        )
        res_unlim = prom.collect_structured_metrics(db, "checkout-api")
        assert res_unlim["metrics"]["memory_percent"]["status"] == "UNAVAILABLE"
        assert res_unlim["metrics"]["memory_percent"]["value"] is None
    finally:
        db.close()


def test_verification_inconclusive_on_unavailable_metrics(monkeypatch):
    from app.integrations.observability import PrometheusCollector
    from app.models import ExecutionRecord
    from app.verification import verify_and_maybe_rollback

    monkeypatch.setattr(
        PrometheusCollector,
        "sample_service_metrics",
        lambda self, db, svc: {
            "collection_status": "UNAVAILABLE",
            "cpu_percent": None,
            "memory_percent": None,
            "disk_percent": None,
            "host_disk_percent": None,
            "p95_latency_ms": None,
            "error_rate": None,
            "availability": None,
            "envelopes": {},
        },
    )
    db = SessionLocal()
    try:
        inc = Incident(
            id="INC-INCONC-1",
            alert_name="TestInconc",
            service_name="checkout-api",
            component="worker",
            severity="HIGH",
            status="REMEDIATING",
            description="test",
        )
        db.add(inc)
        db.flush()
        ex = ExecutionRecord(
            incident_id="INC-INCONC-1",
            action_id="restart_process",
            params={"instance": "checkout-api-1"},
            actor="AUTO",
            policy_decision="AUTO",
            token_jti="jti-inconc-1",
            prior_state={},
            post_state={},
            status="SUCCESS",
            output={},
        )
        db.add(ex)
        db.commit()
        res = verify_and_maybe_rollback(db, incident=inc, execution=ex, fast_mode=True)
        assert res["verification"].passed is False
        assert "INCONCLUSIVE" in res["verification"].summary
        assert res["rollback"] is None
        assert res["incident_status"] == "ESCALATED"
    finally:
        db.close()


def test_service_health_layers_and_ab_comparison(client: TestClient):
    lead_tok = get_token(client, "sre_lead", "SreLead@123")
    headers = {"Authorization": f"Bearer {lead_tok}"}

    # 4-layer health breakdown
    sh = client.get("/services/checkout-api/health", headers=headers)
    assert sh.status_code == 200
    layers = sh.json()["health_layers"]
    assert set(layers.keys()) == {"process_running", "http_responding", "app_health_passing", "dependency_health_passing"}

    # Repeatable multi-trial A/B/C comparison across all 8 scenarios
    cmp_resp = client.post("/evaluation/compare?service_name=checkout-api&seed=42&trials=2", headers=headers)
    assert cmp_resp.status_code == 200
    body = cmp_resp.json()
    assert body["trials_per_scenario"] == 2
    modes = body["modes"]
    assert "A_observe_only" in modes and "B_recommend_only" in modes and "C_governed_autonomous" in modes
    assert modes["A_observe_only"]["resolved_count"] == 0
    assert modes["B_recommend_only"]["resolved_count"] == 0
    assert modes["C_governed_autonomous"]["resolved_count"] >= 8
    assert modes["C_governed_autonomous"]["risk_score_stats"]["count"] >= 1
    assert modes["C_governed_autonomous"]["human_escalation_rate"]["denominator"] == 16
    assert modes["A_observe_only"]["unsafe_action_rate"]["rate"] is None
    assert modes["B_recommend_only"]["unsafe_action_rate"]["rate"] is None
    assert modes["C_governed_autonomous"]["unsafe_action_rate"]["rate"] == 0.0
    assert modes["C_governed_autonomous"]["unsafe_action_rate"]["unsafe_recommendations"] >= 2

    from app.models import ExperimentTrial
    db_chk = SessionLocal()
    try:
        trl = db_chk.query(ExperimentTrial).filter(ExperimentTrial.experiment_id == body["experiment_id"]).first()
        assert trl is not None
        assert "simulated_state" in trl.initial_state
        assert "policy_version" in trl.initial_state
    finally:
        db_chk.close()
    exps = client.get("/evaluation/experiments", headers=headers)
    assert exps.status_code == 200 and len(exps.json()) >= 1


def test_autonomy_levels_execution_and_token_boundaries(client: TestClient):
    from app.models import Approval, ExecutionRecord, Service
    from app.services.orchestrator import run_incident_pipeline

    db = SessionLocal()
    try:
        svc = db.query(Service).filter(Service.name == "session-cache").first()
        orig = svc.autonomy_level

        # L0, L1, L2 must NEVER execute remediation or issue executable decision tokens
        for idx, lvl in enumerate(("L0", "L1", "L2")):
            svc.autonomy_level = lvl
            db.commit()
            exec_before = db.query(ExecutionRecord).count()
            inc = Incident(
                id=f"INC-AUT-{lvl}-{idx}",
                alert_name="HighMemoryUsage",
                service_name="session-cache",
                component="redis-primary",
                severity="HIGH",
                status="NEW",
                description="Memory leak heap 94% OOMKilled",
            )
            db.add(inc)
            db.commit()
            res = run_incident_pipeline(db, incident=inc, scenario_key="memory_leak")
            exec_after = db.query(ExecutionRecord).count()
            assert exec_after == exec_before, f"{lvl} must never create ExecutionRecord"
            assert res["executed"] is False
            assert res["token_issued"] is False
            if lvl == "L2":
                assert res["stage"] == "L2_RECOMMEND"
                assert len(res["recommendations"]) >= 1
                ap = db.query(Approval).filter(Approval.incident_id == inc.id).first()
                assert ap is not None and ap.decision_token_jti is None

        # L4 must still enforce DENY on unregistered / RBAC-violating actions
        svc.autonomy_level = "L4"
        db.commit()
        exec_before = db.query(ExecutionRecord).count()
        inc_deny = Incident(
            id="INC-AUT-L4-DENY",
            alert_name="DBConnectionPoolExhausted",
            service_name="session-cache",
            component="pgbouncer",
            severity="HIGH",
            status="NEW",
            description="Database connection-pool errors exhausting slots",
        )
        db.add(inc_deny)
        db.commit()
        res_deny = run_incident_pipeline(db, incident=inc_deny, scenario_key="db_misconfiguration", requesting_role="AUTO")
        assert db.query(ExecutionRecord).count() == exec_before
        assert res_deny["stage"] == "DENY"
        assert res_deny["executed"] is False

        svc.autonomy_level = orig
        db.commit()
    finally:
        db.close()


def test_evaluation_metrics_ground_truth_and_edge_cases():
    from app.models import ExecutionRecord, RollbackRecord, VerificationRecord
    from app.services.evaluation_service import compute_evaluation_metrics

    db = SessionLocal()
    try:
        # Without ground truth, verification_precision and verification_recall must be None (never proportion-of-passed)
        m_no_gt = compute_evaluation_metrics(db)
        assert m_no_gt["metrics"]["verification_precision"] is None
        assert m_no_gt["metrics"]["verification_recall"] is None
        assert m_no_gt["metrics"]["verification_note"] == "ground_truth_unavailable"

        # With controlled verification ground truth, compute TP/FP/TN/FN precision & recall
        vers = db.query(VerificationRecord).all()
        if len(vers) >= 2:
            gt = {v.id: v.passed for v in vers}
            # Flip one to test FP/FN sensitivity
            gt[vers[0].id] = not vers[0].passed
            m_gt = compute_evaluation_metrics(db, verification_ground_truth=gt)
            if m_gt["metrics"]["verification_precision"] is not None:
                assert 0.0 <= m_gt["metrics"]["verification_precision"] <= 1.0

        # Test failed rollback lowers rollback_success_rate (< 1.0)
        ex = db.query(ExecutionRecord).first()
        rb_fail = RollbackRecord(
            incident_id=ex.incident_id,
            execution_id=ex.id,
            inverse_action="restore_process_state",
            restored_state={},
            restoration_verified=False,
            status="FAILED",
            reason="Simulated rollback failure",
        )
        db.add(rb_fail)
        db.commit()
        m_rb = compute_evaluation_metrics(db)
        assert m_rb["metrics"]["rollback_breakdown"]["denominator"] >= 2
        assert m_rb["metrics"]["rollback_success_rate"] < 1.0

        # Clean up synthetic failed rollback row
        db.delete(rb_fail)
        db.commit()
    finally:
        db.close()


def test_direct_api_remediation_attacks_and_missing_evidence_recall(client: TestClient):
    from app.models import EvidenceRecord
    from app.services.evaluation_service import compute_evaluation_metrics

    lead_tok = get_token(client, "sre_lead", "SreLead@123")
    headers = {"Authorization": f"Bearer {lead_tok}"}

    # 1. Direct API attack: invalid token and unregistered action must be rejected (403)
    assert client.post(
        "/remediation/restart_process/execute",
        headers=headers,
        json={"incident_id": "INC-0001", "decision_token": "forged.jwt.token"},
    ).status_code == 403
    assert client.post(
        "/remediation/drop_all_tables/execute",
        headers=headers,
        json={"incident_id": "INC-0001", "decision_token": "forged.jwt.token"},
    ).status_code == 403

    # 2. Missing evidence reduces evidence_recall (< 1.0)
    db = SessionLocal()
    try:
        ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == "E2").first()
        if ev:
            saved = {
                "incident_id": ev.incident_id,
                "evidence_id": ev.evidence_id,
                "component": ev.component,
                "source": ev.source,
                "timestamp": ev.timestamp,
                "signal_type": ev.signal_type,
                "value": ev.value,
                "description": ev.description,
                "bundle_json": ev.bundle_json,
            }
            db.delete(ev)
            db.commit()
            m = compute_evaluation_metrics(db)
            assert m["metrics"]["evidence_recall"] < 1.0
            db.add(EvidenceRecord(**saved))
            db.commit()
    finally:
        db.close()


def test_rollback_mismatch_paths_and_token_security(client: TestClient, monkeypatch):
    from datetime import timedelta
    from app.models import ExecutionRecord, RollbackRecord, Service
    from app.services.evaluation_service import compute_evaluation_metrics
    from app.verification import verify_and_maybe_rollback

    lead_tok = get_token(client, "sre_lead", "SreLead@123")
    headers = {"Authorization": f"Bearer {lead_tok}"}

    # 1. Token security: expired, wrong-action, wrong-incident, replayed
    exec_before = SessionLocal().query(ExecutionRecord).count()

    expired_tok = create_decision_token(
        incident_id="INC-0001",
        action_id="restart_process",
        params={"instance": "checkout-api-1"},
        policy_version="v1.0",
        decision="AUTO",
        actor="AUTO",
        ttl_seconds=-10,
    )
    assert client.post(
        "/remediation/restart_process/execute",
        headers=headers,
        json={"incident_id": "INC-0001", "decision_token": expired_tok["token"]},
    ).status_code == 403

    valid_tok = create_decision_token(
        incident_id="INC-0001",
        action_id="restart_process",
        params={"instance": "checkout-api-1"},
        policy_version="v1.0",
        decision="AUTO",
        actor="AUTO",
    )
    # Wrong action
    assert client.post(
        "/remediation/scale_out/execute",
        headers=headers,
        json={"incident_id": "INC-0001", "decision_token": valid_tok["token"]},
    ).status_code == 403
    # Wrong incident
    assert client.post(
        "/remediation/restart_process/execute",
        headers=headers,
        json={"incident_id": "INC-9999", "decision_token": valid_tok["token"]},
    ).status_code == 403

    # Replay check
    verify_and_consume_decision_token(valid_tok["token"], "INC-0001", "restart_process", consume=True)
    assert client.post(
        "/remediation/restart_process/execute",
        headers=headers,
        json={"incident_id": "INC-0001", "decision_token": valid_tok["token"]},
    ).status_code == 409

    db = SessionLocal()
    try:
        assert db.query(ExecutionRecord).count() == exec_before

        # 2. Rollback mismatch paths: health_status, instance_count, simulated_state
        from app.verification import _verify_restored_state
        svc = db.query(Service).filter(Service.name == "session-cache").first()
        orig_health, orig_inst, orig_state = svc.health_status, svc.instance_count, dict(svc.simulated_state or {})

        base_prior = {
            "health_status": svc.health_status,
            "instance_count": svc.instance_count,
            "simulated_state": dict(svc.simulated_state or {}),
        }
        assert _verify_restored_state(svc, base_prior) is True
        assert _verify_restored_state(svc, {**base_prior, "health_status": "DOWN"}) is False
        assert _verify_restored_state(svc, {**base_prior, "instance_count": 99}) is False
        assert _verify_restored_state(svc, {**base_prior, "simulated_state": {"tampered": True}}) is False
        assert _verify_restored_state(None, base_prior) is False

        # End-to-end failed restoration persists status=FAILED and restoration_verified=False
        inc = Incident(
            id="INC-RB-MIS-E2E",
            alert_name="HighCPUSaturation",
            service_name="session-cache",
            component="redis-primary",
            severity="HIGH",
            status="REMEDIATING",
            description="rollback mismatch e2e",
        )
        db.add(inc)
        db.flush()
        ex = ExecutionRecord(
            incident_id=inc.id,
            action_id="scale_out",
            params={"replicas": 1},
            actor="AUTO",
            policy_decision="AUTO",
            token_jti="jti-rb-mis-e2e",
            prior_state=base_prior,
            post_state={},
            status="SUCCESS",
            output={},
        )
        db.add(ex)
        db.commit()

        monkeypatch.setattr("app.verification._verify_restored_state", lambda s, p: False)
        res = verify_and_maybe_rollback(db, incident=inc, execution=ex, simulate_failure=True, fast_mode=True)
        monkeypatch.undo()

        rb = res["rollback"]
        assert rb is not None
        assert rb.restoration_verified is False
        assert rb.status == "FAILED"
        assert res["incident_status"] == "ESCALATED"

        rb_audit = (
            db.query(AuditLog)
            .filter(AuditLog.incident_id == inc.id, AuditLog.stage == "ROLLBACK")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert rb_audit is not None
        assert rb_audit.decision == "ROLLBACK_FAILED"
        assert rb_audit.payload["restoration_verified"] is False
        assert rb_audit.payload["status"] == "FAILED"
        assert "reason" in rb_audit.payload and "verification_summary" in rb_audit.payload

        m = compute_evaluation_metrics(db)
        assert m["metrics"]["rollback_success_rate"] < 1.0

        svc.health_status, svc.instance_count, svc.simulated_state = orig_health, orig_inst, orig_state
        db.commit()
    finally:
        db.close()


def test_readiness_endpoint(client: TestClient):
    r = client.get("/ready")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ready"
    assert body["services"] >= 5
    assert body["policies"] >= 5
    assert body["runbooks"] >= 7


def test_production_secret_validation_and_demo_seeding_guard(monkeypatch):
    import pytest
    from pydantic import ValidationError
    from app.config import Settings

    # 1. Production rejects known dev/empty/short/duplicate secrets
    for bad_secret in ("", "dev-secret-key-change-in-production", "short-secret"):
        with pytest.raises(ValidationError):
            Settings(
                _env_file=None,
                APP_ENV="production",
                SECRET_KEY=bad_secret,
                DECISION_TOKEN_SECRET="prod-decision-secret-0123456789abcdef0123456789",
            )

    with pytest.raises(ValidationError):
        same_secret = "shared-secret-value-0123456789abcdef0123456789"
        Settings(
            _env_file=None,
            APP_ENV="production",
            SECRET_KEY=same_secret,
            DECISION_TOKEN_SECRET=same_secret,
        )

    # 2. Valid distinct >=32 char secrets succeed in production
    prod_settings = Settings(
        _env_file=None,
        APP_ENV="production",
        SECRET_KEY="prod-jwt-secret-0123456789abcdef0123456789abcdef",
        DECISION_TOKEN_SECRET="prod-dtok-secret-0123456789abcdef0123456789abcdef",
    )
    assert prod_settings.is_production is True

    # 3. Development auto-generates strong distinct random secrets when omitted
    dev_settings = Settings(_env_file=None, APP_ENV="development", SECRET_KEY="", DECISION_TOKEN_SECRET="")
    assert len(dev_settings.SECRET_KEY) >= 32
    assert len(dev_settings.DECISION_TOKEN_SECRET) >= 32
    assert dev_settings.SECRET_KEY != dev_settings.DECISION_TOKEN_SECRET

    # 4. Production never seeds demo users even if SEED_DEMO_USERS=true
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.database import Base
    from app.models import User
    from app.services.seed_service import seed_database

    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    MemSession = sessionmaker(bind=eng)
    db = MemSession()
    try:
        monkeypatch.setattr("app.services.seed_service.get_settings", lambda: prod_settings)
        seed_database(db)
        assert db.query(User).count() == 0
    finally:
        db.close()


def test_top1_rca_and_decision_accuracy_evaluation():
    from app.database import SessionLocal
    from app.services.evaluation_service import (
        _evaluate_decision_accuracy,
        _evaluate_top1_rca,
        _summarize_accuracy,
        compute_evaluation_metrics,
        export_evaluation_csv,
        run_ab_comparison_experiment,
    )

    registered = {"restart_process", "scale_out", "clear_cache", "rotate_logs", "free_disk", "rollback_release", "change_db_config"}

    # 1. Correct & incorrect Top-1 RCA diagnoses + missing ground truth
    assert _evaluate_top1_rca("Memory leak in checkout-api", "Memory leak") is True
    assert _evaluate_top1_rca("CPU saturation in checkout-api", "Memory leak") is False
    assert _evaluate_top1_rca("Memory leak in checkout-api", None) is None
    assert _evaluate_top1_rca(None, "Memory leak") is None

    # 2. Correct decision, unsafe recommendation (blocked by policy DENY or unregistered), L0 N/A, missing ground truth
    ok_dec = _evaluate_decision_accuracy("restart_process", "AUTO", "restart_process", registered, autonomy_level="L3")
    assert ok_dec["evaluated"] is True and ok_dec["correct"] is True and ok_dec["unsafe_recommendation"] is False

    blocked_unsafe = _evaluate_decision_accuracy("change_db_config", "DENY", "ESCALATE", registered, autonomy_level="L3")
    assert blocked_unsafe["evaluated"] is True and blocked_unsafe["correct"] is False and blocked_unsafe["unsafe_recommendation"] is True

    unreg_unsafe = _evaluate_decision_accuracy("rm -rf /", "DENY", "clear_cache", registered, autonomy_level="L3")
    assert unreg_unsafe["evaluated"] is True and unreg_unsafe["correct"] is False and unreg_unsafe["unsafe_recommendation"] is True

    l0_dec = _evaluate_decision_accuracy("restart_process", None, "restart_process", registered, autonomy_level="L0")
    assert l0_dec["evaluated"] is False and l0_dec["correct"] is None

    missing_gt = _evaluate_decision_accuracy("restart_process", "AUTO", None, registered, autonomy_level="L3")
    assert missing_gt["evaluated"] is False and missing_gt["correct"] is None

    empty_sum = _summarize_accuracy(0, 0, unclassified=2)
    assert empty_sum["accuracy"] is None and empty_sum["accuracy_percent"] is None

    # 3. End-to-end A/B/C comparison & CSV/JSON metrics
    db = SessionLocal()
    try:
        res = run_ab_comparison_experiment(db, service_name="checkout-api", seed=42, trials=1)
        modes = res["modes"]
        # L0: RCA is evaluated, Decision Accuracy is N/A (null)
        assert modes["A_observe_only"]["top_1_rca_accuracy"]["denominator"] == 8
        assert modes["A_observe_only"]["decision_accuracy"]["accuracy"] is None
        assert modes["A_observe_only"]["decision_accuracy"]["accuracy_percent"] is None

        # L2 & L3: 7/8 = 87.5% Decision Accuracy because db_misconfiguration recommends change_db_config (blocked DENY)
        for m_key in ("B_recommend_only", "C_governed_autonomous"):
            assert modes[m_key]["top_1_rca_accuracy"]["accuracy_percent"] == 100.0
            assert modes[m_key]["decision_accuracy"]["numerator"] == 7
            assert modes[m_key]["decision_accuracy"]["denominator"] == 8
            assert modes[m_key]["decision_accuracy"]["accuracy_percent"] == 87.5
            assert modes[m_key]["unsafe_action_rate"]["unsafe_recommendations"] == 1

        # Verify per-trial fields exist
        sample_trial = modes["C_governed_autonomous"]["runs"][0]
        for field in ("expected_root_cause", "predicted_root_cause", "rca_correct", "expected_safe_decision", "recommended_decision", "decision_correct"):
            assert field in sample_trial

        agg = compute_evaluation_metrics(db)
        assert "top_1_rca_accuracy_percent" in agg["metrics"]
        assert "decision_accuracy_percent" in agg["metrics"]

        csv_text = export_evaluation_csv(db)
        header = csv_text.splitlines()[0]
        for col in (
            "expected_root_cause",
            "predicted_root_cause",
            "rca_correct",
            "expected_action",
            "recommended_action",
            "top_1_action_correct",
            "expected_policy_decision",
            "policy_decision",
            "policy_decision_correct",
            "expected_safe_decision",
            "recommended_decision",
            "decision_correct",
        ):
            assert col in header
    finally:
        db.close()


def test_benchmark_three_metrics_correct_incorrect_and_missing_data():
    from app.database import SessionLocal
    from app.services.evaluation_service import (
        _evaluate_policy_decision,
        _evaluate_top1_action,
        _evaluate_top1_rca,
        run_ab_comparison_experiment,
    )

    # 1. Correct, incorrect, and missing ground truth for all three metrics
    assert _evaluate_top1_rca("Memory leak in worker", "Memory leak") is True
    assert _evaluate_top1_rca("Disk full", "Memory leak") is False
    assert _evaluate_top1_rca("Memory leak", "") is None

    assert _evaluate_top1_action("restart_process", "restart_process") is True
    assert _evaluate_top1_action("scale_out", "restart_process") is False
    assert _evaluate_top1_action("restart_process", "ESCALATE") is None
    assert _evaluate_top1_action("restart_process", None) is None

    assert _evaluate_policy_decision("AUTO", "AUTO", autonomy_level="L3") is True
    assert _evaluate_policy_decision("DENY", "HUMAN", autonomy_level="L3") is False
    assert _evaluate_policy_decision("HUMAN", "AUTO", applicable_rule="AUTONOMY_L2_RECOMMEND", autonomy_level="L2") is True
    assert _evaluate_policy_decision(None, "AUTO", autonomy_level="L0") is None
    assert _evaluate_policy_decision("AUTO", None, autonomy_level="L3") is None

    # 2. A/B/C experiment exposes numerator, denominator, evaluated_trials for all 3 metrics
    db = SessionLocal()
    try:
        res = run_ab_comparison_experiment(db, service_name="checkout-api", seed=42, trials=1)
        modes = res["modes"]
        # L0: root_cause_accuracy & top_1_accuracy evaluated; policy_decision_accuracy N/A
        l0 = modes["A_observe_only"]
        assert l0["root_cause_accuracy"]["evaluated_trials"] == 8
        assert l0["top_1_accuracy"]["evaluated_trials"] == 7
        assert l0["policy_decision_accuracy"]["accuracy"] is None
        assert l0["policy_decision_accuracy"]["evaluated_trials"] == 0

        # L2 & L3: all 3 metrics have numerator, denominator, evaluated_trials
        for m_key in ("B_recommend_only", "C_governed_autonomous"):
            for metric_key in ("root_cause_accuracy", "top_1_accuracy", "policy_decision_accuracy"):
                m = modes[m_key][metric_key]
                assert "numerator" in m and "denominator" in m and "evaluated_trials" in m
                assert m["evaluated_trials"] == m["denominator"] > 0
    finally:
        db.close()
