import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List
from sqlalchemy.orm import Session

from app.agents.runbook_rag import chunk_text, compute_text_embedding
from app.audit import append_audit_record
from app.config import get_settings
from app.integrations.metrics_exporter import set_service_health_metric
from app.models import (
    Incident,
    IncidentHistory,
    Policy,
    PolicyVersion,
    RemediationAction,
    Runbook,
    Service,
    ServiceMetric,
    User,
)
from app.security import hash_password


RUNBOOKS_DIR = Path(__file__).resolve().parents[2] / "runbooks"
POLICIES_DIR = Path(__file__).resolve().parents[2] / "policies"


# Local development / demo-only accounts. Never seeded when APP_ENV=production.
DEMO_SEED_USERS = [
    ("admin", "admin@aiops.local", "System Administrator", "Admin@123", "ADMIN"),
    ("sre_lead", "sre.lead@aiops.local", "Elena Vance (SRE Lead)", "SreLead@123", "SRE-LEAD"),
    ("sre_eng", "sre.eng@aiops.local", "Marcus Chen (SRE)", "SreEng@123", "SRE"),
    ("viewer", "viewer@aiops.local", "Audit Viewer", "Viewer@123", "VIEWER"),
    ("auto_bot", "auto@aiops.local", "Autonomous Remediation Identity", "AutoBot@123", "AUTO"),
]
SEED_USERS = DEMO_SEED_USERS

SEED_SERVICES = [
    {
        "name": "checkout-api",
        "display_name": "Checkout API",
        "description": "Core e-commerce checkout microservice handling cart finalization.",
        "criticality": 0.45,
        "instance_count": 4,
        "autonomy_level": "L3",
        "health_status": "HEALTHY",
        "dependencies": ["payment-gateway", "inventory-db", "session-cache"],
        "components": ["checkout-worker", "http-ingress", "order-validator"],
        "simulated_state": {"active_version": "v2.13.4", "process_status": "RUNNING", "db_max_pool_size": 30},
    },
    {
        "name": "payment-gateway",
        "display_name": "Payment Gateway",
        "description": "High-criticality payment processing and tokenization service.",
        "criticality": 0.85,
        "instance_count": 3,
        "autonomy_level": "L3",
        "health_status": "HEALTHY",
        "dependencies": ["inventory-db"],
        "components": ["payment-processor", "fraud-check"],
        "simulated_state": {"active_version": "v4.1.0", "process_status": "RUNNING"},
    },
    {
        "name": "auth-service",
        "display_name": "Authentication Service",
        "description": "OAuth2/JWT identity provider and session manager.",
        "criticality": 0.70,
        "instance_count": 3,
        "autonomy_level": "L3",
        "health_status": "HEALTHY",
        "dependencies": ["session-cache", "inventory-db"],
        "components": ["token-issuer", "rbac-evaluator"],
        "simulated_state": {"active_version": "v3.0.2", "process_status": "RUNNING"},
    },
    {
        "name": "session-cache",
        "display_name": "Session Cache (Redis)",
        "description": "Distributed in-memory session and rate-limit store.",
        "criticality": 0.35,
        "instance_count": 3,
        "autonomy_level": "L4",
        "health_status": "HEALTHY",
        "dependencies": [],
        "components": ["redis-primary", "redis-replica"],
        "simulated_state": {"active_version": "v7.2.1", "process_status": "RUNNING"},
    },
    {
        "name": "inventory-db",
        "display_name": "Inventory Database",
        "description": "Primary PostgreSQL inventory & order ledger.",
        "criticality": 0.90,
        "instance_count": 2,
        "autonomy_level": "L2",
        "health_status": "HEALTHY",
        "dependencies": [],
        "components": ["postgres-primary", "pgbouncer-pool"],
        "simulated_state": {"active_version": "pg-16.2", "process_status": "RUNNING", "db_max_pool_size": 20},
    },
]

SEED_ACTIONS = [
    {
        "id": "restart_process",
        "description": "Gracefully or forcefully restart a single service worker process.",
        "parameter_schema": {
            "type": "object",
            "required": ["instance"],
            "properties": {
                "instance": {"type": "string"},
                "graceful": {"type": "boolean"},
            },
        },
        "required_role": "AUTO",
        "base_risk": 0.22,
        "max_blast_radius": 2,
        "recovery_metrics": ["memory_percent", "error_rate", "availability"],
        "verification_config": {
            "warmup_seconds": 5,
            "window_seconds": 15,
            "sampling_interval_seconds": 3,
            "targets": {"memory_percent_max": 80.0, "error_rate_max": 0.03, "availability_min": 0.99},
        },
        "inverse_action": "restore_process_state",
    },
    {
        "id": "scale_out",
        "description": "Add horizontal replicas to absorb CPU or traffic saturation.",
        "parameter_schema": {
            "type": "object",
            "required": ["replicas"],
            "properties": {"replicas": {"type": "integer", "minimum": 1, "maximum": 3}},
        },
        "required_role": "AUTO",
        "base_risk": 0.25,
        "max_blast_radius": 2,
        "recovery_metrics": ["cpu_percent", "p95_latency_ms"],
        "verification_config": {
            "warmup_seconds": 5,
            "window_seconds": 15,
            "sampling_interval_seconds": 3,
            "targets": {"cpu_percent_max": 80.0, "p95_latency_ms_max": 350.0},
        },
        "inverse_action": "scale_in",
    },
    {
        "id": "clear_cache",
        "description": "Flush local or session cache entries to resolve stale state.",
        "parameter_schema": {
            "type": "object",
            "required": ["scope"],
            "properties": {"scope": {"type": "string"}},
        },
        "required_role": "AUTO",
        "base_risk": 0.18,
        "max_blast_radius": 1,
        "recovery_metrics": ["error_rate", "p95_latency_ms"],
        "verification_config": {
            "warmup_seconds": 3,
            "window_seconds": 12,
            "sampling_interval_seconds": 3,
            "targets": {"error_rate_max": 0.02, "p95_latency_ms_max": 300.0},
        },
        "inverse_action": "warm_cache_snapshot",
    },
    {
        "id": "rotate_logs",
        "description": "Rotate and compress application log files to reclaim disk capacity.",
        "parameter_schema": {
            "type": "object",
            "required": ["retention_days"],
            "properties": {"retention_days": {"type": "integer", "minimum": 1, "maximum": 30}},
        },
        "required_role": "AUTO",
        "base_risk": 0.15,
        "max_blast_radius": 2,
        "recovery_metrics": ["disk_percent", "error_rate"],
        "verification_config": {
            "warmup_seconds": 3,
            "window_seconds": 12,
            "sampling_interval_seconds": 3,
            "targets": {"disk_percent_max": 85.0, "error_rate_max": 0.02},
        },
        "inverse_action": "restore_log_archive",
    },
    {
        "id": "free_disk",
        "description": "Clean approved temporary directories (/tmp) to resolve disk exhaustion.",
        "parameter_schema": {
            "type": "object",
            "required": ["target"],
            "properties": {"target": {"type": "string"}},
        },
        "required_role": "AUTO",
        "base_risk": 0.25,
        "max_blast_radius": 1,
        "recovery_metrics": ["disk_percent"],
        "verification_config": {
            "warmup_seconds": 3,
            "window_seconds": 12,
            "sampling_interval_seconds": 3,
            "targets": {"disk_percent_max": 85.0},
        },
        "inverse_action": "restore_temp_snapshot",
    },
    {
        "id": "rollback_release",
        "description": "Roll back deployment to the previous stable release version.",
        "parameter_schema": {
            "type": "object",
            "required": ["target_version"],
            "properties": {"target_version": {"type": "string"}},
        },
        "required_role": "SRE",
        "base_risk": 0.65,
        "max_blast_radius": 8,
        "recovery_metrics": ["error_rate", "availability", "p95_latency_ms"],
        "verification_config": {
            "warmup_seconds": 5,
            "window_seconds": 15,
            "sampling_interval_seconds": 3,
            "targets": {"error_rate_max": 0.02, "availability_min": 0.995},
        },
        "inverse_action": "redeploy_version",
    },
    {
        "id": "change_db_config",
        "description": "Modify database connection pool or runtime configuration parameters.",
        "parameter_schema": {
            "type": "object",
            "required": ["max_pool_size"],
            "properties": {"max_pool_size": {"type": "integer", "minimum": 10, "maximum": 200}},
        },
        "required_role": "SRE-LEAD",
        "base_risk": 0.72,
        "max_blast_radius": 4,
        "recovery_metrics": ["error_rate", "p95_latency_ms", "availability"],
        "verification_config": {
            "warmup_seconds": 5,
            "window_seconds": 15,
            "sampling_interval_seconds": 3,
            "targets": {"error_rate_max": 0.02, "p95_latency_ms_max": 300.0},
        },
        "inverse_action": "revert_db_config",
    },
]

SEED_RUNBOOKS = [
    {
        "slug": "memory-leak-oom",
        "title": "Memory Leak & OOMKilled Recovery Runbook",
        "category": "memory",
        "recommended_actions": ["restart_process"],
        "content": (
            "Symptoms: Monotonic heap growth above 85%, GC pause spikes, OutOfMemoryError, and exit code 137 (OOMKilled).\n\n"
            "Diagnosis: Confirm memory trend and repeated worker restarts in the correlation window.\n\n"
            "Remediation: Execute restart_process with graceful=true on the affected instance to reclaim leaked memory. "
            "Verify memory stays below 80% and error rate drops below 3%."
        ),
    },
    {
        "slug": "cpu-saturation",
        "title": "CPU Saturation & Latency Spike Runbook",
        "category": "cpu",
        "recommended_actions": ["scale_out"],
        "content": (
            "Symptoms: Sustained CPU utilization above 90%, thread pool queue saturation, and p95 latency > 500ms.\n\n"
            "Diagnosis: Check CPU trend and request concurrency across replicas.\n\n"
            "Remediation: Trigger scale_out with replicas=1 within policy blast-radius limits to distribute load."
        ),
    },
    {
        "slug": "disk-exhaustion",
        "title": "Disk Exhaustion & Log Write Failure Runbook",
        "category": "disk",
        "recommended_actions": ["rotate_logs", "free_disk"],
        "content": (
            "Symptoms: Disk usage > 90%, IOException 'No space left on device', failed audit or log flushes.\n\n"
            "Remediation: Run rotate_logs (retention_days=3) first; if still above threshold, run free_disk on /tmp."
        ),
    },
    {
        "slug": "process-crash",
        "title": "Crashed Process & Health Check Failure Runbook",
        "category": "availability",
        "recommended_actions": ["restart_process"],
        "content": (
            "Symptoms: SIGSEGV exit code 139, Connection refused on liveness probe, failed health checks.\n\n"
            "Remediation: Restart the crashed worker process via restart_process and monitor availability >= 99%."
        ),
    },
    {
        "slug": "faulty-release",
        "title": "Faulty Release & Post-Deployment Regression Runbook",
        "category": "deployment",
        "recommended_actions": ["rollback_release"],
        "content": (
            "Symptoms: Sudden 5xx error spike and degraded canary health checks immediately following a new release.\n\n"
            "Remediation: Execute rollback_release to previous-stable. Requires human SRE approval due to high blast radius."
        ),
    },
    {
        "slug": "dependency-slowdown",
        "title": "Upstream Dependency Slowdown & Circuit Breaker Runbook",
        "category": "dependency",
        "recommended_actions": [],
        "content": (
            "Symptoms: Upstream timeouts, circuit breaker OPEN, downstream read timeouts.\n\n"
            "Remediation: Do NOT perform destructive local restarts. Escalate to the upstream dependency owner."
        ),
    },
    {
        "slug": "database-misconfiguration",
        "title": "Database Connection Pool Exhaustion Runbook",
        "category": "database",
        "recommended_actions": ["change_db_config"],
        "content": (
            "Symptoms: ConnectionPoolExhausted, remaining connection slots reserved, elevated query wait time.\n\n"
            "Remediation: Increase max_pool_size via change_db_config with SRE-LEAD approval."
        ),
    },
]


def _default_policy_for_service(svc: Dict) -> Dict:
    return {
        "service_name": svc["name"],
        "version": "v1.0",
        "autonomy_level": svc["autonomy_level"],
        "service_criticality": svc["criticality"],
        "maintenance_freeze": False,
        "weights": {"w1": 0.4, "w2": 0.2, "w3": 0.2, "w4": 0.2},
        "thresholds": {"human_approval": 0.45, "min_confidence": 0.60, "l4_human_approval": 0.55},
        "actions": {
            "restart_process": {
                "allowed": True,
                "base_risk": 0.22,
                "max_blast_radius": 2,
                "permitted_roles": ["AUTO", "SRE", "SRE-LEAD", "ADMIN"],
                "permitted_param_overrides": ["graceful"],
            },
            "scale_out": {
                "allowed": True,
                "base_risk": 0.25,
                "max_blast_radius": 2,
                "permitted_roles": ["AUTO", "SRE", "SRE-LEAD", "ADMIN"],
                "permitted_param_overrides": ["replicas"],
            },
            "clear_cache": {
                "allowed": True,
                "base_risk": 0.18,
                "max_blast_radius": 1,
                "permitted_roles": ["AUTO", "SRE", "SRE-LEAD", "ADMIN"],
                "permitted_param_overrides": ["scope"],
            },
            "rotate_logs": {
                "allowed": True,
                "base_risk": 0.15,
                "max_blast_radius": 2,
                "permitted_roles": ["AUTO", "SRE", "SRE-LEAD", "ADMIN"],
                "permitted_param_overrides": ["retention_days"],
            },
            "free_disk": {
                "allowed": True,
                "base_risk": 0.25,
                "max_blast_radius": 1,
                "permitted_roles": ["AUTO", "SRE", "SRE-LEAD", "ADMIN"],
                "permitted_param_overrides": ["target"],
            },
            "rollback_release": {
                "allowed": True,
                "base_risk": 0.65,
                "max_blast_radius": 8,
                "permitted_roles": ["AUTO", "SRE", "SRE-LEAD", "ADMIN"],
                "permitted_param_overrides": ["target_version"],
            },
            "change_db_config": {
                "allowed": True,
                "base_risk": 0.72,
                "max_blast_radius": 4,
                "permitted_roles": ["SRE-LEAD", "ADMIN"],
                "permitted_param_overrides": ["max_pool_size"],
            },
        },
    }


def seed_database(db: Session) -> None:
    settings = get_settings()

    # 1. Users: demo accounts are strictly restricted to non-production environments
    if not settings.is_production and settings.SEED_DEMO_USERS:
        for username, email, full_name, pwd, role in DEMO_SEED_USERS:
            if not db.query(User).filter(User.username == username).first():
                db.add(
                    User(
                        username=username,
                        email=email,
                        full_name=full_name,
                        hashed_password=hash_password(pwd),
                        role=role,
                        is_active=True,
                    )
                )
    elif settings.is_production:
        bootstrap_pw = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "").strip()
        bootstrap_user = os.getenv("BOOTSTRAP_ADMIN_USERNAME", "admin").strip() or "admin"
        demo_passwords = {u[3] for u in DEMO_SEED_USERS}
        if bootstrap_pw and bootstrap_pw not in demo_passwords and len(bootstrap_pw) >= 12:
            if not db.query(User).filter(User.username == bootstrap_user).first():
                db.add(
                    User(
                        username=bootstrap_user,
                        email=os.getenv("BOOTSTRAP_ADMIN_EMAIL", "admin@localhost"),
                        full_name="Initial Production Administrator",
                        hashed_password=hash_password(bootstrap_pw),
                        role="ADMIN",
                        is_active=True,
                    )
                )

    # 2. Services & Policies
    POLICIES_DIR.mkdir(parents=True, exist_ok=True)
    for svc_data in SEED_SERVICES:
        svc = db.query(Service).filter(Service.name == svc_data["name"]).first()
        if not svc:
            svc = Service(**svc_data)
            db.add(svc)
            db.flush()
        set_service_health_metric(svc.name, svc.health_status)

        if not db.query(Policy).filter(Policy.service_name == svc_data["name"]).first():
            pol_dict = _default_policy_for_service(svc_data)
            db.add(
                Policy(
                    service_name=svc_data["name"],
                    active_version="v1.0",
                    policy_json=pol_dict,
                    updated_by="system",
                )
            )
            db.add(
                PolicyVersion(
                    service_name=svc_data["name"],
                    version="v1.0",
                    policy_json=pol_dict,
                    created_by="system",
                    change_note="Initial seeded policy",
                )
            )
            (POLICIES_DIR / f"{svc_data['name']}.json").write_text(json.dumps(pol_dict, indent=2), encoding="utf-8")

    # 3. Remediation Actions
    for act in SEED_ACTIONS:
        if not db.query(RemediationAction).filter(RemediationAction.id == act["id"]).first():
            db.add(RemediationAction(**act))

    # 4. Runbooks
    RUNBOOKS_DIR.mkdir(parents=True, exist_ok=True)
    for rb in SEED_RUNBOOKS:
        if not db.query(Runbook).filter(Runbook.slug == rb["slug"]).first():
            chunks = chunk_text(rb["content"])
            emb = compute_text_embedding(f"{rb['title']} {rb['category']} {rb['content']}")
            db.add(
                Runbook(
                    slug=rb["slug"],
                    title=rb["title"],
                    category=rb["category"],
                    content=rb["content"],
                    chunks_json=chunks,
                    embedding_json=emb,
                    recommended_actions=rb["recommended_actions"],
                )
            )
            (RUNBOOKS_DIR / f"{rb['slug']}.md").write_text(f"# {rb['title']}\n\n{rb['content']}\n", encoding="utf-8")

    # 5. Initial Service Metrics & Incident History
    if db.query(ServiceMetric).count() == 0:
        now = datetime.now(timezone.utc)
        for svc_data in SEED_SERVICES:
            for i in range(6):
                db.add(
                    ServiceMetric(
                        service_name=svc_data["name"],
                        timestamp=now - timedelta(minutes=(5 - i) * 3),
                        cpu_percent=34.0 + i * 2.0,
                        memory_percent=48.0 + i * 1.5,
                        disk_percent=42.0 + i * 0.5,
                        network_mbps=90.0 + i * 4.0,
                        p95_latency_ms=115.0 + i * 5.0,
                        error_rate=0.004,
                        availability=0.9995,
                    )
                )

    if db.query(IncidentHistory).count() == 0:
        db.add_all(
            [
                IncidentHistory(
                    incident_id="INC-HIST-001",
                    service_name="checkout-api",
                    component="checkout-worker",
                    alert_type="HighMemoryUsage",
                    root_cause="Memory leak in checkout-api worker cache buffer",
                    resolution_action="restart_process",
                    outcome="RESOLVED",
                    mttr_seconds=42.0,
                    summary="Graceful worker restart reclaimed heap memory; verified over 10m window.",
                ),
                IncidentHistory(
                    incident_id="INC-HIST-002",
                    service_name="payment-gateway",
                    component="payment-processor",
                    alert_type="HighCPUSaturation",
                    root_cause="Traffic burst causing CPU saturation > 92%",
                    resolution_action="scale_out",
                    outcome="RESOLVED",
                    mttr_seconds=55.0,
                    summary="Added 1 replica; p95 latency returned to 130ms.",
                ),
            ]
        )

    db.commit()

    # 6. Seed one initial demo incident through the real pipeline if no incidents exist
    if db.query(Incident).count() == 0:
        from app.services.orchestrator import run_incident_pipeline

        demo_inc = Incident(
            id="INC-0001",
            alert_name="HighMemoryUsage",
            service_name="checkout-api",
            component="checkout-worker",
            severity="HIGH",
            status="NEW",
            description="Memory consumption climbed to 94% with repeated OOMKilled restarts on checkout-worker.",
            assigned_engineer="sre_eng",
        )
        db.add(demo_inc)
        db.commit()
        append_audit_record(
            db,
            stage="EVIDENCE",
            actor="seed-initializer",
            incident_id=demo_inc.id,
            payload={"event": "Seeded initial demonstration incident"},
        )
        run_incident_pipeline(db, incident=demo_inc, scenario_key="memory_leak")
