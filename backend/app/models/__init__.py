from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=False)
    full_name = Column(String(128), nullable=False)
    hashed_password = Column(String(256), nullable=False)
    role = Column(String(32), nullable=False, default="VIEWER")  # ADMIN, SRE-LEAD, SRE, VIEWER, AUTO
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Service(Base):
    __tablename__ = "services"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(64), unique=True, nullable=False, index=True)
    display_name = Column(String(128), nullable=False)
    description = Column(Text, default="")
    criticality = Column(Float, default=0.5, nullable=False)  # kappa(svc) in [0, 1]
    instance_count = Column(Integer, default=3, nullable=False)  # n(svc)
    autonomy_level = Column(String(8), default="L3", nullable=False)  # L0, L1, L2, L3, L4
    health_status = Column(String(32), default="HEALTHY", nullable=False)  # HEALTHY, DEGRADED, DOWN
    dependencies = Column(JSON, default=list, nullable=False)  # list of service names in dependency graph G
    components = Column(JSON, default=list, nullable=False)
    simulated_state = Column(JSON, default=dict, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(String(32), primary_key=True, index=True)  # e.g. INC-0001
    alert_name = Column(String(128), nullable=False)
    service_name = Column(String(64), ForeignKey("services.name"), nullable=False, index=True)
    component = Column(String(128), nullable=False)
    severity = Column(String(16), nullable=False, default="HIGH", index=True)  # CRITICAL, HIGH, MEDIUM, LOW
    status = Column(String(32), nullable=False, default="NEW", index=True)
    # NEW, INVESTIGATING, DIAGNOSED, PENDING_APPROVAL, REMEDIATING, VERIFYING, RESOLVED, ROLLED_BACK, ESCALATED
    description = Column(Text, nullable=False, default="")
    root_cause = Column(Text, nullable=True)
    ai_confidence = Column(Float, nullable=True)
    assigned_engineer = Column(String(64), nullable=True)
    auto_remediation_attempts = Column(Integer, default=0, nullable=False)
    detected_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    mttr_seconds = Column(Float, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    alerts = relationship("Alert", back_populates="incident", cascade="all, delete-orphan")
    evidence_records = relationship("EvidenceRecord", back_populates="incident", cascade="all, delete-orphan")
    analysis_results = relationship("AnalysisResult", back_populates="incident", cascade="all, delete-orphan")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_uid = Column(String(64), unique=True, nullable=False, index=True)
    incident_id = Column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    service = Column(String(64), nullable=False, index=True)
    component = Column(String(128), nullable=False)
    alert_type = Column(String(64), nullable=False)
    severity = Column(String(16), nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False)
    description = Column(Text, nullable=False)
    metadata_json = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="alerts")


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    evidence_id = Column(String(32), nullable=False)  # E1, E2, ...
    component = Column(String(128), nullable=False)
    source = Column(String(64), nullable=False)  # logs, metrics, health_check, incident_history
    timestamp = Column(DateTime(timezone=True), nullable=False)
    signal_type = Column(String(64), nullable=False)
    value = Column(JSON, nullable=False)
    description = Column(Text, nullable=False)
    bundle_json = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="evidence_records")


class Runbook(Base):
    __tablename__ = "runbooks"

    id = Column(Integer, primary_key=True, index=True)
    slug = Column(String(64), unique=True, nullable=False, index=True)
    title = Column(String(200), nullable=False)
    category = Column(String(64), nullable=False)
    content = Column(Text, nullable=False)
    chunks_json = Column(JSON, default=list, nullable=False)
    embedding_json = Column(JSON, default=list, nullable=False)
    recommended_actions = Column(JSON, default=list, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class AnalysisResult(Base):
    __tablename__ = "analysis_results"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    provider = Column(String(32), nullable=False)
    model = Column(String(64), nullable=False)
    hypothesis = Column(Text, nullable=False)
    supporting_evidence = Column(JSON, default=list, nullable=False)
    confidence = Column(Float, nullable=False)
    explanation = Column(Text, default="", nullable=False)
    needs_more_evidence = Column(Boolean, default=False, nullable=False)
    groundedness_passed = Column(Boolean, default=True, nullable=False)
    validation_errors = Column(JSON, default=list, nullable=False)
    retrieved_runbooks = Column(JSON, default=list, nullable=False)
    raw_response = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="analysis_results")
    candidate_actions = relationship("CandidateAction", back_populates="analysis", cascade="all, delete-orphan")


class CandidateAction(Base):
    __tablename__ = "candidate_actions"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(Integer, ForeignKey("analysis_results.id"), nullable=False, index=True)
    incident_id = Column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    action_id = Column(String(64), nullable=False)
    params = Column(JSON, default=dict, nullable=False)
    rationale = Column(Text, nullable=False)
    priority = Column(Integer, default=1, nullable=False)
    policy_decision = Column(String(16), nullable=True)  # AUTO, HUMAN, DENY
    risk_score = Column(Float, nullable=True)
    blast_radius = Column(Integer, nullable=True)
    applicable_rule = Column(String(128), nullable=True)
    policy_reason = Column(Text, nullable=True)
    policy_version = Column(String(32), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    analysis = relationship("AnalysisResult", back_populates="candidate_actions")


class Policy(Base):
    __tablename__ = "policies"

    id = Column(Integer, primary_key=True, index=True)
    service_name = Column(String(64), ForeignKey("services.name"), unique=True, nullable=False, index=True)
    active_version = Column(String(32), nullable=False, default="v1.0")
    policy_json = Column(JSON, nullable=False)
    updated_by = Column(String(64), nullable=False, default="system")
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class PolicyVersion(Base):
    __tablename__ = "policy_versions"

    id = Column(Integer, primary_key=True, index=True)
    service_name = Column(String(64), ForeignKey("services.name"), nullable=False, index=True)
    version = Column(String(32), nullable=False)
    policy_json = Column(JSON, nullable=False)
    created_by = Column(String(64), nullable=False)
    change_note = Column(Text, default="", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("service_name", "version", name="uq_policy_service_version"),)


class Approval(Base):
    __tablename__ = "approvals"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    candidate_action_id = Column(Integer, ForeignKey("candidate_actions.id"), nullable=False)
    action_id = Column(String(64), nullable=False)
    original_params = Column(JSON, default=dict, nullable=False)
    modified_params = Column(JSON, nullable=True)
    status = Column(String(32), default="PENDING", nullable=False, index=True)
    # PENDING, APPROVED, REJECTED, EXPIRED
    risk_score = Column(Float, nullable=False)
    confidence = Column(Float, nullable=False)
    blast_radius = Column(Integer, nullable=False)
    policy_version = Column(String(32), nullable=False)
    approver = Column(String(64), nullable=True)
    comments = Column(Text, nullable=True)
    decision_token_jti = Column(String(64), nullable=True, unique=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class RemediationAction(Base):
    __tablename__ = "remediation_actions"

    id = Column(String(64), primary_key=True)  # e.g. restart_process
    description = Column(Text, nullable=False)
    parameter_schema = Column(JSON, nullable=False)
    required_role = Column(String(32), nullable=False)
    base_risk = Column(Float, nullable=False)
    max_blast_radius = Column(Integer, nullable=False)
    recovery_metrics = Column(JSON, default=list, nullable=False)
    verification_config = Column(JSON, default=dict, nullable=False)
    inverse_action = Column(String(64), nullable=False)
    is_enabled = Column(Boolean, default=True, nullable=False)


class ExecutionRecord(Base):
    __tablename__ = "execution_records"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    action_id = Column(String(64), ForeignKey("remediation_actions.id"), nullable=False)
    params = Column(JSON, default=dict, nullable=False)
    actor = Column(String(64), nullable=False)
    policy_decision = Column(String(16), nullable=False)
    token_jti = Column(String(64), unique=True, nullable=False)
    prior_state = Column(JSON, default=dict, nullable=False)
    post_state = Column(JSON, default=dict, nullable=False)
    status = Column(String(32), nullable=False)  # SUCCESS, FAILED, REJECTED
    output = Column(JSON, default=dict, nullable=False)
    executed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class VerificationRecord(Base):
    __tablename__ = "verification_records"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    execution_id = Column(Integer, ForeignKey("execution_records.id"), nullable=False)
    action_id = Column(String(64), nullable=False)
    warmup_seconds = Column(Integer, nullable=False)
    window_seconds = Column(Integer, nullable=False)
    sampling_interval_seconds = Column(Integer, nullable=False)
    expected_metrics = Column(JSON, default=dict, nullable=False)
    samples = Column(JSON, default=list, nullable=False)
    passed = Column(Boolean, nullable=False)
    summary = Column(Text, nullable=False)
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class RollbackRecord(Base):
    __tablename__ = "rollback_records"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(32), ForeignKey("incidents.id"), nullable=False, index=True)
    execution_id = Column(Integer, ForeignKey("execution_records.id"), nullable=False)
    verification_id = Column(Integer, ForeignKey("verification_records.id"), nullable=True)
    inverse_action = Column(String(64), nullable=False)
    restored_state = Column(JSON, default=dict, nullable=False)
    restoration_verified = Column(Boolean, default=True, nullable=False)
    status = Column(String(32), nullable=False)  # SUCCESS, FAILED
    reason = Column(Text, nullable=False)
    rolled_back_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    record_id = Column(String(64), unique=True, nullable=False, index=True)
    incident_id = Column(String(32), nullable=True, index=True)
    stage = Column(String(32), nullable=False, index=True)
    # EVIDENCE, ANALYSIS, POLICY, APPROVAL, EXECUTION, VERIFICATION, ROLLBACK, ESCALATION, POLICY_ADMIN, AUTONOMY_CHANGE
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    actor = Column(String(64), nullable=False, index=True)
    payload = Column(JSON, default=dict, nullable=False)
    decision = Column(String(32), nullable=True)
    rule = Column(String(128), nullable=True)
    risk = Column(Float, nullable=True)
    blast_radius = Column(Integer, nullable=True)
    prior_state = Column(JSON, nullable=True)
    verification = Column(JSON, nullable=True)
    prev_hash = Column(String(64), nullable=False)
    hash = Column(String(64), nullable=False, unique=True)


class ServiceMetric(Base):
    __tablename__ = "service_metrics"

    id = Column(Integer, primary_key=True, index=True)
    service_name = Column(String(64), ForeignKey("services.name"), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    cpu_percent = Column(Float, nullable=False)
    memory_percent = Column(Float, nullable=False)
    disk_percent = Column(Float, nullable=False)
    network_mbps = Column(Float, nullable=False)
    p95_latency_ms = Column(Float, nullable=False)
    error_rate = Column(Float, nullable=False)
    availability = Column(Float, nullable=False)


class IncidentHistory(Base):
    __tablename__ = "incident_history"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(32), nullable=False, index=True)
    service_name = Column(String(64), nullable=False, index=True)
    component = Column(String(128), nullable=False)
    alert_type = Column(String(64), nullable=False)
    root_cause = Column(Text, nullable=False)
    resolution_action = Column(String(64), nullable=False)
    outcome = Column(String(32), nullable=False)
    mttr_seconds = Column(Float, nullable=False)
    summary = Column(Text, nullable=False)
    recorded_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExperimentRun(Base):
    __tablename__ = "experiment_runs"

    id = Column(String(64), primary_key=True, index=True)  # e.g. EXP-XXXXXXXX
    service_name = Column(String(64), nullable=False, index=True)
    seed = Column(Integer, nullable=False)
    trials_per_scenario = Column(Integer, nullable=False, default=1)
    monitoring_mode = Column(String(32), nullable=False)
    llm_provider = Column(String(32), nullable=False)
    llm_model = Column(String(64), nullable=False)
    summary_json = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExperimentTrial(Base):
    __tablename__ = "experiment_trials"

    id = Column(String(64), primary_key=True, index=True)  # e.g. TRL-XXXXXXXX
    experiment_id = Column(String(64), ForeignKey("experiment_runs.id"), nullable=False, index=True)
    trial_number = Column(Integer, nullable=False)
    scenario_id = Column(String(64), nullable=False, index=True)
    autonomy_mode = Column(String(8), nullable=False, index=True)  # L0, L2, L3
    incident_id = Column(String(32), nullable=False)
    initial_state = Column(JSON, default=dict, nullable=False)
    seed = Column(Integer, nullable=False)
    start_timestamp = Column(DateTime(timezone=True), nullable=False)
    detection_timestamp = Column(DateTime(timezone=True), nullable=True)
    diagnosis_timestamp = Column(DateTime(timezone=True), nullable=True)
    policy_decision = Column(String(16), nullable=True)
    risk_score = Column(Float, nullable=True)
    human_intervention = Column(Boolean, default=False, nullable=False)
    execution_timestamp = Column(DateTime(timezone=True), nullable=True)
    verification_outcome = Column(String(32), nullable=True)
    rollback_outcome = Column(String(32), nullable=True)
    final_state = Column(String(32), nullable=False)
    evidence_completeness = Column(String(32), nullable=False)
    monitoring_source = Column(String(32), nullable=False)
    llm_provider = Column(String(32), nullable=False)
    llm_model = Column(String(64), nullable=False)
    mttr_seconds = Column(Float, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
