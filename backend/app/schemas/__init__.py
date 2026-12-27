from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: Dict[str, Any]


class LoginRequest(BaseModel):
    username: str
    password: str


class AlertCreate(BaseModel):
    service: str = Field(..., min_length=1, max_length=64)
    component: str = Field(..., min_length=1, max_length=128)
    alert_type: str = Field(..., min_length=1, max_length=64)
    severity: str = Field(default="HIGH", pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")
    timestamp: Optional[datetime] = None
    description: str = Field(..., min_length=1)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    logs: Optional[List[str]] = None
    metrics: Optional[Dict[str, float]] = None
    auto_run_pipeline: bool = True
    scenario_key: Optional[str] = None


class CandidateActionOutput(BaseModel):
    action: str
    params: Dict[str, Any] = Field(default_factory=dict)
    rationale: str


class LLMDiagnosisOutput(BaseModel):
    incident_id: str
    hypothesis: str = Field(..., min_length=3)
    supporting_evidence: List[str] = Field(default_factory=list)
    confidence: float = Field(..., ge=0.0, le=1.0)
    candidate_actions: List[CandidateActionOutput] = Field(default_factory=list)
    needs_more_evidence: bool = False
    explanation: str = ""

    @field_validator("confidence")
    @classmethod
    def round_confidence(cls, v: float) -> float:
        return round(float(v), 4)


class PolicyWeights(BaseModel):
    w1: float = Field(default=0.4, ge=0.0, le=1.0)
    w2: float = Field(default=0.2, ge=0.0, le=1.0)
    w3: float = Field(default=0.2, ge=0.0, le=1.0)
    w4: float = Field(default=0.2, ge=0.0, le=1.0)


class PolicyThresholds(BaseModel):
    human_approval: float = Field(default=0.45, ge=0.0, le=1.0)
    min_confidence: float = Field(default=0.60, ge=0.0, le=1.0)
    l4_human_approval: float = Field(default=0.55, ge=0.0, le=1.0)


class ActionPolicyRule(BaseModel):
    allowed: bool = True
    base_risk: float = Field(default=0.3, ge=0.0, le=1.0)
    max_blast_radius: int = Field(default=2, ge=0)
    permitted_roles: List[str] = Field(default_factory=lambda: ["AUTO", "SRE", "SRE-LEAD", "ADMIN"])
    permitted_param_overrides: List[str] = Field(default_factory=list)


class ServicePolicySchema(BaseModel):
    service_name: str
    version: str = "v1.0"
    autonomy_level: str = Field(default="L3", pattern="^L[0-4]$")
    service_criticality: float = Field(default=0.5, ge=0.0, le=1.0)
    maintenance_freeze: bool = False
    weights: PolicyWeights = Field(default_factory=PolicyWeights)
    thresholds: PolicyThresholds = Field(default_factory=PolicyThresholds)
    actions: Dict[str, ActionPolicyRule] = Field(default_factory=dict)


class PolicyUpdateRequest(BaseModel):
    policy: ServicePolicySchema
    change_note: str = "Updated via Policy Management"


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(APPROVE|REJECT)$")
    modified_params: Optional[Dict[str, Any]] = None
    comments: str = ""


class ExecuteRemediationRequest(BaseModel):
    incident_id: str
    decision_token: str
    params: Optional[Dict[str, Any]] = None


class AutonomyUpdateRequest(BaseModel):
    autonomy_level: str = Field(..., pattern="^L[0-4]$")
    reason: str = "Updated by SRE Lead"


class EvaluationRunRequest(BaseModel):
    scenario_key: str
    service_name: str = "checkout-api"
    intensity: float = Field(default=1.0, ge=0.2, le=2.0)
    seed: int = 42
    comparison_mode: str = Field(default="policy_driven", pattern="^(manual|rule_based|unguarded_llm|policy_driven)$")
    simulate_verification_failure: bool = False
