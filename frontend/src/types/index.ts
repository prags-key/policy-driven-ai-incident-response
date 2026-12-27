export interface User {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: 'ADMIN' | 'SRE-LEAD' | 'SRE' | 'VIEWER' | 'AUTO';
}

export interface Incident {
  id: string;
  alert_name: string;
  service_name: string;
  component: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status:
    | 'NEW'
    | 'INVESTIGATING'
    | 'DIAGNOSED'
    | 'PENDING_APPROVAL'
    | 'REMEDIATING'
    | 'VERIFYING'
    | 'RESOLVED'
    | 'ROLLED_BACK'
    | 'ESCALATED';
  description: string;
  root_cause: string | null;
  ai_confidence: number | null;
  assigned_engineer: string | null;
  detected_at: string;
  resolved_at: string | null;
  mttr_seconds: number | null;
}

export interface ServiceInfo {
  name: string;
  display_name: string;
  description: string;
  criticality: number;
  instance_count: number;
  autonomy_level: 'L0' | 'L1' | 'L2' | 'L3' | 'L4';
  health_status: 'HEALTHY' | 'DEGRADED' | 'DOWN';
  dependencies: string[];
  components: string[];
}

export interface PendingApproval {
  id: number;
  incident_id: string;
  service_name: string;
  alert_name: string;
  root_cause: string;
  supporting_evidence: string[];
  action_id: string;
  original_params: Record<string, unknown>;
  risk_score: number;
  confidence: number;
  blast_radius: number;
  policy_version: string;
  rollback_plan: string;
  expires_at: string;
  created_at: string;
}

export interface AuditRecord {
  record_id: string;
  incident_id: string | null;
  stage: string;
  timestamp: string;
  actor: string;
  payload: Record<string, unknown>;
  decision: string | null;
  rule: string | null;
  risk: number | null;
  blast_radius: number | null;
  prior_state: Record<string, unknown> | null;
  verification: Record<string, unknown> | null;
  prev_hash: string;
  hash: string;
}
