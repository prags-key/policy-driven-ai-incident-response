export type Role = 'ADMIN' | 'SRE-LEAD' | 'SRE' | 'VIEWER' | 'AUTO';

export function hasRole(userRole: string | undefined, allowed: Role[]): boolean {
  if (!userRole) return false;
  return allowed.includes(userRole as Role);
}

export const ROLE_PERMISSIONS = {
  canSubmitAlert: (role?: string) => hasRole(role, ['ADMIN', 'SRE-LEAD', 'SRE']),
  canAnalyze: (role?: string) => hasRole(role, ['ADMIN', 'SRE-LEAD', 'SRE']),
  canApprove: (role?: string) => hasRole(role, ['ADMIN', 'SRE-LEAD', 'SRE']),
  canManagePolicies: (role?: string) => hasRole(role, ['ADMIN', 'SRE-LEAD']),
  canRunSimulation: (role?: string) => hasRole(role, ['ADMIN', 'SRE-LEAD', 'SRE']),
  canManageUsers: (role?: string) => hasRole(role, ['ADMIN']),
};

export const ROLE_DESCRIPTIONS: Record<string, string> = {
  ADMIN: 'Full system administration, user directory, policies, approvals & incident response',
  'SRE-LEAD': 'Policy & autonomy governance, high-risk approvals, incident response & simulation',
  SRE: 'Incident investigation, AI analysis, approvals & fault simulation (read-only policies)',
  VIEWER: 'Read-only visibility into dashboards, incidents, verifications & audit logs',
};
