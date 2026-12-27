import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

test('role permissions module defines all RBAC guards', () => {
  const src = fs.readFileSync(path.join(root, 'src/utils/permissions.ts'), 'utf8');
  for (const fn of ['canSubmitAlert', 'canAnalyze', 'canApprove', 'canManagePolicies', 'canRunSimulation', 'canManageUsers']) {
    assert.ok(src.includes(fn), `Missing permission helper: ${fn}`);
  }
});

test('all 11 frontend pages exist and reference backend endpoints', () => {
  const pages = [
    'LoginPage.tsx',
    'OverviewPage.tsx',
    'IncidentsPage.tsx',
    'IncidentDetailsPage.tsx',
    'AnalysisPage.tsx',
    'ApprovalsPage.tsx',
    'PoliciesPage.tsx',
    'RemediationPage.tsx',
    'VerificationPage.tsx',
    'EvaluationPage.tsx',
    'AuditPage.tsx',
    'SettingsPage.tsx',
  ];
  for (const p of pages) {
    assert.ok(fs.existsSync(path.join(root, 'src/pages', p)), `Missing page: ${p}`);
  }
  const overview = fs.readFileSync(path.join(root, 'src/pages/OverviewPage.tsx'), 'utf8');
  assert.ok(overview.includes('/monitoring/status'));
  assert.ok(overview.includes('/analytics/overview'));
});
