import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../services/api';
import { useAuth } from '../contexts/AuthContext';
import { ROLE_DESCRIPTIONS, ROLE_PERMISSIONS } from '../utils/permissions';

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const isAdmin = ROLE_PERMISSIONS.canManageUsers(user?.role);

  const { data: settings } = useQuery({
    queryKey: ['settings'],
    queryFn: async () => (await api.get('/settings')).data,
  });

  const { data: health } = useQuery({
    queryKey: ['health'],
    queryFn: async () => (await api.get('/health')).data,
  });

  const { data: users } = useQuery({
    queryKey: ['admin-users'],
    enabled: isAdmin,
    queryFn: async () => (await api.get('/users')).data,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">System Settings & Role Allocation</h1>
        <p className="text-sm text-slate-400">Non-secret runtime configuration, RBAC capabilities & database health</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-cyan-400">Application & Database Health</h2>
          <div className="space-y-2 text-sm">
            <div className="flex justify-between"><span className="text-slate-400">API Status</span><span className="text-emerald-400 font-semibold">{health?.status || 'checking...'}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Database</span><span className="text-emerald-400 font-semibold">{health?.database || 'checking...'}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Monitored Services</span><span className="font-mono text-white">{health?.monitored_services ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Signed-in Role</span><span className="font-mono text-cyan-300">{settings?.current_user_role}</span></div>
          </div>
        </div>

        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-cyan-400">AI & Governance Configuration</h2>
          <div className="space-y-2 text-sm">
            <div className="flex justify-between"><span className="text-slate-400">AI Provider</span><span className="font-mono text-white">{settings?.ai_provider}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">API Key Configured</span><span className="font-mono text-white">{settings?.gemini_configured ? 'Gemini Key Active' : settings?.openai_configured ? 'OpenAI Key Active' : 'No (Mock Active)'}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">LLM Model / Temp</span><span className="font-mono text-white">{settings?.openai_model} (T={settings?.llm_temperature})</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Min Confidence (θc)</span><span className="font-mono text-white">{settings?.min_confidence_threshold}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Human Approval Threshold</span><span className="font-mono text-white">{settings?.default_human_approval_threshold}</span></div>
          </div>
        </div>
      </div>

      {/* Role Allocation Matrix */}
      <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-3">
        <h2 className="text-sm font-semibold text-cyan-400">Your Role Permissions ({user?.role})</h2>
        <p className="text-xs text-slate-400">{ROLE_DESCRIPTIONS[user?.role || 'VIEWER']}</p>
        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-2 text-xs pt-1">
          {[
            { label: 'Submit Alerts', ok: ROLE_PERMISSIONS.canSubmitAlert(user?.role) },
            { label: 'Run AI Analysis', ok: ROLE_PERMISSIONS.canAnalyze(user?.role) },
            { label: 'Approve Actions', ok: ROLE_PERMISSIONS.canApprove(user?.role) },
            { label: 'Edit Policies & L0-L4', ok: ROLE_PERMISSIONS.canManagePolicies(user?.role) },
            { label: 'Run Fault Sim', ok: ROLE_PERMISSIONS.canRunSimulation(user?.role) },
            { label: 'User Directory', ok: ROLE_PERMISSIONS.canManageUsers(user?.role) },
          ].map((perm) => (
            <div key={perm.label} className={`p-2.5 rounded-lg border ${perm.ok ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300' : 'bg-slate-900 border-slate-800 text-slate-500'}`}>
              <div className="font-semibold">{perm.label}</div>
              <div className="text-[11px] font-mono mt-0.5">{perm.ok ? 'ALLOWED' : 'RESTRICTED'}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Admin-only User Directory */}
      {isAdmin && users && (
        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl overflow-hidden">
          <div className="p-4 border-b border-slate-800 text-sm font-semibold text-cyan-400">
            Admin User & Role Directory
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/80 text-slate-400 uppercase">
                <tr>
                  <th className="px-4 py-3">Username</th>
                  <th className="px-4 py-3">Full Name</th>
                  <th className="px-4 py-3">Email</th>
                  <th className="px-4 py-3">Role</th>
                  <th className="px-4 py-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {users.map((u: any) => (
                  <tr key={u.id}>
                    <td className="px-4 py-3 font-mono text-cyan-300">{u.username}</td>
                    <td className="px-4 py-3 text-white">{u.full_name}</td>
                    <td className="px-4 py-3 text-slate-400">{u.email}</td>
                    <td className="px-4 py-3 font-mono text-blue-300">{u.role}</td>
                    <td className="px-4 py-3 text-emerald-400">{u.is_active ? 'ACTIVE' : 'INACTIVE'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
