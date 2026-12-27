import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../services/api';

export const SettingsPage: React.FC = () => {
  const { data: settings } = useQuery({
    queryKey: ['settings'],
    queryFn: async () => (await api.get('/settings')).data,
  });

  const { data: health } = useQuery({
    queryKey: ['health'],
    queryFn: async () => (await api.get('/health')).data,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">System Settings & Health</h1>
        <p className="text-sm text-slate-400">Non-secret runtime configuration, AI provider status & database health</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-cyan-400">Application & Database Health</h2>
          <div className="space-y-2 text-sm">
            <div className="flex justify-between"><span className="text-slate-400">API Status</span><span className="text-emerald-400 font-semibold">{health?.status || 'checking...'}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Database</span><span className="text-emerald-400 font-semibold">{health?.database || 'checking...'}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Monitored Services</span><span className="font-mono text-white">{health?.monitored_services ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Active Role</span><span className="font-mono text-cyan-300">{settings?.current_user_role}</span></div>
          </div>
        </div>

        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-cyan-400">AI & Governance Configuration</h2>
          <div className="space-y-2 text-sm">
            <div className="flex justify-between"><span className="text-slate-400">AI Provider</span><span className="font-mono text-white">{settings?.ai_provider}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">OpenAI Key Configured</span><span className="font-mono text-white">{settings?.openai_configured ? 'Yes' : 'No (Mock Active)'}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">LLM Model / Temp</span><span className="font-mono text-white">{settings?.openai_model} (T={settings?.llm_temperature})</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Min Confidence (θc)</span><span className="font-mono text-white">{settings?.min_confidence_threshold}</span></div>
            <div className="flex justify-between"><span className="text-slate-400">Human Approval Threshold</span><span className="font-mono text-white">{settings?.default_human_approval_threshold}</span></div>
          </div>
        </div>
      </div>
    </div>
  );
};
