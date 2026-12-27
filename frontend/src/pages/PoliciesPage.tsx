import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Save } from 'lucide-react';
import { api } from '../services/api';
import { ServiceInfo } from '../types';
import { useAuth } from '../contexts/AuthContext';
import { ROLE_PERMISSIONS } from '../utils/permissions';

export const PoliciesPage: React.FC = () => {
  const { user } = useAuth();
  const canManage = ROLE_PERMISSIONS.canManagePolicies(user?.role);
  const qc = useQueryClient();
  const [selectedService, setSelectedService] = useState('checkout-api');
  const [jsonText, setJsonText] = useState('');
  const [changeNote, setChangeNote] = useState('Updated policy thresholds');
  const [msg, setMsg] = useState('');

  const { data: services } = useQuery<ServiceInfo[]>({
    queryKey: ['services'],
    queryFn: async () => (await api.get('/services')).data,
  });

  const { data: policyData } = useQuery({
    queryKey: ['policy', selectedService],
    queryFn: async () => (await api.get(`/policies/${selectedService}`)).data,
  });

  useEffect(() => {
    if (policyData?.policy) {
      setJsonText(JSON.stringify(policyData.policy, null, 2));
    }
  }, [policyData]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      const parsed = JSON.parse(jsonText);
      return (await api.put(`/policies/${selectedService}`, { policy: parsed, change_note: changeNote })).data;
    },
    onSuccess: (res) => {
      setMsg(`Saved policy version ${res.active_version} for ${res.service_name}`);
      qc.invalidateQueries({ queryKey: ['policy', selectedService] });
      qc.invalidateQueries({ queryKey: ['services'] });
    },
    onError: (err: any) => {
      setMsg(err.response?.data?.detail || err.message || 'Failed to save policy');
    },
  });

  const autonomyMutation = useMutation({
    mutationFn: async (level: string) =>
      (await api.put(`/services/${selectedService}/autonomy`, { autonomy_level: level, reason: 'Changed via Policy Console' })).data,
    onSuccess: (res) => {
      setMsg(`Autonomy level for ${res.service} set to ${res.autonomy_level}`);
      qc.invalidateQueries({ queryKey: ['policy', selectedService] });
      qc.invalidateQueries({ queryKey: ['services'] });
    },
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Policy & Autonomy Management</h1>
          <p className="text-sm text-slate-400">Configure risk weights, thresholds, allow-lists, maintenance freezes & L0–L4 autonomy</p>
        </div>
        <select
          value={selectedService}
          onChange={(e) => setSelectedService(e.target.value)}
          className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
        >
          {(services || []).map((s) => (
            <option key={s.name} value={s.name}>{s.display_name} ({s.autonomy_level})</option>
          ))}
        </select>
      </div>

      {!canManage && (
        <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-sm">
          Read-only mode: Only <b>SRE-LEAD</b> or <b>ADMIN</b> roles can modify policies or autonomy levels.
        </div>
      )}
      {msg && <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 text-sm">{msg}</div>}

      {/* Autonomy Level Selector */}
      <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
        <div className="text-sm font-semibold text-white mb-3">Service Autonomy Level (L0–L4)</div>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
          {[
            { id: 'L0', label: 'L0 — Observe' },
            { id: 'L1', label: 'L1 — Shadow' },
            { id: 'L2', label: 'L2 — Recommend' },
            { id: 'L3', label: 'L3 — Governed' },
            { id: 'L4', label: 'L4 — Extended' },
          ].map((lvl) => {
            const active = policyData?.policy?.autonomy_level === lvl.id;
            return (
              <button
                key={lvl.id}
                disabled={!canManage}
                onClick={() => autonomyMutation.mutate(lvl.id)}
                className={`px-3 py-2 rounded-lg text-xs font-semibold border transition-colors disabled:opacity-50 ${
                  active
                    ? 'bg-cyan-500/20 border-cyan-400 text-cyan-300'
                    : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'
                }`}
              >
                {lvl.label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">JSON Policy Editor (Active: {policyData?.active_version})</h2>
            {canManage && (
              <button
                onClick={() => saveMutation.mutate()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold"
              >
                <Save className="w-3.5 h-3.5" /> Save & Version
              </button>
            )}
          </div>
          <input
            value={changeNote}
            onChange={(e) => setChangeNote(e.target.value)}
            placeholder="Change note for audit log..."
            className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-white"
          />
          <textarea
            rows={18}
            value={jsonText}
            onChange={(e) => setJsonText(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs font-mono text-cyan-100 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-3">Version History</h2>
          <div className="space-y-2.5">
            {(policyData?.versions || []).map((v: any) => (
              <div key={v.version} className="p-3 rounded-lg bg-slate-900/60 border border-slate-800 text-xs">
                <div className="flex justify-between font-mono text-cyan-300">
                  <span>{v.version}</span>
                  <span>{v.created_by}</span>
                </div>
                <div className="text-slate-400 mt-1">{v.change_note}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
