import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Wrench } from 'lucide-react';
import { api } from '../services/api';

export const RemediationPage: React.FC = () => {
  const { data: actions } = useQuery({
    queryKey: ['remediation-actions'],
    queryFn: async () => (await api.get('/remediation/actions')).data,
  });

  const { data: history } = useQuery({
    queryKey: ['remediation-history'],
    queryFn: async () => (await api.get('/remediation/history')).data,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Governed Remediation Catalogue</h1>
        <p className="text-sm text-slate-400">Pre-registered, typed, reversible operations executed only with valid policy decision tokens</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {(actions || []).map((a: any) => (
          <div key={a.id} className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-4 space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 font-mono text-sm font-bold text-cyan-300">
                <Wrench className="w-4 h-4" />
                {a.id}
              </div>
              <span className="px-2 py-0.5 rounded text-[11px] bg-slate-800 text-slate-300">{a.required_role}</span>
            </div>
            <p className="text-xs text-slate-300">{a.description}</p>
            <div className="text-[11px] text-slate-400 pt-1 border-t border-slate-800/60 flex justify-between">
              <span>Base Risk: <b className="text-white">{a.base_risk}</b></span>
              <span>Max Blast: <b className="text-white">{a.max_blast_radius}</b></span>
              <span>Inverse: <b className="text-purple-300">{a.inverse_action}</b></span>
            </div>
          </div>
        ))}
      </div>

      <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-800 text-sm font-semibold text-white">Execution History</div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/80 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-3">Incident</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Decision</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Verification</th>
                <th className="px-4 py-3">Rollback</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(history || []).map((h: any) => (
                <tr key={h.id}>
                  <td className="px-4 py-3 font-mono text-cyan-400">{h.incident_id}</td>
                  <td className="px-4 py-3 font-mono text-white">{h.action_id}</td>
                  <td className="px-4 py-3">{h.policy_decision}</td>
                  <td className="px-4 py-3 text-slate-300">{h.actor}</td>
                  <td className="px-4 py-3">
                    {h.verification_passed === true ? (
                      <span className="text-emerald-400">PASSED</span>
                    ) : h.verification_passed === false ? (
                      <span className="text-rose-400">FAILED</span>
                    ) : '—'}
                  </td>
                  <td className="px-4 py-3 text-purple-300">{h.rollback_status || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
