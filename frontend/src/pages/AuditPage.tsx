import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import { api } from '../services/api';
import { AuditRecord } from '../types';

export const AuditPage: React.FC = () => {
  const [stageFilter, setStageFilter] = useState('');
  const [incidentFilter, setIncidentFilter] = useState('');

  const { data: logs } = useQuery<AuditRecord[]>({
    queryKey: ['audit-logs', stageFilter, incidentFilter],
    queryFn: async () => {
      const params: Record<string, string> = {};
      if (stageFilter) params.stage = stageFilter;
      if (incidentFilter) params.incident_id = incidentFilter;
      return (await api.get('/audit', { params })).data;
    },
  });

  const { data: integrity, refetch: reverify } = useQuery({
    queryKey: ['audit-verify'],
    queryFn: async () => (await api.get('/audit/verify')).data,
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Append-Only Audit Trail</h1>
          <p className="text-sm text-slate-400">SHA-256 hash-chained immutable governance log</p>
        </div>
        <button
          onClick={() => reverify()}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 text-sm font-medium"
        >
          <ShieldCheck className="w-4 h-4" /> Verify Hash Chain
        </button>
      </div>

      {integrity && (
        <div className={`p-3.5 rounded-xl border text-sm ${
          integrity.valid
            ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
            : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
        }`}>
          <b>Chain Integrity: {integrity.valid ? 'VALID' : 'BROKEN'}</b> — {integrity.message}
        </div>
      )}

      <div className="flex flex-wrap gap-3 bg-[#0b1220] border border-slate-800/80 p-4 rounded-xl">
        <input
          type="text"
          placeholder="Filter by Incident ID (e.g. INC-0001)"
          value={incidentFilter}
          onChange={(e) => setIncidentFilter(e.target.value)}
          className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white min-w-[220px]"
        />
        <select
          value={stageFilter}
          onChange={(e) => setStageFilter(e.target.value)}
          className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200"
        >
          <option value="">All Stages</option>
          {['EVIDENCE', 'ANALYSIS', 'POLICY', 'APPROVAL', 'EXECUTION', 'VERIFICATION', 'ROLLBACK', 'ESCALATION', 'POLICY_ADMIN', 'AUTONOMY_CHANGE'].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
      </div>

      <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/80 text-slate-400 uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-3">Record ID</th>
                <th className="px-4 py-3">Incident</th>
                <th className="px-4 py-3">Stage</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Decision / Risk</th>
                <th className="px-4 py-3">Prev Hash &rarr; Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(logs || []).map((r) => (
                <tr key={r.record_id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3 font-mono text-cyan-400">{r.record_id}</td>
                  <td className="px-4 py-3 font-mono text-slate-200">{r.incident_id || '—'}</td>
                  <td className="px-4 py-3 font-mono text-white">{r.stage}</td>
                  <td className="px-4 py-3 text-slate-300">{r.actor}</td>
                  <td className="px-4 py-3">
                    {r.decision || '—'} {r.risk !== null && r.risk !== undefined ? `(ρ=${r.risk})` : ''}
                  </td>
                  <td className="px-4 py-3 font-mono text-[10px] text-slate-500">
                    {r.prev_hash.slice(0, 10)}.. &rarr; {r.hash.slice(0, 12)}..
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
