import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../services/api';

export const VerificationPage: React.FC = () => {
  const { data: verifications } = useQuery({
    queryKey: ['verifications'],
    queryFn: async () => (await api.get('/verifications')).data,
  });

  const latest = verifications?.[0];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Recovery Verification & Automatic Rollback</h1>
        <p className="text-sm text-slate-400">Window-based multi-metric recovery verification with automatic state restoration on failure</p>
      </div>

      {latest && (
        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="font-mono text-xs text-cyan-400">{latest.incident_id}</span>
              <h2 className="text-base font-bold text-white">Latest Verification: {latest.action_id}</h2>
              <p className="text-xs text-slate-400">{latest.summary}</p>
            </div>
            <span className={`px-3 py-1 rounded-full text-xs font-bold ${
              latest.passed ? 'bg-emerald-500/15 text-emerald-400' : 'bg-rose-500/15 text-rose-400'
            }`}>
              {latest.passed ? 'VERIFIED' : 'FAILED -> ROLLED BACK'}
            </span>
          </div>

          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={latest.samples || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="sample_index" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12, color: '#f8fafc' }}
                  itemStyle={{ color: '#f8fafc' }}
                  labelStyle={{ color: '#f8fafc' }}
                />
                <Line type="monotone" dataKey="cpu_percent" name="CPU %" stroke="#06b6d4" strokeWidth={2} />
                <Line type="monotone" dataKey="memory_percent" name="Memory %" stroke="#3b82f6" strokeWidth={2} />
                <Line type="monotone" dataKey="disk_percent" name="Disk %" stroke="#f59e0b" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      <div className="space-y-3">
        {(verifications || []).map((v: any) => (
          <div key={v.id} className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="text-sm font-semibold text-white font-mono">{v.incident_id} &bull; {v.action_id}</div>
              <div className="text-xs text-slate-400">
                Warm-up: {v.warmup_seconds}s &bull; Window: {v.window_seconds}s &bull; {v.summary}
              </div>
              {v.rollback && (
                <div className="text-xs text-purple-300 mt-1">
                  Rollback Executed ({v.rollback.inverse_action}): {v.rollback.reason}
                </div>
              )}
            </div>
            <span className={`px-2.5 py-1 rounded text-xs font-bold ${
              v.passed ? 'bg-emerald-500/15 text-emerald-400' : 'bg-rose-500/15 text-rose-400'
            }`}>
              {v.passed ? 'PASSED' : 'ROLLED BACK'}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};
