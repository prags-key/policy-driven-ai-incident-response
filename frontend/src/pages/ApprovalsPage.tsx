import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, X } from 'lucide-react';
import { api } from '../services/api';
import { PendingApproval } from '../types';
import { useAuth } from '../contexts/AuthContext';
import { ROLE_PERMISSIONS } from '../utils/permissions';

export const ApprovalsPage: React.FC = () => {
  const { user } = useAuth();
  const canApprove = ROLE_PERMISSIONS.canApprove(user?.role);
  const qc = useQueryClient();
  const [comments, setComments] = useState<Record<number, string>>({});
  const [paramJson, setParamJson] = useState<Record<number, string>>({});
  const [feedback, setFeedback] = useState('');

  const { data: approvals, isLoading } = useQuery<PendingApproval[]>({
    queryKey: ['pending-approvals'],
    queryFn: async () => (await api.get('/approvals/pending')).data,
  });

  const decideMutation = useMutation({
    mutationFn: async ({ id, decision }: { id: number; decision: 'APPROVE' | 'REJECT' }) => {
      let modified_params = undefined;
      if (paramJson[id]?.trim()) {
        modified_params = JSON.parse(paramJson[id]);
      }
      return (
        await api.post(`/approvals/${id}`, {
          decision,
          modified_params,
          comments: comments[id] || '',
        })
      ).data;
    },
    onSuccess: (res) => {
      setFeedback(`Decision processed: ${res.status}${res.incident_status ? ` -> Incident ${res.incident_status}` : ''}`);
      qc.invalidateQueries({ queryKey: ['pending-approvals'] });
      qc.invalidateQueries({ queryKey: ['incidents'] });
      qc.invalidateQueries({ queryKey: ['analytics-overview'] });
    },
    onError: (err: any) => {
      setFeedback(err.response?.data?.detail || 'Failed to process approval');
    },
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Human Approval Queue</h1>
        <p className="text-sm text-slate-400">Review, modify permitted parameters, approve, or reject high-risk / low-confidence actions</p>
      </div>

      {feedback && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 text-sm">
          {feedback}
        </div>
      )}

      {isLoading ? (
        <div className="text-slate-400">Loading pending approvals...</div>
      ) : (approvals || []).length === 0 ? (
        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-8 text-center text-slate-400">
          No pending human approvals at this time.
        </div>
      ) : (
        <div className="space-y-4">
          {(approvals || []).map((ap) => (
            <div key={ap.id} className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono text-xs text-cyan-400">{ap.incident_id}</span>
                  <h2 className="text-lg font-bold text-white">{ap.action_id} on {ap.service_name}</h2>
                  <p className="text-xs text-slate-400">{ap.root_cause}</p>
                </div>
                <div className="flex gap-2 text-xs font-mono">
                  <span className="px-2.5 py-1 rounded bg-amber-500/15 text-amber-300">Risk: {ap.risk_score}</span>
                  <span className="px-2.5 py-1 rounded bg-blue-500/15 text-blue-300">Conf: {(ap.confidence * 100).toFixed(0)}%</span>
                  <span className="px-2.5 py-1 rounded bg-slate-800 text-slate-300">Blast: {ap.blast_radius}</span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div>
                  <span className="text-slate-400 block mb-1">Proposed Parameters</span>
                  <pre className="bg-slate-950 p-2.5 rounded border border-slate-800 text-slate-300">{JSON.stringify(ap.original_params, null, 2)}</pre>
                </div>
                <div>
                  <span className="text-slate-400 block mb-1">Optional Permitted Parameter Override (JSON)</span>
                  <textarea
                    rows={2}
                    placeholder='e.g. {"target_version": "v2.13.4"}'
                    value={paramJson[ap.id] || ''}
                    onChange={(e) => setParamJson({ ...paramJson, [ap.id]: e.target.value })}
                    className="w-full bg-slate-950 border border-slate-800 rounded p-2 text-slate-200 font-mono"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/80">
                <input
                  type="text"
                  placeholder="Approval / rejection comment..."
                  value={comments[ap.id] || ''}
                  onChange={(e) => setComments({ ...comments, [ap.id]: e.target.value })}
                  className="flex-1 min-w-[220px] bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
                />
                {canApprove ? (
                  <div className="flex gap-2">
                    <button
                      onClick={() => decideMutation.mutate({ id: ap.id, decision: 'REJECT' })}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-rose-300 text-sm font-medium"
                    >
                      <X className="w-4 h-4" /> Reject
                    </button>
                    <button
                      onClick={() => decideMutation.mutate({ id: ap.id, decision: 'APPROVE' })}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-sm font-semibold"
                    >
                      <Check className="w-4 h-4" /> Approve & Execute
                    </button>
                  </div>
                ) : (
                  <span className="text-xs text-amber-300">Read-only ({user?.role})</span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
