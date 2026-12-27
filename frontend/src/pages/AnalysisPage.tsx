import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Brain, Play } from 'lucide-react';
import { api } from '../services/api';
import { Incident } from '../types';
import { useAuth } from '../contexts/AuthContext';
import { ROLE_PERMISSIONS } from '../utils/permissions';

export const AnalysisPage: React.FC = () => {
  const { user } = useAuth();
  const canAnalyze = ROLE_PERMISSIONS.canAnalyze(user?.role);
  const qc = useQueryClient();
  const [selectedId, setSelectedId] = useState('');

  const { data: incidents } = useQuery<Incident[]>({
    queryKey: ['incidents'],
    queryFn: async () => (await api.get('/incidents')).data,
  });

  const activeId = selectedId || incidents?.[0]?.id || '';

  const { data: detail } = useQuery({
    queryKey: ['incident-detail', activeId],
    enabled: Boolean(activeId),
    queryFn: async () => (await api.get(`/incidents/${activeId}`)).data,
  });

  const analyzeMutation = useMutation({
    mutationFn: async () => (await api.post(`/incidents/${activeId}/analyze`)).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['incident-detail', activeId] });
    },
  });

  const analysis = detail?.analyses?.[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">AI Root Cause Analysis</h1>
          <p className="text-sm text-slate-400">Evidence-grounded LLM diagnosis with strict Pydantic & catalogue validation</p>
        </div>
        <div className="flex items-center gap-3">
          <select
            value={activeId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
          >
            {(incidents || []).map((i) => (
              <option key={i.id} value={i.id}>{i.id} — {i.alert_name}</option>
            ))}
          </select>
          {canAnalyze && (
            <button
              onClick={() => analyzeMutation.mutate()}
              disabled={!activeId || analyzeMutation.isPending}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm disabled:opacity-50"
            >
              <Play className="w-4 h-4" />
              {analyzeMutation.isPending ? 'Analyzing...' : 'Run AI Analysis'}
            </button>
          )}
        </div>
      </div>

      {analysis ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-4">
            <div className="flex items-center gap-2 text-cyan-400 font-semibold text-sm">
              <Brain className="w-4 h-4" />
              Structured Diagnosis ({analysis.provider} / {analysis.model})
            </div>
            <div>
              <div className="text-xs text-slate-400">Root Cause Hypothesis</div>
              <div className="text-base font-semibold text-white mt-1">{analysis.hypothesis}</div>
            </div>
            <div className="grid grid-cols-3 gap-3 text-sm">
              <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                <div className="text-xs text-slate-400">Confidence</div>
                <div className="text-lg font-mono font-bold text-cyan-300">{(analysis.confidence * 100).toFixed(1)}%</div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                <div className="text-xs text-slate-400">Groundedness</div>
                <div className={`text-lg font-bold ${analysis.groundedness_passed ? 'text-emerald-400' : 'text-rose-400'}`}>
                  {analysis.groundedness_passed ? 'PASS' : 'FAIL'}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                <div className="text-xs text-slate-400">Evidence IDs</div>
                <div className="text-sm font-mono text-white mt-1">{analysis.supporting_evidence.join(', ')}</div>
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400 mb-1">Explanation</div>
              <p className="text-sm text-slate-300">{analysis.explanation}</p>
            </div>
          </div>

          <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Retrieved Operational Runbooks (Top-r RAG)</h2>
            <div className="space-y-3">
              {(analysis.retrieved_runbooks || []).map((rb: any) => (
                <div key={rb.slug} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-cyan-300">{rb.title}</span>
                    <span className="text-xs font-mono text-slate-400">sim: {rb.similarity}</span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{rb.excerpt}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-8 text-center text-slate-400">
          Select an incident and click "Run AI Analysis" to generate a grounded diagnosis.
        </div>
      )}
    </div>
  );
};
