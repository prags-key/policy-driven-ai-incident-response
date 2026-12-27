import React from 'react';
import { useParams, Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ArrowLeft } from 'lucide-react';
import { api } from '../services/api';

export const IncidentDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const { data, isLoading } = useQuery({
    queryKey: ['incident-detail', id],
    queryFn: async () => (await api.get(`/incidents/${id}`)).data,
  });

  if (isLoading) return <div className="text-slate-400">Loading incident details...</div>;
  if (!data?.incident) return <div className="text-rose-400">Incident not found.</div>;

  const { incident, evidence, analyses, candidate_actions, executions, verifications, rollbacks, audit_logs } = data;
  const latestAnalysis = analyses?.[0];

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <Link to="/incidents" className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300">
          <ArrowLeft className="w-4 h-4" />
        </Link>
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-2xl font-bold text-white font-mono">{incident.id}</h1>
            <span className="px-2.5 py-0.5 rounded text-xs font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
              {incident.status}
            </span>
          </div>
          <p className="text-sm text-slate-400">{incident.alert_name} &bull; {incident.service_name} / {incident.component}</p>
        </div>
      </div>

      {/* A. Incident Information */}
      <section className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider mb-3">A. Incident Information</h2>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
          <div><span className="text-slate-400 block text-xs">Service</span>{incident.service_name}</div>
          <div><span className="text-slate-400 block text-xs">Component</span>{incident.component}</div>
          <div><span className="text-slate-400 block text-xs">Severity</span>{incident.severity}</div>
          <div><span className="text-slate-400 block text-xs">MTTR</span>{incident.mttr_seconds ? `${incident.mttr_seconds}s` : 'Pending'}</div>
        </div>
        <p className="mt-3 text-sm text-slate-300">{incident.description}</p>
      </section>

      {/* B. Evidence Collection */}
      <section className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider mb-3">B. Evidence Collection</h2>
        <div className="space-y-3">
          {evidence.map((ev: any) => (
            <div key={ev.evidence_id} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
              <div className="flex items-center justify-between text-xs mb-1">
                <span className="font-mono font-bold text-cyan-300">{ev.evidence_id} &bull; {ev.source}</span>
                <span className="text-slate-500">{ev.signal_type}</span>
              </div>
              <p className="text-sm text-slate-200 mb-2">{ev.description}</p>
              {ev.value?.envelopes && (
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 mb-2 text-[11px]">
                  {Object.entries(ev.value.envelopes).map(([k, env]: [string, any]) => (
                    <div key={k} className="p-2 rounded bg-slate-950 border border-slate-800/80">
                      <div className="flex justify-between font-mono">
                        <span className="text-cyan-300">{k}</span>
                        <span className={env.status === 'LIVE' ? 'text-emerald-400' : env.status === 'SIMULATED' ? 'text-amber-300' : 'text-rose-400'}>
                          {env.status}
                        </span>
                      </div>
                      <div className="text-white font-mono mt-0.5">
                        {env.value !== null && env.value !== undefined ? `${env.value} ${env.unit}` : 'UNAVAILABLE'}
                      </div>
                      <div className="text-slate-500">scope: {env.scope} &bull; {env.source}</div>
                    </div>
                  ))}
                </div>
              )}
              <pre className="text-[11px] text-slate-400 bg-slate-950 p-2 rounded overflow-x-auto">
                {JSON.stringify(ev.value, null, 2)}
              </pre>
            </div>
          ))}
        </div>
      </section>

      {/* C. AI Diagnosis & D. Policy Evaluation */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider mb-3">C. AI Diagnosis</h2>
          {latestAnalysis ? (
            <div className="space-y-3 text-sm">
              <div><span className="text-xs text-slate-400 block">Root Cause Hypothesis</span><p className="text-white font-medium">{latestAnalysis.hypothesis}</p></div>
              <div className="flex gap-6">
                <div><span className="text-xs text-slate-400 block">Confidence</span><span className="font-mono text-cyan-300">{(latestAnalysis.confidence * 100).toFixed(1)}%</span></div>
                <div><span className="text-xs text-slate-400 block">Groundedness</span><span className={latestAnalysis.groundedness_passed ? 'text-emerald-400' : 'text-rose-400'}>{latestAnalysis.groundedness_passed ? 'PASSED' : 'FAILED'}</span></div>
                <div><span className="text-xs text-slate-400 block">Supporting Evidence</span><span className="font-mono text-slate-200">{latestAnalysis.supporting_evidence.join(', ')}</span></div>
              </div>
              <p className="text-xs text-slate-400">{latestAnalysis.explanation}</p>
            </div>
          ) : (
            <p className="text-sm text-slate-400">No analysis recorded yet.</p>
          )}
        </section>

        <section className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider mb-3">D. Policy Evaluation</h2>
          {candidate_actions.length > 0 ? (
            <div className="space-y-3">
              {candidate_actions.map((ca: any) => (
                <div key={ca.id} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 text-sm">
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-mono font-semibold text-white">{ca.action_id}</span>
                    <span className={`px-2 py-0.5 rounded text-xs font-bold ${
                      ca.policy_decision === 'AUTO' ? 'bg-emerald-500/15 text-emerald-400' :
                      ca.policy_decision === 'HUMAN' ? 'bg-amber-500/15 text-amber-400' :
                      'bg-rose-500/15 text-rose-400'
                    }`}>{ca.policy_decision || 'PENDING'}</span>
                  </div>
                  <div className="text-xs text-slate-400">
                    Risk: <span className="text-slate-200 font-mono">{ca.risk_score}</span> &bull; Blast Radius: <span className="text-slate-200 font-mono">{ca.blast_radius}</span> &bull; Rule: <span className="font-mono">{ca.applicable_rule}</span>
                  </div>
                  <div className="text-xs text-slate-400 mt-1">{ca.policy_reason}</div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-slate-400">No candidate actions evaluated.</p>
          )}
        </section>
      </div>

      {/* E. Execution, Verification & Rollback */}
      <section className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider mb-3">E. Execution, Verification & Rollback</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
          <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
            <div className="text-xs text-slate-400 mb-1">Executions ({executions.length})</div>
            {executions.map((ex: any) => (
              <div key={ex.id} className="text-xs text-slate-200 font-mono">{ex.action_id} [{ex.policy_decision}] &rarr; {ex.status}</div>
            ))}
          </div>
          <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
            <div className="text-xs text-slate-400 mb-1">Verifications ({verifications.length})</div>
            {verifications.map((v: any) => (
              <div key={v.id} className={`text-xs ${v.passed ? 'text-emerald-400' : 'text-rose-400'}`}>
                {v.passed ? 'PASSED' : 'FAILED'}: {v.summary}
              </div>
            ))}
          </div>
          <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
            <div className="text-xs text-slate-400 mb-1">Rollbacks ({rollbacks.length})</div>
            {rollbacks.map((r: any) => (
              <div key={r.id} className="text-xs text-purple-300">
                {r.inverse_action} &rarr; {r.status}
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* F. Audit History */}
      <section className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider mb-3">F. Hash-Chained Audit Trail</h2>
        <div className="space-y-2">
          {audit_logs.map((a: any) => (
            <div key={a.record_id} className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded bg-slate-900/60 border border-slate-800 text-xs">
              <div className="flex items-center gap-2">
                <span className="font-mono text-cyan-400">{a.stage}</span>
                <span className="text-slate-300">by {a.actor}</span>
                {a.decision && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-200">{a.decision}</span>}
              </div>
              <div className="font-mono text-[10px] text-slate-500">hash: {a.hash.slice(0, 16)}...</div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
