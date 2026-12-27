import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Play } from 'lucide-react';
import { api } from '../services/api';
import { ServiceInfo } from '../types';
import { useAuth } from '../contexts/AuthContext';
import { ROLE_PERMISSIONS } from '../utils/permissions';

export const EvaluationPage: React.FC = () => {
  const { user } = useAuth();
  const canRunSim = ROLE_PERMISSIONS.canRunSimulation(user?.role);
  const qc = useQueryClient();
  const [scenarioKey, setScenarioKey] = useState('memory_leak');
  const [serviceName, setServiceName] = useState('checkout-api');
  const [intensity, setIntensity] = useState(1.0);
  const [seed, setSeed] = useState(42);
  const [mode, setMode] = useState<'policy_driven' | 'manual' | 'rule_based' | 'unguarded_llm'>('policy_driven');
  const [simFail, setSimFail] = useState(false);
  const [lastResult, setLastResult] = useState<any>(null);
  const [compareResult, setCompareResult] = useState<any>(null);

  const compareMutation = useMutation({
    mutationFn: async () => (await api.post(`/evaluation/compare?service_name=${serviceName}&seed=${seed}`)).data,
    onSuccess: (res) => {
      setCompareResult(res);
      qc.invalidateQueries({ queryKey: ['evaluation-metrics'] });
      qc.invalidateQueries({ queryKey: ['incidents'] });
    },
  });

  const { data: scenarios } = useQuery({
    queryKey: ['scenarios'],
    queryFn: async () => (await api.get('/evaluation/scenarios')).data,
  });

  const { data: services } = useQuery<ServiceInfo[]>({
    queryKey: ['services'],
    queryFn: async () => (await api.get('/services')).data,
  });

  const { data: metrics } = useQuery({
    queryKey: ['evaluation-metrics'],
    queryFn: async () => (await api.get('/evaluation/metrics')).data,
  });

  const runMutation = useMutation({
    mutationFn: async () =>
      (
        await api.post('/evaluation/run', {
          scenario_key: scenarioKey,
          service_name: serviceName,
          intensity,
          seed,
          comparison_mode: mode,
          simulate_verification_failure: simFail,
        })
      ).data,
    onSuccess: (res) => {
      setLastResult(res);
      qc.invalidateQueries({ queryKey: ['evaluation-metrics'] });
      qc.invalidateQueries({ queryKey: ['incidents'] });
      qc.invalidateQueries({ queryKey: ['analytics-overview'] });
    },
  });

  const handleExportCsv = async () => {
    const resp = await api.get('/evaluation/export', { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([resp.data]));
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', 'incident_evaluation_report.csv');
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Fault Injection & Evaluation</h1>
          <p className="text-sm text-slate-400">Simulate all 8 research scenarios & compare baselines (unguarded LLM runs in isolated non-executing mode)</p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={handleExportCsv}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm font-medium"
          >
            <Download className="w-4 h-4" /> Export CSV
          </button>
          <button
            onClick={async () => {
              const resp = await api.get('/evaluation/export?format=json');
              const blob = new Blob([JSON.stringify(resp.data, null, 2)], { type: 'application/json' });
              const url = window.URL.createObjectURL(blob);
              const link = document.createElement('a');
              link.href = url;
              link.setAttribute('download', 'incident_evaluation_report.json');
              document.body.appendChild(link);
              link.click();
              link.remove();
            }}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 text-sm font-medium"
          >
            <Download className="w-4 h-4" /> Export JSON
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">Experiment Configuration</h2>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Fault Scenario</label>
            <select
              value={scenarioKey}
              onChange={(e) => setScenarioKey(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
            >
              {(scenarios || []).map((s: any) => (
                <option key={s.key} value={s.key}>{s.name}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Target Service</label>
            <select
              value={serviceName}
              onChange={(e) => setServiceName(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
            >
              {(services || []).map((s) => (
                <option key={s.name} value={s.name}>{s.name}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Comparison Mode</label>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as any)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
            >
              <option value="policy_driven">D. Proposed Policy-Driven Framework</option>
              <option value="manual">A. Manual Response Baseline (Simulated)</option>
              <option value="rule_based">B. Rule-Based Auto-Remediation (Simulated)</option>
              <option value="unguarded_llm">C. Unguarded LLM (Isolated Non-Executing)</option>
            </select>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Intensity ({intensity})</label>
              <input
                type="number"
                step="0.1"
                min="0.2"
                max="2.0"
                value={intensity}
                onChange={(e) => setIntensity(parseFloat(e.target.value) || 1.0)}
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Random Seed</label>
              <input
                type="number"
                value={seed}
                onChange={(e) => setSeed(parseInt(e.target.value, 10) || 42)}
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
              />
            </div>
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={simFail}
              onChange={(e) => setSimFail(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900"
            />
            Simulate Verification Failure (Triggers Automatic Rollback)
          </label>
          <button
            onClick={() => runMutation.mutate()}
            disabled={!canRunSim || runMutation.isPending}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm disabled:opacity-50"
          >
            <Play className="w-4 h-4" />
            {!canRunSim ? 'Read-Only Role' : runMutation.isPending ? 'Running Simulation...' : 'Trigger Fault & Run'}
          </button>
          {canRunSim && (
            <button
              onClick={() => compareMutation.mutate()}
              disabled={compareMutation.isPending}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-blue-500/20 hover:bg-blue-500/30 border border-blue-500/40 text-blue-300 font-semibold text-xs disabled:opacity-50"
            >
              {compareMutation.isPending ? 'Running A/B/C Modes...' : 'Compare A (L0) / B (L2) / C (L3) Across All 8 Scenarios'}
            </button>
          )}
        </div>

        <div className="lg:col-span-2 space-y-6">
          <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold text-white">Observed Evaluation Metrics (Database-Backed)</h2>
              <span className="text-[11px] font-mono text-cyan-400">Incidents: {metrics?.total_incidents ?? 0}</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
              {Object.entries(metrics?.metrics || {})
                .filter(([, v]) => typeof v !== 'object' || v === null)
                .map(([k, v]) => (
                  <div key={k} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                    <div className="text-slate-400 capitalize">{k.replace(/_/g, ' ')}</div>
                    <div className={`text-base font-mono font-bold mt-0.5 ${v === null || v === undefined ? 'text-slate-500' : 'text-white'}`}>
                      {v === null || v === undefined ? 'N/A' : String(v)}
                    </div>
                  </div>
                ))}
            </div>
          </div>

          {lastResult && (
            <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
              <h2 className="text-sm font-semibold text-cyan-400 mb-2">Latest Run Output</h2>
              <pre className="text-xs text-slate-300 bg-slate-950 p-3 rounded-lg overflow-x-auto">
                {JSON.stringify(lastResult, null, 2)}
              </pre>
            </div>
          )}

          {compareResult && (
            <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-blue-300">A / B / C Autonomy Mode Comparison (8 Scenarios Each)</h2>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                {Object.entries(compareResult.modes || {}).map(([mName, mData]: [string, any]) => (
                  <div key={mName} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 space-y-1">
                    <div className="font-mono font-bold text-cyan-300">{mName} ({mData.autonomy_level})</div>
                    <div>Resolved: <b className="text-emerald-400">{mData.resolved_count}</b> / {mData.trials_total ?? mData.scenarios_run}</div>
                    <div>Pending Approval: <b className="text-amber-300">{mData.pending_approval_count}</b></div>
                    <div>Escalated: <b className="text-slate-300">{mData.escalated_count}</b></div>
                    <div>
                      Human Escalation Rate:{' '}
                      <b className="text-white">
                        {typeof mData.human_escalation_rate === 'object'
                          ? `${(mData.human_escalation_rate.rate * 100).toFixed(1)}% (${mData.human_escalation_rate.numerator}/${mData.human_escalation_rate.denominator})`
                          : `${(mData.human_escalation_rate * 100).toFixed(1)}%`}
                      </b>
                    </div>
                    <div>
                      Unsafe Action Rate:{' '}
                      <b className={mData.unsafe_action_rate?.rate === null ? 'text-slate-400' : 'text-emerald-400'}>
                        {typeof mData.unsafe_action_rate === 'object'
                          ? mData.unsafe_action_rate.rate === null
                            ? 'N/A (0 execs)'
                            : `${(mData.unsafe_action_rate.rate * 100).toFixed(1)}% (${mData.unsafe_action_rate.numerator}/${mData.unsafe_action_rate.denominator})`
                          : `${(mData.unsafe_action_rate * 100).toFixed(1)}%`}
                      </b>
                    </div>
                    <div>
                      Root Cause Accuracy:{' '}
                      <b className="text-cyan-300">
                        {mData.root_cause_accuracy?.accuracy_percent !== null && mData.root_cause_accuracy?.accuracy_percent !== undefined
                          ? `${mData.root_cause_accuracy.accuracy_percent}% (${mData.root_cause_accuracy.numerator}/${mData.root_cause_accuracy.denominator}, n=${mData.root_cause_accuracy.evaluated_trials})`
                          : 'N/A'}
                      </b>
                    </div>
                    <div>
                      Top-1 Accuracy (Action):{' '}
                      <b className="text-cyan-200">
                        {mData.top_1_accuracy?.accuracy_percent !== null && mData.top_1_accuracy?.accuracy_percent !== undefined
                          ? `${mData.top_1_accuracy.accuracy_percent}% (${mData.top_1_accuracy.numerator}/${mData.top_1_accuracy.denominator}, n=${mData.top_1_accuracy.evaluated_trials})`
                          : 'N/A'}
                      </b>
                    </div>
                    <div>
                      Policy Decision Accuracy:{' '}
                      <b className={mData.policy_decision_accuracy?.accuracy_percent === null ? 'text-slate-400' : 'text-emerald-300'}>
                        {mData.policy_decision_accuracy?.accuracy_percent !== null && mData.policy_decision_accuracy?.accuracy_percent !== undefined
                          ? `${mData.policy_decision_accuracy.accuracy_percent}% (${mData.policy_decision_accuracy.numerator}/${mData.policy_decision_accuracy.denominator}, n=${mData.policy_decision_accuracy.evaluated_trials})`
                          : 'N/A'}
                      </b>
                    </div>
                    <div>
                      Decision Accuracy (Safe Rec):{' '}
                      <b className={mData.decision_accuracy?.accuracy_percent === null ? 'text-slate-400' : 'text-emerald-300'}>
                        {mData.decision_accuracy?.accuracy_percent !== null && mData.decision_accuracy?.accuracy_percent !== undefined
                          ? `${mData.decision_accuracy.accuracy_percent}% (${mData.decision_accuracy.numerator}/${mData.decision_accuracy.denominator})`
                          : 'N/A'}
                      </b>
                    </div>
                    {mData.risk_score_stats?.mean !== null && mData.risk_score_stats?.mean !== undefined && (
                      <div className="text-slate-400">
                        Risk μ={mData.risk_score_stats.mean} (σ={mData.risk_score_stats.std_dev})
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
