import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { Plus, Search } from 'lucide-react';
import { api } from '../services/api';
import { Incident, ServiceInfo } from '../types';
import { useAuth } from '../contexts/AuthContext';
import { ROLE_PERMISSIONS } from '../utils/permissions';

export const IncidentsPage: React.FC = () => {
  const { user } = useAuth();
  const canSubmit = ROLE_PERMISSIONS.canSubmitAlert(user?.role);
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [showModal, setShowModal] = useState(false);

  const [newAlert, setNewAlert] = useState({
    service: 'checkout-api',
    component: 'checkout-worker',
    alert_type: '',
    severity: 'HIGH',
    description: '',
    logsText: '',
    cpu_percent: '',
    memory_percent: '',
    disk_percent: '',
    p95_latency_ms: '',
    error_rate: '',
  });
  const [submitError, setSubmitError] = useState('');

  const { data: incidents, isLoading } = useQuery<Incident[]>({
    queryKey: ['incidents', search, severity, statusFilter],
    queryFn: async () => {
      const params: Record<string, string> = {};
      if (search) params.search = search;
      if (severity) params.severity = severity;
      if (statusFilter) params.status = statusFilter;
      return (await api.get('/incidents', { params })).data;
    },
  });

  const { data: services } = useQuery<ServiceInfo[]>({
    queryKey: ['services'],
    queryFn: async () => (await api.get('/services')).data,
  });

  const createMutation = useMutation({
    mutationFn: async () => {
      setSubmitError('');
      const logs = newAlert.logsText
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean);
      const metrics: Record<string, number> = {};
      if (newAlert.cpu_percent !== '') metrics.cpu_percent = parseFloat(newAlert.cpu_percent);
      if (newAlert.memory_percent !== '') metrics.memory_percent = parseFloat(newAlert.memory_percent);
      if (newAlert.disk_percent !== '') metrics.disk_percent = parseFloat(newAlert.disk_percent);
      if (newAlert.p95_latency_ms !== '') metrics.p95_latency_ms = parseFloat(newAlert.p95_latency_ms);
      if (newAlert.error_rate !== '') metrics.error_rate = parseFloat(newAlert.error_rate);

      return (
        await api.post('/alerts', {
          service: newAlert.service,
          component: newAlert.component,
          alert_type: newAlert.alert_type || 'CustomIncidentAlert',
          severity: newAlert.severity,
          description: newAlert.description || 'Custom incident reported via dashboard.',
          logs: logs.length > 0 ? logs : undefined,
          metrics: Object.keys(metrics).length > 0 ? metrics : undefined,
          auto_run_pipeline: true,
        })
      ).data;
    },
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['incidents'] });
      qc.invalidateQueries({ queryKey: ['analytics-overview'] });
      setShowModal(false);
      if (res?.incident_id) {
        navigate(`/incidents/${res.incident_id}`);
      }
    },
    onError: (err: any) => {
      setSubmitError(err.response?.data?.detail || 'Failed to submit alert');
    },
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Incident Management</h1>
          <p className="text-sm text-slate-400">Track, filter, and investigate cloud-native incidents</p>
        </div>
        {canSubmit && (
          <button
            onClick={() => setShowModal(true)}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition-colors"
          >
            <Plus className="w-4 h-4" />
            Submit Alert
          </button>
        )}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-3 bg-[#0b1220] border border-slate-800/80 p-4 rounded-xl">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            placeholder="Search by ID, alert, service, root cause..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-slate-900 border border-slate-700 rounded-lg pl-9 pr-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
          />
        </div>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200"
        >
          <option value="">All Statuses</option>
          {['NEW', 'INVESTIGATING', 'DIAGNOSED', 'PENDING_APPROVAL', 'REMEDIATING', 'VERIFYING', 'RESOLVED', 'ROLLED_BACK', 'ESCALATED'].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
      </div>

      {/* Table */}
      <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900/80 text-slate-400 text-xs uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-3">ID</th>
                <th className="px-4 py-3">Alert</th>
                <th className="px-4 py-3">Service / Component</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">AI Confidence</th>
                <th className="px-4 py-3">Root Cause</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {isLoading ? (
                <tr><td colSpan={7} className="px-4 py-8 text-center text-slate-400">Loading incidents...</td></tr>
              ) : (incidents || []).length === 0 ? (
                <tr><td colSpan={7} className="px-4 py-8 text-center text-slate-400">No incidents match filters.</td></tr>
              ) : (
                (incidents || []).map((inc) => (
                  <tr key={inc.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="px-4 py-3 font-mono text-cyan-400">
                      <Link to={`/incidents/${inc.id}`} className="hover:underline">{inc.id}</Link>
                    </td>
                    <td className="px-4 py-3 font-medium text-white">{inc.alert_name}</td>
                    <td className="px-4 py-3 text-slate-300">
                      {inc.service_name} <span className="text-slate-500">/ {inc.component}</span>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`px-2 py-0.5 rounded text-xs font-semibold ${
                        inc.severity === 'CRITICAL' ? 'bg-rose-500/15 text-rose-400' :
                        inc.severity === 'HIGH' ? 'bg-amber-500/15 text-amber-400' :
                        'bg-blue-500/15 text-blue-300'
                      }`}>{inc.severity}</span>
                    </td>
                    <td className="px-4 py-3">
                      <span className="px-2 py-0.5 rounded text-xs font-mono bg-slate-800 text-cyan-300">{inc.status}</span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {inc.ai_confidence !== null ? `${(inc.ai_confidence * 100).toFixed(0)}%` : '—'}
                    </td>
                    <td className="px-4 py-3 text-slate-400 max-w-xs truncate">{inc.root_cause || 'Pending'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create Alert Modal */}
      {showModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50 overflow-y-auto">
          <div className="bg-[#0b1220] border border-slate-700 rounded-xl max-w-2xl w-full p-6 space-y-4 my-8">
            <div>
              <h2 className="text-lg font-bold text-white">Submit Real Problem / Incident Alert</h2>
              <p className="text-xs text-slate-400">Provide real logs & metrics to run the full evidence, AI diagnosis, policy, execution & audit pipeline.</p>
            </div>
            {submitError && (
              <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs">{submitError}</div>
            )}
            <div className="space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Service</label>
                  <select
                    value={newAlert.service}
                    onChange={(e) => setNewAlert({ ...newAlert, service: e.target.value })}
                    className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
                  >
                    {(services || []).map((s) => (
                      <option key={s.name} value={s.name}>{s.name}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Component</label>
                  <input
                    value={newAlert.component}
                    onChange={(e) => setNewAlert({ ...newAlert, component: e.target.value })}
                    placeholder="e.g. checkout-worker"
                    className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Severity</label>
                  <select
                    value={newAlert.severity}
                    onChange={(e) => setNewAlert({ ...newAlert, severity: e.target.value })}
                    className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Alert Type / Problem Title</label>
                <input
                  value={newAlert.alert_type}
                  onChange={(e) => setNewAlert({ ...newAlert, alert_type: e.target.value })}
                  placeholder="e.g. RedisCacheEvictionStorm or High502GatewayErrors"
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Problem Description</label>
                <textarea
                  rows={2}
                  value={newAlert.description}
                  onChange={(e) => setNewAlert({ ...newAlert, description: e.target.value })}
                  placeholder="Describe the real problem symptoms observed..."
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Real Application Logs (Optional — 1 log line per line; secrets/emails are auto-redacted)</label>
                <textarea
                  rows={3}
                  value={newAlert.logsText}
                  onChange={(e) => setNewAlert({ ...newAlert, logsText: e.target.value })}
                  placeholder={"ERROR OutOfMemoryError: heap usage 95% on pod-1\nWARN GC pause 2100ms for user admin@corp.com token=sk-secret1234567890abcdef"}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-cyan-100"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Real System Metrics (Optional)</label>
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                  <input
                    type="number"
                    placeholder="CPU %"
                    value={newAlert.cpu_percent}
                    onChange={(e) => setNewAlert({ ...newAlert, cpu_percent: e.target.value })}
                    className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white"
                  />
                  <input
                    type="number"
                    placeholder="Mem %"
                    value={newAlert.memory_percent}
                    onChange={(e) => setNewAlert({ ...newAlert, memory_percent: e.target.value })}
                    className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white"
                  />
                  <input
                    type="number"
                    placeholder="Disk %"
                    value={newAlert.disk_percent}
                    onChange={(e) => setNewAlert({ ...newAlert, disk_percent: e.target.value })}
                    className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white"
                  />
                  <input
                    type="number"
                    placeholder="p95 ms"
                    value={newAlert.p95_latency_ms}
                    onChange={(e) => setNewAlert({ ...newAlert, p95_latency_ms: e.target.value })}
                    className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white"
                  />
                  <input
                    type="number"
                    step="0.01"
                    placeholder="Err Rate"
                    value={newAlert.error_rate}
                    onChange={(e) => setNewAlert({ ...newAlert, error_rate: e.target.value })}
                    className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowModal(false)}
                className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 text-sm"
              >
                Cancel
              </button>
              <button
                onClick={() => createMutation.mutate()}
                disabled={createMutation.isPending}
                className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold text-sm"
              >
                {createMutation.isPending ? 'Running Pipeline...' : 'Submit & Run Pipeline'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
