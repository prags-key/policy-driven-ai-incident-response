import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  BarChart,
  Bar,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, AlertTriangle, CheckCircle2, Clock, RotateCcw, ShieldAlert, Zap } from 'lucide-react';
import { api } from '../services/api';
import { Incident, ServiceInfo } from '../types';
import { useAuth } from '../contexts/AuthContext';
import { ROLE_PERMISSIONS } from '../utils/permissions';

const COLORS = ['#06b6d4', '#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6'];

export const OverviewPage: React.FC = () => {
  const { user } = useAuth();
  const canSimulate = ROLE_PERMISSIONS.canRunSimulation(user?.role);
  const { data: overview, isLoading: loadingOverview } = useQuery({
    queryKey: ['analytics-overview'],
    queryFn: async () => (await api.get('/analytics/overview')).data,
  });

  const { data: charts } = useQuery({
    queryKey: ['analytics-incidents'],
    queryFn: async () => (await api.get('/analytics/incidents')).data,
  });

  const { data: incidents } = useQuery<Incident[]>({
    queryKey: ['incidents'],
    queryFn: async () => (await api.get('/incidents')).data,
  });

  const { data: services } = useQuery<ServiceInfo[]>({
    queryKey: ['services'],
    queryFn: async () => (await api.get('/services')).data,
  });

  const { data: monitoring } = useQuery({
    queryKey: ['monitoring-status'],
    queryFn: async () => (await api.get('/monitoring/status')).data,
  });

  const kpis = overview?.kpis || {};

  const cards = [
    { label: 'Total Incidents', value: kpis.total_incidents ?? 0, icon: AlertTriangle, color: 'text-cyan-400' },
    { label: 'Open Incidents', value: kpis.open_incidents ?? 0, icon: Activity, color: 'text-amber-400' },
    { label: 'Resolved Incidents', value: kpis.resolved_incidents ?? 0, icon: CheckCircle2, color: 'text-emerald-400' },
    { label: 'Pending Approvals', value: kpis.pending_approvals ?? 0, icon: Clock, color: 'text-blue-400' },
    { label: 'Automated Remediations', value: kpis.automated_remediations ?? 0, icon: Zap, color: 'text-cyan-300' },
    { label: 'Successful Rollbacks', value: kpis.successful_rollbacks ?? 0, icon: RotateCcw, color: 'text-purple-400' },
    { label: 'Average MTTR', value: `${kpis.average_mttr_seconds ?? 0}s`, icon: Clock, color: 'text-emerald-300' },
    { label: 'Unsafe Action Rate', value: `${((kpis.unsafe_action_rate ?? 0) * 100).toFixed(1)}%`, icon: ShieldAlert, color: 'text-emerald-400' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Operations Overview</h1>
          <p className="text-sm text-slate-400">Real-time autonomous incident response, policy governance & recovery metrics</p>
        </div>
        {canSimulate && (
          <Link
            to="/evaluation"
            className="px-4 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-300 text-sm font-medium transition-colors"
          >
            Simulate Fault Scenario
          </Link>
        )}
      </div>

      {/* Observability Connectivity Banner */}
      <div className="flex flex-wrap items-center gap-3 bg-[#0b1220] border border-slate-800/80 rounded-xl px-4 py-3 text-xs">
        <span className="text-slate-400 font-semibold">Observability:</span>
        <span className={`px-2.5 py-1 rounded-full font-mono ${monitoring?.prometheus?.status === 'LIVE' ? 'bg-emerald-500/15 text-emerald-400' : 'bg-amber-500/15 text-amber-300'}`}>
          Prometheus: {monitoring?.prometheus?.status || 'SIMULATED'}
        </span>
        <span className={`px-2.5 py-1 rounded-full font-mono ${monitoring?.elasticsearch?.status === 'LIVE' ? 'bg-emerald-500/15 text-emerald-400' : 'bg-slate-800 text-slate-300'}`}>
          Elasticsearch: {monitoring?.elasticsearch?.status || 'UNAVAILABLE'}
        </span>
        <span className="px-2.5 py-1 rounded-full font-mono bg-blue-500/15 text-blue-300">
          Mode: {(monitoring?.monitoring_mode || 'auto').toUpperCase()}
        </span>
      </div>

      {/* KPI Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-4 shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-medium text-slate-400">{c.label}</span>
                <Icon className={`w-4 h-4 ${c.color}`} />
              </div>
              <div className="text-2xl font-bold text-white">{loadingOverview ? '...' : c.value}</div>
            </div>
          );
        })}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Incident Status Distribution</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={charts?.status_distribution || []} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={72} label>
                  {(charts?.status_distribution || []).map((_: unknown, idx: number) => (
                    <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12, color: '#f8fafc' }}
                  itemStyle={{ color: '#f8fafc' }}
                  labelStyle={{ color: '#f8fafc' }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Policy Decision Distribution</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts?.policy_decision_distribution || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12, color: '#f8fafc' }}
                  itemStyle={{ color: '#f8fafc' }}
                  labelStyle={{ color: '#f8fafc' }}
                />
                <Bar dataKey="value" fill="#06b6d4" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">AUTO vs HUMAN Executions</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts?.execution_mode_split || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12, color: '#f8fafc' }}
                  itemStyle={{ color: '#f8fafc' }}
                  labelStyle={{ color: '#f8fafc' }}
                />
                <Bar dataKey="value" fill="#3b82f6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Bottom Grid: Recent Incidents & Service Health */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Recent Incidents</h2>
            <Link to="/incidents" className="text-xs text-cyan-400 hover:underline">View all</Link>
          </div>
          <div className="space-y-2.5">
            {(incidents || []).slice(0, 5).map((inc) => (
              <Link
                key={inc.id}
                to={`/incidents/${inc.id}`}
                className="flex items-center justify-between p-3 rounded-lg bg-slate-900/60 hover:bg-slate-800/70 border border-slate-800/80 transition-colors"
              >
                <div className="min-w-0 pr-3">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-cyan-400">{inc.id}</span>
                    <span className="text-sm font-medium text-white truncate">{inc.alert_name}</span>
                  </div>
                  <div className="text-xs text-slate-400 truncate">{inc.service_name} &bull; {inc.root_cause || inc.description}</div>
                </div>
                <span className="px-2 py-1 rounded text-[11px] font-semibold bg-slate-800 text-cyan-300 shrink-0">
                  {inc.status}
                </span>
              </Link>
            ))}
          </div>
        </div>

        <div className="bg-[#0b1220] border border-slate-800/80 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Service Health & Autonomy Levels</h2>
          <div className="space-y-2.5">
            {(services || []).map((svc) => (
              <div key={svc.name} className="flex items-center justify-between p-3 rounded-lg bg-slate-900/60 border border-slate-800/80">
                <div>
                  <div className="text-sm font-medium text-white">{svc.display_name}</div>
                  <div className="text-xs text-slate-400">
                    Instances: {svc.instance_count} &bull; Criticality: {svc.criticality}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded text-xs font-mono bg-blue-500/15 text-blue-300 border border-blue-500/30">
                    {svc.autonomy_level}
                  </span>
                  <span className={`px-2 py-0.5 rounded text-xs font-semibold ${
                    svc.health_status === 'HEALTHY' ? 'bg-emerald-500/15 text-emerald-400' : 'bg-amber-500/15 text-amber-400'
                  }`}>
                    {svc.health_status}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
