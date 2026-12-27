import React from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Brain,
  CheckCircle2,
  FileSearch,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Settings,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { hasRole, Role } from '../utils/permissions';

const navItems: { to: string; label: string; icon: React.ComponentType<{ className?: string }>; roles: Role[] }[] = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, roles: ['ADMIN', 'SRE-LEAD', 'SRE', 'VIEWER'] },
  { to: '/incidents', label: 'Incidents', icon: AlertTriangle, roles: ['ADMIN', 'SRE-LEAD', 'SRE', 'VIEWER'] },
  { to: '/analysis', label: 'AI Root Cause', icon: Brain, roles: ['ADMIN', 'SRE-LEAD', 'SRE'] },
  { to: '/approvals', label: 'Human Approvals', icon: CheckCircle2, roles: ['ADMIN', 'SRE-LEAD', 'SRE'] },
  { to: '/policies', label: 'Policy Engine', icon: ShieldCheck, roles: ['ADMIN', 'SRE-LEAD'] },
  { to: '/remediation', label: 'Remediation', icon: Wrench, roles: ['ADMIN', 'SRE-LEAD', 'SRE'] },
  { to: '/verification', label: 'Verification & Rollback', icon: Activity, roles: ['ADMIN', 'SRE-LEAD', 'SRE', 'VIEWER'] },
  { to: '/evaluation', label: 'Fault Simulation', icon: FlaskConical, roles: ['ADMIN', 'SRE-LEAD', 'SRE'] },
  { to: '/audit', label: 'Audit Trail', icon: FileSearch, roles: ['ADMIN', 'SRE-LEAD', 'SRE', 'VIEWER'] },
  { to: '/settings', label: 'Settings', icon: Settings, roles: ['ADMIN', 'SRE-LEAD', 'SRE', 'VIEWER'] },
];

export const DashboardLayout: React.FC = () => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div className="flex h-screen bg-[#060b14] text-slate-100 overflow-hidden">
      {/* Sidebar */}
      <aside className="w-64 bg-[#0b1220] border-r border-slate-800/80 flex flex-col shrink-0">
        <div className="p-5 border-b border-slate-800/80 flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
            <ShieldCheck className="w-5 h-5 text-white" />
          </div>
          <div>
            <div className="font-bold text-sm tracking-wide text-white">AegisAI</div>
            <div className="text-[11px] text-cyan-400 font-medium">Governed AIOps</div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto p-3 space-y-1">
          {navItems
            .filter((item) => hasRole(user?.role, item.roles))
            .map((item) => {
              const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50'
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/80 bg-[#090f1a]">
          <div className="flex items-center justify-between">
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-200 truncate">{user?.full_name}</div>
              <div className="text-[11px] text-cyan-400 font-mono">{user?.role}</div>
            </div>
            <button
              onClick={handleLogout}
              title="Sign out"
              className="p-2 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-slate-800/60 transition-colors"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <header className="h-14 bg-[#0b1220]/90 backdrop-blur border-b border-slate-800/80 px-6 flex items-center justify-between shrink-0">
          <div className="text-xs text-slate-400">
            Policy-Driven Autonomous Incident Response &bull; <span className="text-emerald-400">Simulation Sandbox Active</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              Policy Engine Online
            </span>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
