import React, { useEffect, useState } from 'react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  BarChart,
  Bar,
} from 'recharts';
import {
  Server,
  ShieldAlert,
  Flame,
  AlertTriangle,
  Crosshair,
  Radar,
  Wrench,
  Gauge,
  RefreshCw,
} from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { AssetRiskSummary, Scan, SecurityEvent } from '../types';
import { AlertBanner, Badge, LoadingState } from '../components/UI';
import { formatDateTime, severityBadgeClass, statusBadgeClass } from '../utils/format';

interface DashboardResponse {
  metrics: {
    total_assets: number;
    total_vulnerabilities: number;
    critical_vulnerabilities: number;
    high_vulnerabilities: number;
    active_security_simulations: number;
    detection_success_rate: number;
    pending_remediation_tasks: number;
    overdue_remediation_tasks: number;
    overall_security_risk_score: number;
  };
  severity_distribution: { name: string; count: number }[];
  risk_trend: { date: string; risk_score: number; open_findings: number }[];
  recent_security_events: SecurityEvent[];
  recent_scans: Scan[];
  top_vulnerable_assets: AssetRiskSummary[];
  remediation_progress: { status: string; count: number }[];
}

const SEV_COLORS: Record<string, string> = {
  Critical: '#f43f5e',
  High: '#fb923c',
  Medium: '#fbbf24',
  Low: '#38bdf8',
  Unknown: '#64748b',
};

export const DashboardPage: React.FC = () => {
  const [data, setData] = useState<DashboardResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadDashboard = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get<DashboardResponse>('/dashboard');
      setData(res.data);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load dashboard telemetry'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard();
  }, []);

  if (loading) return <LoadingState label="Aggregating live SOC posture from database..." />;
  if (error) return <AlertBanner type="error" message={error} />;
  if (!data) return null;

  const { metrics } = data;

  const kpis = [
    { label: 'Total Assets', value: metrics.total_assets, icon: Server, accent: 'text-cyan-400' },
    { label: 'Total Vulnerabilities', value: metrics.total_vulnerabilities, icon: ShieldAlert, accent: 'text-blue-400' },
    { label: 'Critical Findings', value: metrics.critical_vulnerabilities, icon: Flame, accent: 'text-rose-400' },
    { label: 'High Findings', value: metrics.high_vulnerabilities, icon: AlertTriangle, accent: 'text-orange-400' },
    { label: 'Safe Simulations', value: metrics.active_security_simulations, icon: Crosshair, accent: 'text-indigo-400' },
    { label: 'Detection Rate', value: `${metrics.detection_success_rate}%`, icon: Radar, accent: 'text-emerald-400' },
    {
      label: 'Pending Remediation',
      value: `${metrics.pending_remediation_tasks}${metrics.overdue_remediation_tasks > 0 ? ` (${metrics.overdue_remediation_tasks} overdue)` : ''}`,
      icon: Wrench,
      accent: 'text-amber-400',
    },
    { label: 'Risk Priority Score', value: `${metrics.overall_security_risk_score}/100`, icon: Gauge, accent: 'text-cyan-300' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Operations Dashboard</h1>
          <p className="text-sm text-slate-400">
            Live database metrics across assets, vulnerabilities, safe simulations, and remediation workflows
          </p>
        </div>
        <button
          onClick={loadDashboard}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#111c32] hover:bg-slate-800 border border-[#1e2d4a] text-xs font-medium text-cyan-300"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Telemetry
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {kpis.map(({ label, value, icon: Icon, accent }) => (
          <div key={label} className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex items-center justify-between">
            <div>
              <div className="text-xs text-slate-400 font-medium">{label}</div>
              <div className="text-2xl font-bold text-white mt-1">{value}</div>
            </div>
            <div className="w-10 h-10 rounded-lg bg-[#111c32] border border-[#1e2d4a] flex items-center justify-center">
              <Icon className={`w-5 h-5 ${accent}`} />
            </div>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Vulnerability Severity Distribution</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data.severity_distribution.filter((d) => d.count > 0)}
                  dataKey="count"
                  nameKey="name"
                  innerRadius={52}
                  outerRadius={84}
                  paddingAngle={3}
                >
                  {data.severity_distribution
                    .filter((d) => d.count > 0)
                    .map((entry) => (
                      <Cell key={entry.name} fill={SEV_COLORS[entry.name] || '#64748b'} />
                    ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', color: '#f1f5f9' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex flex-wrap gap-3 justify-center text-xs mt-2">
            {data.severity_distribution.map((s) => (
              <span key={s.name} className="flex items-center gap-1.5 text-slate-300">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: SEV_COLORS[s.name] || '#64748b' }} />
                {s.name}: {s.count}
              </span>
            ))}
          </div>
        </div>

        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Risk Priority Score Trend</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.risk_trend}>
                <defs>
                  <linearGradient id="riskGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2d4a" />
                <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', color: '#f1f5f9' }} />
                <Area type="monotone" dataKey="risk_score" name="Risk Score" stroke="#06b6d4" fillOpacity={1} fill="url(#riskGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Remediation Progress</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.remediation_progress}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2d4a" />
                <XAxis dataKey="status" stroke="#94a3b8" fontSize={11} />
                <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', color: '#f1f5f9' }} />
                <Bar dataKey="count" name="Tasks" fill="#3b82f6" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Bottom Tables */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Top 5 Vulnerable Assets */}
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Top 5 Vulnerable Assets (CyberGuard Risk Priority)</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
                <tr>
                  <th className="py-2.5 pr-3">Asset</th>
                  <th className="py-2.5 pr-3">Criticality</th>
                  <th className="py-2.5 pr-3">Open</th>
                  <th className="py-2.5 text-right">Risk Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e2d4a]/60">
                {data.top_vulnerable_assets.map((a) => (
                  <tr key={a.asset_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3">
                      <div className="font-medium text-slate-100">{a.asset_name}</div>
                      <div className="text-xs text-slate-400">{a.ip_or_hostname}</div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <Badge className={severityBadgeClass(a.business_criticality)}>{a.business_criticality}</Badge>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-300">{a.open_vulnerabilities}</td>
                    <td className="py-2.5 text-right font-semibold text-cyan-300">{a.risk_priority_score} / 100</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Scans & Security Events */}
        <div className="space-y-6">
          <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5">
            <h2 className="text-sm font-semibold text-slate-200 mb-3">Recent Security Events (Simulated &amp; Imported)</h2>
            <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1">
              {data.recent_security_events.map((ev) => (
                <div key={ev.id} className="p-3 rounded-lg bg-[#08101f] border border-[#1e2d4a]/70 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <Badge className={severityBadgeClass(ev.severity)}>{ev.severity}</Badge>
                      <span className="text-xs font-mono text-cyan-300">{ev.event_type}</span>
                      <span className="text-[11px] text-slate-400">[{ev.source}]</span>
                    </div>
                    <p className="text-xs text-slate-300 mt-1 truncate">{ev.message}</p>
                  </div>
                  <span className="text-[11px] text-slate-500 shrink-0">{formatDateTime(ev.timestamp)}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5">
            <h2 className="text-sm font-semibold text-slate-200 mb-3">Recent Scan Activity</h2>
            <div className="space-y-2">
              {data.recent_scans.map((sc) => (
                <div key={sc.id} className="flex items-center justify-between text-xs py-2 border-b border-[#1e2d4a]/50 last:border-0">
                  <div>
                    <span className="font-medium text-slate-200">{sc.name}</span>
                    <span className="text-slate-400 ml-2">({sc.scan_type})</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-slate-400">{sc.findings_count} items</span>
                    <Badge className={statusBadgeClass(sc.status)}>{sc.status}</Badge>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
