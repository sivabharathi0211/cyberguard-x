import React, { useEffect, useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  LineChart,
  Line,
  Legend,
} from 'recharts';
import { Info } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { AssetRiskSummary } from '../types';
import { AlertBanner, Badge, LoadingState } from '../components/UI';
import { severityBadgeClass } from '../utils/format';

interface AnalyticsResponse {
  overall_risk_score: number;
  score_label: string;
  weights: {
    cvss_weight: number;
    criticality_weight: number;
    remediation_weight: number;
    formula_doc: string;
  };
  asset_risk_ranking: AssetRiskSummary[];
  critical_exposure: AssetRiskSummary[];
  severity_distribution: { name: string; total: number; unresolved: number }[];
  risk_trend: { date: string; risk_score: number; open_findings: number }[];
  remediation_performance: {
    total_tasks: number;
    resolved_tasks: number;
    overdue_tasks: number;
    completion_rate: number;
    avg_resolution_hours: number;
  };
}

export const AnalyticsPage: React.FC = () => {
  const [data, setData] = useState<AnalyticsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .get<AnalyticsResponse>('/analytics')
      .then((res) => setData(res.data))
      .catch((err) => setError(extractErrorMessage(err, 'Failed to load risk analytics')))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <LoadingState />;
  if (error) return <AlertBanner type="error" message={error} />;
  if (!data) return null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Risk Analytics</h1>
        <p className="text-sm text-slate-400">
          Transparent asset risk ranking, unresolved exposure analysis, and remediation velocity
        </p>
      </div>

      {/* Transparent Formula Callout */}
      <div className="p-4 rounded-xl bg-[#0c1526] border border-cyan-500/35 flex items-start gap-3">
        <Info className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
        <div className="text-xs text-slate-300 space-y-1">
          <div className="font-semibold text-cyan-300">{data.score_label}</div>
          <p>{data.weights.formula_doc}</p>
          <p className="text-slate-400">
            Active Weights — CVSS Component: {Math.round(data.weights.cvss_weight * 100)}% • Asset Criticality:{' '}
            {Math.round(data.weights.criticality_weight * 100)}% • Unresolved Exposure:{' '}
            {Math.round(data.weights.remediation_weight * 100)}%
          </p>
        </div>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4">
          <div className="text-xs text-slate-400">Overall CyberGuard Risk Score</div>
          <div className="text-2xl font-bold text-cyan-300 mt-1">{data.overall_risk_score} / 100</div>
        </div>
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4">
          <div className="text-xs text-slate-400">High/Critical Business Assets</div>
          <div className="text-2xl font-bold text-white mt-1">{data.critical_exposure.length}</div>
        </div>
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4">
          <div className="text-xs text-slate-400">Remediation Completion Rate</div>
          <div className="text-2xl font-bold text-emerald-400 mt-1">{data.remediation_performance.completion_rate}%</div>
        </div>
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4">
          <div className="text-xs text-slate-400">Overdue Tasks</div>
          <div className="text-2xl font-bold text-rose-400 mt-1">{data.remediation_performance.overdue_tasks}</div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Total vs Unresolved Vulnerabilities by Severity</h2>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.severity_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2d4a" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', color: '#f1f5f9' }} />
                <Legend />
                <Bar dataKey="total" name="Total Findings" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                <Bar dataKey="unresolved" name="Unresolved" fill="#f43f5e" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-4">Risk Score &amp; Open Findings Over Time</h2>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data.risk_trend}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2d4a" />
                <XAxis dataKey="date" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', color: '#f1f5f9' }} />
                <Legend />
                <Line type="monotone" dataKey="risk_score" name="CyberGuard Risk Score" stroke="#06b6d4" strokeWidth={2.5} />
                <Line type="monotone" dataKey="open_findings" name="Open Findings" stroke="#fb923c" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Asset Risk Ranking Table */}
      <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 overflow-x-auto">
        <h2 className="text-sm font-semibold text-slate-200 mb-3">Asset Risk Priority Ranking</h2>
        <table className="w-full text-sm text-left">
          <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
            <tr>
              <th className="py-3 pr-3">Rank</th>
              <th className="py-3 pr-3">Asset</th>
              <th className="py-3 pr-3">Business Criticality</th>
              <th className="py-3 pr-3">Open / Total Vulns</th>
              <th className="py-3 pr-3">Critical / High</th>
              <th className="py-3 pr-3">Risk Tier</th>
              <th className="py-3 text-right">Risk Priority Score</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e2d4a]/60">
            {data.asset_risk_ranking.map((a, idx) => (
              <tr key={a.asset_id} className="hover:bg-slate-800/30">
                <td className="py-3 pr-3 text-slate-400">#{idx + 1}</td>
                <td className="py-3 pr-3">
                  <div className="font-semibold text-white">{a.asset_name}</div>
                  <div className="text-xs font-mono text-slate-400">{a.ip_or_hostname} ({a.asset_type})</div>
                </td>
                <td className="py-3 pr-3"><Badge className={severityBadgeClass(a.business_criticality)}>{a.business_criticality}</Badge></td>
                <td className="py-3 pr-3 text-slate-300">{a.open_vulnerabilities} / {a.total_vulnerabilities}</td>
                <td className="py-3 pr-3 text-slate-300">{a.critical_count} Crit / {a.high_count} High</td>
                <td className="py-3 pr-3"><Badge className={severityBadgeClass(a.risk_tier)}>{a.risk_tier}</Badge></td>
                <td className="py-3 text-right font-bold text-cyan-300">{a.risk_priority_score} / 100</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
