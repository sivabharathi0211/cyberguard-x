import React, { useEffect, useState } from 'react';
import { Upload, Radar, CheckCircle2, XCircle, Clock, Info } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { DetectionResult, SecurityEvent } from '../types';
import { useAuth } from '../hooks/useAuth';
import { AlertBanner, Badge, LoadingState } from '../components/UI';
import { formatDateTime, severityBadgeClass, statusBadgeClass } from '../utils/format';

interface DetectionAnalytics {
  total_scenarios: number;
  detected_scenarios: number;
  missed_scenarios: number;
  detection_rate_percent: number;
  average_detection_delay: number | null;
}

export const DetectionsPage: React.FC = () => {
  const { canWrite } = useAuth();
  const [detections, setDetections] = useState<DetectionResult[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [analytics, setAnalytics] = useState<DetectionAnalytics | null>(null);
  const [disclaimer, setDisclaimer] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const loadData = async () => {
    setLoading(true);
    setError('');
    try {
      const [listRes, analyticsRes] = await Promise.all([
        api.get('/detections'),
        api.get('/detections/analytics'),
      ]);
      setDetections(listRes.data.detections || []);
      setEvents(listRes.data.events || []);
      setDisclaimer(listRes.data.disclaimer || '');
      setAnalytics(analyticsRes.data);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load detection validation metrics'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleImportEvents = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    setError('');
    setNotice('');
    try {
      const res = await api.post('/detections/import', fd);
      setNotice(res.data.message || 'Imported security events.');
      loadData();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to import security events'));
    } finally {
      e.target.value = '';
    }
  };

  if (loading) return <LoadingState />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Detection Validation</h1>
          <p className="text-sm text-slate-400">
            Correlate imported SIEM/EDR telemetry batches with synthetic simulation Test IDs
          </p>
        </div>
        {canWrite && (
          <label className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-medium cursor-pointer">
            <Upload className="w-4 h-4" />
            Import Security Events (CSV / JSON)
            <input type="file" accept=".csv,.json" onChange={handleImportEvents} className="hidden" />
          </label>
        )}
      </div>

      <div className="p-4 rounded-xl bg-blue-950/35 border border-blue-500/35 flex items-start gap-3 text-xs text-blue-100">
        <Info className="w-4 h-4 text-blue-300 mt-0.5 shrink-0" />
        <span>
          {disclaimer || 'Detection validation operates on imported CSV/JSON sample security events and does not claim continuous live endpoint or network monitoring.'}
        </span>
      </div>

      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      {notice && <AlertBanner type="success" message={notice} onClose={() => setNotice('')} />}

      {analytics && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
          <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4">
            <div className="text-xs text-slate-400">Total Scenarios</div>
            <div className="text-2xl font-bold text-white mt-1">{analytics.total_scenarios}</div>
          </div>
          <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex items-center justify-between">
            <div>
              <div className="text-xs text-slate-400">Detected</div>
              <div className="text-2xl font-bold text-emerald-400 mt-1">{analytics.detected_scenarios}</div>
            </div>
            <CheckCircle2 className="w-6 h-6 text-emerald-400/70" />
          </div>
          <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex items-center justify-between">
            <div>
              <div className="text-xs text-slate-400">Missed</div>
              <div className="text-2xl font-bold text-rose-400 mt-1">{analytics.missed_scenarios}</div>
            </div>
            <XCircle className="w-6 h-6 text-rose-400/70" />
          </div>
          <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex items-center justify-between">
            <div>
              <div className="text-xs text-slate-400">Detection Rate</div>
              <div className="text-2xl font-bold text-cyan-300 mt-1">{analytics.detection_rate_percent}%</div>
            </div>
            <Radar className="w-6 h-6 text-cyan-400/70" />
          </div>
          <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex items-center justify-between">
            <div>
              <div className="text-xs text-slate-400">Avg Detection Delay</div>
              <div className="text-2xl font-bold text-amber-300 mt-1">
                {analytics.average_detection_delay !== null ? `${analytics.average_detection_delay}s` : 'N/A'}
              </div>
            </div>
            <Clock className="w-6 h-6 text-amber-400/70" />
          </div>
        </div>
      )}

      {/* Validation History */}
      <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 overflow-x-auto">
        <h2 className="text-sm font-semibold text-slate-200 mb-3">Validation History (Matched vs Missed)</h2>
        <table className="w-full text-sm text-left">
          <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
            <tr>
              <th className="py-3 pr-3">Test ID</th>
              <th className="py-3 pr-3">Scenario</th>
              <th className="py-3 pr-3">Expected Event</th>
              <th className="py-3 pr-3">Status</th>
              <th className="py-3 pr-3">Delay</th>
              <th className="py-3 pr-3">Batch</th>
              <th className="py-3">Notes</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e2d4a]/60">
            {detections.map((d) => (
              <tr key={d.id} className="hover:bg-slate-800/30">
                <td className="py-3 pr-3 font-mono text-xs text-cyan-300 font-semibold">{d.test_id}</td>
                <td className="py-3 pr-3 text-slate-100 font-medium">{d.scenario_name}</td>
                <td className="py-3 pr-3 font-mono text-xs text-slate-300">{d.expected_event_type}</td>
                <td className="py-3 pr-3"><Badge className={statusBadgeClass(d.status)}>{d.status}</Badge></td>
                <td className="py-3 pr-3 text-xs text-slate-300">
                  {d.detection_delay_seconds !== null && d.detection_delay_seconds !== undefined
                    ? `${d.detection_delay_seconds}s`
                    : '—'}
                </td>
                <td className="py-3 pr-3 text-xs text-slate-400">{d.import_batch_name || '—'}</td>
                <td className="py-3 text-xs text-slate-400">{d.notes}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Security Event Feed */}
      <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 overflow-x-auto">
        <h2 className="text-sm font-semibold text-slate-200 mb-3">Stored Security Events (Simulated vs Imported)</h2>
        <table className="w-full text-sm text-left">
          <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
            <tr>
              <th className="py-2.5 pr-3">Source</th>
              <th className="py-2.5 pr-3">Test ID</th>
              <th className="py-2.5 pr-3">Event Type</th>
              <th className="py-2.5 pr-3">Severity</th>
              <th className="py-2.5 pr-3">Asset</th>
              <th className="py-2.5 pr-3">Message</th>
              <th className="py-2.5">Timestamp</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e2d4a]/60">
            {events.map((ev) => (
              <tr key={ev.id}>
                <td className="py-2.5 pr-3">
                  <Badge className={ev.source === 'Simulation' ? 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40' : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'}>
                    {ev.source}
                  </Badge>
                </td>
                <td className="py-2.5 pr-3 font-mono text-xs text-cyan-300">{ev.test_id || '—'}</td>
                <td className="py-2.5 pr-3 font-mono text-xs text-slate-200">{ev.event_type}</td>
                <td className="py-2.5 pr-3"><Badge className={severityBadgeClass(ev.severity)}>{ev.severity}</Badge></td>
                <td className="py-2.5 pr-3 text-xs text-slate-300">{ev.asset_label}</td>
                <td className="py-2.5 pr-3 text-xs text-slate-400 max-w-md truncate">{ev.message}</td>
                <td className="py-2.5 text-xs text-slate-500">{formatDateTime(ev.timestamp)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
