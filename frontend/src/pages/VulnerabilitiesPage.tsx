import React, { useEffect, useState } from 'react';
import { Plus, Upload, Search, Eye, Trash2 } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { Asset, Vulnerability } from '../types';
import { useAuth } from '../hooks/useAuth';
import { AlertBanner, Badge, ConfirmDialog, EmptyState, LoadingState, Pagination } from '../components/UI';
import { formatDate, severityBadgeClass, statusBadgeClass } from '../utils/format';

export const VulnerabilitiesPage: React.FC = () => {
  const { canWrite } = useAuth();
  const [vulns, setVulns] = useState<Vulnerability[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [modalOpen, setModalOpen] = useState(false);
  const [detailVuln, setDetailVuln] = useState<Vulnerability | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Vulnerability | null>(null);
  const [saving, setSaving] = useState(false);

  const [form, setForm] = useState({
    title: '',
    cve_id: '',
    description: '',
    asset_id: '',
    cvss_score: '',
    severity: 'Medium',
    remediation_recommendation: '',
    status: 'Open',
  });

  const loadData = async () => {
    setLoading(true);
    setError('');
    try {
      const [vRes, aRes] = await Promise.all([
        api.get('/vulnerabilities', {
          params: {
            page,
            limit: 10,
            search: search || undefined,
            severity: sevFilter || undefined,
            status: statusFilter || undefined,
          },
        }),
        api.get('/assets', { params: { limit: 100 } }),
      ]);
      setVulns(vRes.data.data || []);
      setTotal(vRes.data.total || 0);
      setAssets(aRes.data.data || []);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load vulnerabilities'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [page, sevFilter, statusFilter]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      const cvssVal = form.cvss_score.trim() === '' ? null : Number(form.cvss_score);
      await api.post('/vulnerabilities', {
        title: form.title,
        cve_id: form.cve_id,
        description: form.description,
        asset_id: Number(form.asset_id),
        cvss_score: cvssVal,
        severity: cvssVal === null ? form.severity : undefined,
        remediation_recommendation: form.remediation_recommendation,
        status: form.status,
      });
      setNotice('Vulnerability added successfully.');
      setModalOpen(false);
      setForm({ title: '', cve_id: '', description: '', asset_id: '', cvss_score: '', severity: 'Medium', remediation_recommendation: '', status: 'Open' });
      loadData();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to create vulnerability'));
    } finally {
      setSaving(false);
    }
  };

  const handleStatusChange = async (v: Vulnerability, nextStatus: string) => {
    setError('');
    try {
      await api.put(`/vulnerabilities/${v.id}`, {
        title: v.title,
        cve_id: v.cve_id,
        description: v.description,
        asset_id: v.asset_id,
        cvss_score: v.cvss_score,
        severity: v.severity,
        remediation_recommendation: v.remediation_recommendation,
        status: nextStatus,
      });
      setNotice(`Updated status of "${v.title}" to ${nextStatus}.`);
      loadData();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update status'));
    }
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    setError('');
    setNotice('');
    try {
      const res = await api.post('/vulnerabilities/import', fd);
      setNotice(res.data.message || 'Findings imported.');
      loadData();
    } catch (err) {
      setError(extractErrorMessage(err, 'Import failed'));
    } finally {
      e.target.value = '';
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setSaving(true);
    try {
      await api.delete(`/vulnerabilities/${deleteTarget.id}`);
      setNotice(`Removed vulnerability "${deleteTarget.title}".`);
      setDeleteTarget(null);
      loadData();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to delete vulnerability'));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Vulnerability Assessment</h1>
          <p className="text-sm text-slate-400">
            Track CVSS-scored &amp; unrated findings, import CSV/JSON/Greenbone OpenVAS reports, and manage remediation state
          </p>
        </div>
        {canWrite && (
          <div className="flex flex-wrap gap-2.5">
            <label className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#111c32] hover:bg-slate-800 border border-[#1e2d4a] text-sm text-cyan-300 cursor-pointer">
              <Upload className="w-4 h-4" />
              Import CSV / JSON / OpenVAS XML
              <input type="file" accept=".csv,.json,.xml" onChange={handleImportFile} className="hidden" />
            </label>
            <button
              onClick={() => {
                setForm((f) => ({ ...f, asset_id: assets[0] ? String(assets[0].id) : '' }));
                setModalOpen(true);
              }}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-medium"
            >
              <Plus className="w-4 h-4" />
              Add Vulnerability
            </button>
          </div>
        )}
      </div>

      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      {notice && <AlertBanner type="success" message={notice} onClose={() => setNotice('')} />}

      <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && (setPage(1), loadData())}
            placeholder="Search by title, CVE ID, or description..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white"
          />
        </div>
        <select value={sevFilter} onChange={(e) => { setPage(1); setSevFilter(e.target.value); }} className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-slate-200">
          <option value="">All Severities</option>
          {['Critical', 'High', 'Medium', 'Low', 'None', 'Unknown'].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select value={statusFilter} onChange={(e) => { setPage(1); setStatusFilter(e.target.value); }} className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-slate-200">
          <option value="">All Statuses</option>
          {['Open', 'In Progress', 'Resolved', 'Accepted Risk'].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <button onClick={() => { setPage(1); loadData(); }} className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-white">
          Search
        </button>
      </div>

      {loading ? (
        <LoadingState />
      ) : vulns.length === 0 ? (
        <EmptyState title="No vulnerabilities found" description="Import a scan report or log a manual vulnerability finding." />
      ) : (
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
              <tr>
                <th className="py-3 pr-3">Finding</th>
                <th className="py-3 pr-3">Asset</th>
                <th className="py-3 pr-3">CVSS</th>
                <th className="py-3 pr-3">Severity</th>
                <th className="py-3 pr-3">Status</th>
                <th className="py-3 pr-3">Source</th>
                <th className="py-3 pr-3">Detected</th>
                <th className="py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {vulns.map((v) => (
                <tr key={v.id} className="hover:bg-slate-800/30">
                  <td className="py-3 pr-3">
                    <div className="font-semibold text-white">{v.title}</div>
                    <div className="text-xs font-mono text-slate-400">{v.cve_id || 'No CVE ID'}</div>
                  </td>
                  <td className="py-3 pr-3 text-slate-300">{v.asset?.name || `Asset #${v.asset_id}`}</td>
                  <td className="py-3 pr-3 font-mono text-xs">
                    {v.cvss_score !== null ? (
                      <span className="text-cyan-300 font-semibold">{v.cvss_score.toFixed(1)}</span>
                    ) : (
                      <span className="text-slate-500 italic">Unrated (N/A)</span>
                    )}
                  </td>
                  <td className="py-3 pr-3"><Badge className={severityBadgeClass(v.severity)}>{v.severity}</Badge></td>
                  <td className="py-3 pr-3">
                    {canWrite ? (
                      <select
                        value={v.status}
                        onChange={(e) => handleStatusChange(v, e.target.value)}
                        className="px-2 py-1 rounded bg-[#070e1c] border border-[#1e2d4a] text-xs text-slate-200"
                      >
                        {['Open', 'In Progress', 'Resolved', 'Accepted Risk'].map((st) => <option key={st} value={st}>{st}</option>)}
                      </select>
                    ) : (
                      <Badge className={statusBadgeClass(v.status)}>{v.status}</Badge>
                    )}
                  </td>
                  <td className="py-3 pr-3 text-xs text-slate-400">{v.source}</td>
                  <td className="py-3 pr-3 text-xs text-slate-400">{formatDate(v.detection_date)}</td>
                  <td className="py-3 text-right whitespace-nowrap space-x-1">
                    <button onClick={() => setDetailVuln(v)} className="p-1.5 rounded hover:bg-slate-700 text-cyan-300" title="View Details"><Eye className="w-4 h-4" /></button>
                    {canWrite && (
                      <button onClick={() => setDeleteTarget(v)} className="p-1.5 rounded hover:bg-rose-950 text-rose-400" title="Delete"><Trash2 className="w-4 h-4" /></button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pagination page={page} limit={10} total={total} onPageChange={setPage} />
        </div>
      )}

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="bg-[#0f1a2e] border border-[#1e2d4a] rounded-xl max-w-lg w-full p-6 max-h-[90vh] overflow-y-auto">
            <h2 className="text-lg font-semibold text-white mb-4">Add Vulnerability Finding</h2>
            <form onSubmit={handleCreate} className="space-y-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Title *</label>
                <input required value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">CVE ID (Optional)</label>
                  <input value={form.cve_id} onChange={(e) => setForm({ ...form, cve_id: e.target.value })} placeholder="CVE-2024-..." className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Affected Asset *</label>
                  <select required value={form.asset_id} onChange={(e) => setForm({ ...form, asset_id: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white">
                    {assets.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.ip_or_hostname})</option>)}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">CVSS Score (0.0–10.0, leave blank if unrated)</label>
                  <input type="number" step="0.1" min="0" max="10" value={form.cvss_score} onChange={(e) => setForm({ ...form, cvss_score: e.target.value })} placeholder="Leave blank if missing" className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Manual Severity (used only if CVSS blank)</label>
                  <select disabled={form.cvss_score.trim() !== ''} value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white disabled:opacity-50">
                    {['Critical', 'High', 'Medium', 'Low', 'Unknown'].map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Description</label>
                <textarea rows={2} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Remediation Recommendation</label>
                <textarea rows={2} value={form.remediation_recommendation} onChange={(e) => setForm({ ...form, remediation_recommendation: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
              </div>
              <div className="flex justify-end gap-3 pt-2">
                <button type="button" onClick={() => setModalOpen(false)} className="px-4 py-2 rounded-lg border border-slate-700 text-sm text-slate-300">Cancel</button>
                <button type="submit" disabled={saving} className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-medium">{saving ? 'Saving...' : 'Save Finding'}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {detailVuln && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="bg-[#0f1a2e] border border-[#1e2d4a] rounded-xl max-w-xl w-full p-6">
            <div className="flex items-start justify-between gap-3 mb-3">
              <div>
                <h2 className="text-lg font-bold text-white">{detailVuln.title}</h2>
                <p className="text-xs text-cyan-400 font-mono">{detailVuln.cve_id || 'Unassigned CVE'} • {detailVuln.asset?.name}</p>
              </div>
              <Badge className={severityBadgeClass(detailVuln.severity)}>{detailVuln.severity}</Badge>
            </div>
            <div className="space-y-3 text-sm text-slate-300">
              <div><strong className="text-slate-100">CVSS Score:</strong> {detailVuln.cvss_score !== null ? detailVuln.cvss_score.toFixed(1) : 'Missing / Unrated (not invented)'}</div>
              <div><strong className="text-slate-100">Description:</strong> {detailVuln.description || '—'}</div>
              <div><strong className="text-slate-100">Remediation:</strong> {detailVuln.remediation_recommendation || '—'}</div>
            </div>
            <div className="flex justify-end mt-5">
              <button onClick={() => setDetailVuln(null)} className="px-4 py-2 rounded-lg bg-slate-800 text-sm text-white">Close</button>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={!!deleteTarget}
        title="Delete Vulnerability"
        message={`Delete "${deleteTarget?.title}"?`}
        loading={saving}
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
};
