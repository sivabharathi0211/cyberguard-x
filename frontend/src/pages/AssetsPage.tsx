import React, { useEffect, useState } from 'react';
import { Plus, Search, Eye, Pencil, Trash2, Radar, Upload, CheckCircle2 } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { Asset, Vulnerability } from '../types';
import { useAuth } from '../hooks/useAuth';
import { AlertBanner, Badge, ConfirmDialog, EmptyState, LoadingState, Pagination } from '../components/UI';
import { formatDate, severityBadgeClass } from '../utils/format';

const ASSET_TYPES = ['Server', 'Workstation', 'Network Device', 'Database', 'Web Application', 'Cloud Asset'] as const;
const CRITICALITIES = ['Critical', 'High', 'Medium', 'Low'] as const;

export const AssetsPage: React.FC = () => {
  const { canWrite } = useAuth();
  const [assets, setAssets] = useState<Asset[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [critFilter, setCritFilter] = useState('');
  const [sortBy, setSortBy] = useState('created_at');
  const [order, setOrder] = useState<'asc' | 'desc'>('desc');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [nmapAvailable, setNmapAvailable] = useState(false);
  const [nmapTarget, setNmapTarget] = useState('127.0.0.1');
  const [nmapAuthorised, setNmapAuthorised] = useState(false);
  const [scanning, setScanning] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Asset | null>(null);
  const [detailAsset, setDetailAsset] = useState<{ asset: Asset; vulns: Vulnerability[]; riskScore: number } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Asset | null>(null);
  const [saving, setSaving] = useState(false);

  const [form, setForm] = useState({
    name: '',
    ip_or_hostname: '',
    asset_type: 'Server',
    operating_system: '',
    environment: 'Production',
    owner: '',
    business_criticality: 'Medium',
    is_authorised_lab: false,
    description: '',
  });

  const loadAssets = async () => {
    setLoading(true);
    setError('');
    try {
      const [res, scanRes] = await Promise.all([
        api.get('/assets', {
          params: {
            page,
            limit: 10,
            search: search || undefined,
            asset_type: typeFilter || undefined,
            criticality: critFilter || undefined,
            sort_by: sortBy,
            order,
          },
        }),
        api.get('/scans'),
      ]);
      setAssets(res.data.data || []);
      setTotal(res.data.total || 0);
      setNmapAvailable(!!scanRes.data.nmap_available);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load assets'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAssets();
  }, [page, typeFilter, critFilter, sortBy, order]);

  const openCreate = () => {
    setEditing(null);
    setForm({
      name: '',
      ip_or_hostname: '',
      asset_type: 'Server',
      operating_system: '',
      environment: 'Production',
      owner: '',
      business_criticality: 'Medium',
      is_authorised_lab: false,
      description: '',
    });
    setModalOpen(true);
  };

  const openEdit = (a: Asset) => {
    setEditing(a);
    setForm({
      name: a.name,
      ip_or_hostname: a.ip_or_hostname,
      asset_type: a.asset_type,
      operating_system: a.operating_system,
      environment: a.environment,
      owner: a.owner,
      business_criticality: a.business_criticality,
      is_authorised_lab: a.is_authorised_lab,
      description: a.description,
    });
    setModalOpen(true);
  };

  const openDetail = async (a: Asset) => {
    try {
      const res = await api.get(`/assets/${a.id}`);
      setDetailAsset({
        asset: res.data.data,
        vulns: res.data.vulnerabilities || [],
        riskScore: res.data.risk_summary?.risk_priority_score ?? 0,
      });
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load asset details'));
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      if (editing) {
        await api.put(`/assets/${editing.id}`, form);
        setNotice(`Asset "${form.name}" updated.`);
      } else {
        await api.post('/assets', form);
        setNotice(`Asset "${form.name}" added to inventory.`);
      }
      setModalOpen(false);
      loadAssets();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to save asset'));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setSaving(true);
    try {
      await api.delete(`/assets/${deleteTarget.id}`);
      setNotice(`Asset "${deleteTarget.name}" removed.`);
      setDeleteTarget(null);
      loadAssets();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to delete asset'));
    } finally {
      setSaving(false);
    }
  };

  const handleRunNmap = async () => {
    setScanning(true);
    setError('');
    setNotice('');
    try {
      const res = await api.post('/scans/import', { target: nmapTarget, authorised: nmapAuthorised });
      setNotice(res.data.scan?.summary || 'Authorised Nmap discovery completed.');
      loadAssets();
    } catch (err) {
      setError(extractErrorMessage(err, 'Nmap discovery unavailable or failed'));
    } finally {
      setScanning(false);
    }
  };

  const handleUploadNmapXML = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    fd.append('scan_type', 'nmap');
    setError('');
    setNotice('');
    try {
      const res = await api.post('/scans/import', fd);
      setNotice(res.data.scan?.summary || 'Nmap XML imported.');
      loadAssets();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to import Nmap XML'));
    } finally {
      e.target.value = '';
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Asset Management</h1>
          <p className="text-sm text-slate-400">
            Inventory servers, endpoints, cloud nodes, and explicitly authorised lab targets
          </p>
        </div>
        {canWrite && (
          <button
            onClick={openCreate}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white text-sm font-medium"
          >
            <Plus className="w-4 h-4" />
            Add Asset
          </button>
        )}
      </div>

      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      {notice && <AlertBanner type="success" message={notice} onClose={() => setNotice('')} />}

      {/* Authorised Network Discovery Bar */}
      {canWrite && (
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <Radar className="w-5 h-5 text-cyan-400 shrink-0" />
            <div>
              <div className="text-sm font-semibold text-slate-100">
                Authorised Network Discovery (Nmap / XML Import)
              </div>
              <div className="text-xs text-slate-400">
                {nmapAvailable
                  ? 'Local Nmap binary detected. Private RFC1918 / lab targets only.'
                  : 'Nmap binary not detected on host PATH — upload Nmap -oX XML or run in Docker Compose where Nmap is installed.'}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <input
              type="text"
              value={nmapTarget}
              onChange={(e) => setNmapTarget(e.target.value)}
              placeholder="e.g. 10.10.20.0/24"
              className="px-3 py-1.5 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-xs text-white w-40"
            />
            <label className="flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={nmapAuthorised}
                onChange={(e) => setNmapAuthorised(e.target.checked)}
                className="rounded border-slate-600"
              />
              Authorised private target
            </label>
            <button
              onClick={handleRunNmap}
              disabled={scanning || !nmapAvailable || !nmapAuthorised}
              className="px-3 py-1.5 rounded-lg bg-cyan-600/80 hover:bg-cyan-500 text-white text-xs font-medium disabled:opacity-40"
            >
              {scanning ? 'Scanning...' : 'Run Nmap Discovery'}
            </button>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#111c32] hover:bg-slate-800 border border-[#1e2d4a] text-xs text-cyan-300 cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Import Nmap XML
              <input type="file" accept=".xml" onChange={handleUploadNmapXML} className="hidden" />
            </label>
          </div>
        </div>
      )}

      {/* Search & Filters */}
      <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && (setPage(1), loadAssets())}
            placeholder="Search by asset name, IP, hostname, owner..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white"
          />
        </div>
        <select
          value={typeFilter}
          onChange={(e) => { setPage(1); setTypeFilter(e.target.value); }}
          className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-slate-200"
        >
          <option value="">All Asset Types</option>
          {ASSET_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <select
          value={critFilter}
          onChange={(e) => { setPage(1); setCritFilter(e.target.value); }}
          className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-slate-200"
        >
          <option value="">All Criticalities</option>
          {CRITICALITIES.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        <select
          value={`${sortBy}:${order}`}
          onChange={(e) => {
            const [s, o] = e.target.value.split(':');
            setSortBy(s);
            setOrder(o as 'asc' | 'desc');
          }}
          className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-slate-200"
        >
          <option value="created_at:desc">Newest First</option>
          <option value="name:asc">Name (A-Z)</option>
          <option value="business_criticality:asc">Criticality</option>
        </select>
        <button
          onClick={() => { setPage(1); loadAssets(); }}
          className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-white"
        >
          Search
        </button>
      </div>

      {/* Table */}
      {loading ? (
        <LoadingState />
      ) : assets.length === 0 ? (
        <EmptyState
          title="No assets match your filters"
          description="Add your first asset or clear active search filters to view inventoried systems."
        />
      ) : (
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
              <tr>
                <th className="py-3 pr-3">Asset</th>
                <th className="py-3 pr-3">Type</th>
                <th className="py-3 pr-3">OS / Env</th>
                <th className="py-3 pr-3">Owner</th>
                <th className="py-3 pr-3">Criticality</th>
                <th className="py-3 pr-3">Lab Auth</th>
                <th className="py-3 pr-3">Vulns</th>
                <th className="py-3 pr-3">Created</th>
                <th className="py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {assets.map((a) => (
                <tr key={a.id} className="hover:bg-slate-800/30">
                  <td className="py-3 pr-3">
                    <div className="font-semibold text-white">{a.name}</div>
                    <div className="text-xs font-mono text-cyan-400">{a.ip_or_hostname}</div>
                  </td>
                  <td className="py-3 pr-3 text-slate-300">{a.asset_type}</td>
                  <td className="py-3 pr-3">
                    <div className="text-slate-200">{a.operating_system || '—'}</div>
                    <div className="text-xs text-slate-400">{a.environment}</div>
                  </td>
                  <td className="py-3 pr-3 text-slate-300">{a.owner || '—'}</td>
                  <td className="py-3 pr-3">
                    <Badge className={severityBadgeClass(a.business_criticality)}>{a.business_criticality}</Badge>
                  </td>
                  <td className="py-3 pr-3">
                    {a.is_authorised_lab ? (
                      <span className="inline-flex items-center gap-1 text-xs text-emerald-400">
                        <CheckCircle2 className="w-3.5 h-3.5" /> Lab Ready
                      </span>
                    ) : (
                      <span className="text-xs text-slate-500">Protected</span>
                    )}
                  </td>
                  <td className="py-3 pr-3 text-slate-300">{a.vulnerability_count ?? 0}</td>
                  <td className="py-3 pr-3 text-xs text-slate-400">{formatDate(a.created_at)}</td>
                  <td className="py-3 text-right whitespace-nowrap space-x-1">
                    <button onClick={() => openDetail(a)} className="p-1.5 rounded hover:bg-slate-700 text-cyan-300" title="View Details">
                      <Eye className="w-4 h-4" />
                    </button>
                    {canWrite && (
                      <>
                        <button onClick={() => openEdit(a)} className="p-1.5 rounded hover:bg-slate-700 text-slate-300" title="Edit">
                          <Pencil className="w-4 h-4" />
                        </button>
                        <button onClick={() => setDeleteTarget(a)} className="p-1.5 rounded hover:bg-rose-950 text-rose-400" title="Delete">
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pagination page={page} limit={10} total={total} onPageChange={setPage} />
        </div>
      )}

      {/* Create/Edit Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="bg-[#0f1a2e] border border-[#1e2d4a] rounded-xl max-w-lg w-full p-6 max-h-[90vh] overflow-y-auto">
            <h2 className="text-lg font-semibold text-white mb-4">{editing ? 'Edit Asset' : 'Add New Asset'}</h2>
            <form onSubmit={handleSave} className="space-y-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Asset Name *</label>
                  <input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">IP Address or Hostname *</label>
                  <input required value={form.ip_or_hostname} onChange={(e) => setForm({ ...form, ip_or_hostname: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Asset Type *</label>
                  <select value={form.asset_type} onChange={(e) => setForm({ ...form, asset_type: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white">
                    {ASSET_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Business Criticality *</label>
                  <select value={form.business_criticality} onChange={(e) => setForm({ ...form, business_criticality: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white">
                    {CRITICALITIES.map((c) => <option key={c} value={c}>{c}</option>)}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Operating System</label>
                  <input value={form.operating_system} onChange={(e) => setForm({ ...form, operating_system: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Environment</label>
                  <select value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white">
                    <option value="Production">Production</option>
                    <option value="Staging">Staging</option>
                    <option value="Lab">Lab</option>
                    <option value="Development">Development</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Owner</label>
                <input value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Description</label>
                <textarea rows={2} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-300 pt-1">
                <input type="checkbox" checked={form.is_authorised_lab} onChange={(e) => setForm({ ...form, is_authorised_lab: e.target.checked })} />
                Mark as explicitly authorised Lab asset (permits safe simulations; private/lab targets only)
              </label>
              <div className="flex justify-end gap-3 pt-3">
                <button type="button" onClick={() => setModalOpen(false)} className="px-4 py-2 rounded-lg border border-slate-700 text-sm text-slate-300">Cancel</button>
                <button type="submit" disabled={saving} className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-medium">{saving ? 'Saving...' : 'Save Asset'}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Detail Modal */}
      {detailAsset && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="bg-[#0f1a2e] border border-[#1e2d4a] rounded-xl max-w-2xl w-full p-6 max-h-[85vh] overflow-y-auto">
            <div className="flex items-start justify-between mb-4">
              <div>
                <h2 className="text-lg font-bold text-white">{detailAsset.asset.name}</h2>
                <p className="text-xs font-mono text-cyan-400">{detailAsset.asset.ip_or_hostname} • {detailAsset.asset.asset_type}</p>
              </div>
              <span className="px-3 py-1 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-xs font-semibold text-cyan-300">
                CyberGuard Risk Score: {detailAsset.riskScore}/100
              </span>
            </div>
            <p className="text-sm text-slate-300 mb-4">{detailAsset.asset.description || 'No description provided.'}</p>
            <h3 className="text-xs uppercase tracking-wider text-slate-400 font-semibold mb-2">
              Associated Vulnerabilities ({detailAsset.vulns.length})
            </h3>
            {detailAsset.vulns.length === 0 ? (
              <p className="text-sm text-slate-400 py-4">No vulnerabilities linked to this asset.</p>
            ) : (
              <div className="space-y-2">
                {detailAsset.vulns.map((v) => (
                  <div key={v.id} className="p-3 rounded-lg bg-[#08101f] border border-[#1e2d4a] flex items-center justify-between">
                    <div>
                      <div className="text-sm font-medium text-slate-100">{v.title}</div>
                      <div className="text-xs text-slate-400">{v.cve_id || 'No CVE'} • CVSS: {v.cvss_score !== null ? v.cvss_score.toFixed(1) : 'Unrated'}</div>
                    </div>
                    <Badge className={severityBadgeClass(v.severity)}>{v.severity}</Badge>
                  </div>
                ))}
              </div>
            )}
            <div className="flex justify-end mt-5">
              <button onClick={() => setDetailAsset(null)} className="px-4 py-2 rounded-lg bg-slate-800 text-sm text-white">Close</button>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={!!deleteTarget}
        title="Delete Asset"
        message={`Are you sure you want to delete "${deleteTarget?.name}"? Associated vulnerabilities on this asset will also be removed.`}
        loading={saving}
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
};
