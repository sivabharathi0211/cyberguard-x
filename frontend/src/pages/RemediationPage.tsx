import React, { useEffect, useState } from 'react';
import { Plus, Pencil, Clock, CheckCircle2 } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { Asset, RemediationTask, Vulnerability } from '../types';
import { useAuth } from '../hooks/useAuth';
import { AlertBanner, Badge, EmptyState, LoadingState, Pagination } from '../components/UI';
import { formatDate, severityBadgeClass, statusBadgeClass } from '../utils/format';

export const RemediationPage: React.FC = () => {
  const { canWrite } = useAuth();
  const [tasks, setTasks] = useState<RemediationTask[]>([]);
  const [summary, setSummary] = useState({ open: 0, in_progress: 0, resolved: 0, accepted_risk: 0, overdue: 0, total: 0 });
  const [assets, setAssets] = useState<Asset[]>([]);
  const [vulns, setVulns] = useState<Vulnerability[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState('');
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<RemediationTask | null>(null);
  const [saving, setSaving] = useState(false);

  const [form, setForm] = useState({
    title: '',
    description: '',
    vulnerability_id: '',
    asset_id: '',
    assigned_to: '',
    due_date: '',
    status: 'Open',
    priority: 'High',
    notes: '',
  });

  const loadData = async () => {
    setLoading(true);
    setError('');
    try {
      const [tRes, aRes, vRes] = await Promise.all([
        api.get('/remediation', {
          params: { page, limit: 10, status: statusFilter || undefined, overdue: overdueOnly ? 'true' : undefined },
        }),
        api.get('/assets', { params: { limit: 100 } }),
        api.get('/vulnerabilities', { params: { limit: 100 } }),
      ]);
      setTasks(tRes.data.data || []);
      setTotal(tRes.data.total || 0);
      if (tRes.data.summary) setSummary(tRes.data.summary);
      setAssets(aRes.data.data || []);
      setVulns(vRes.data.data || []);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load remediation tasks'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [page, statusFilter, overdueOnly]);

  const openCreate = () => {
    setEditing(null);
    setForm({ title: '', description: '', vulnerability_id: '', asset_id: '', assigned_to: '', due_date: '', status: 'Open', priority: 'High', notes: '' });
    setModalOpen(true);
  };

  const openEdit = (t: RemediationTask) => {
    setEditing(t);
    setForm({
      title: t.title,
      description: t.description,
      vulnerability_id: t.vulnerability_id ? String(t.vulnerability_id) : '',
      asset_id: t.asset_id ? String(t.asset_id) : '',
      assigned_to: t.assigned_to,
      due_date: t.due_date ? t.due_date.slice(0, 10) : '',
      status: t.status,
      priority: t.priority,
      notes: t.notes,
    });
    setModalOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError('');
    setNotice('');
    const payload = {
      title: form.title,
      description: form.description,
      vulnerability_id: form.vulnerability_id ? Number(form.vulnerability_id) : null,
      asset_id: form.asset_id ? Number(form.asset_id) : null,
      assigned_to: form.assigned_to,
      due_date: form.due_date,
      status: form.status,
      priority: form.priority,
      notes: form.notes,
    };
    try {
      if (editing) {
        await api.put(`/remediation/${editing.id}`, payload);
        setNotice(`Updated task "${form.title}".`);
      } else {
        await api.post('/remediation', payload);
        setNotice(`Created remediation task "${form.title}".`);
      }
      setModalOpen(false);
      loadData();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to save remediation task'));
    } finally {
      setSaving(false);
    }
  };

  const isOverdue = (t: RemediationTask) =>
    (t.status === 'Open' || t.status === 'In Progress') && t.due_date && new Date(t.due_date).getTime() < Date.now();

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Remediation Management</h1>
          <p className="text-sm text-slate-400">Assign remediation owners, track SLAs, manage overdue tasks, and close findings</p>
        </div>
        {canWrite && (
          <button onClick={openCreate} className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-medium">
            <Plus className="w-4 h-4" />
            Create Remediation Task
          </button>
        )}
      </div>

      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      {notice && <AlertBanner type="success" message={notice} onClose={() => setNotice('')} />}

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4">
          <div className="text-xs text-slate-400">Open</div>
          <div className="text-2xl font-bold text-rose-400 mt-1">{summary.open}</div>
        </div>
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4">
          <div className="text-xs text-slate-400">In Progress</div>
          <div className="text-2xl font-bold text-cyan-400 mt-1">{summary.in_progress}</div>
        </div>
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex items-center justify-between">
          <div>
            <div className="text-xs text-slate-400">Completed</div>
            <div className="text-2xl font-bold text-emerald-400 mt-1">{summary.resolved}</div>
          </div>
          <CheckCircle2 className="w-5 h-5 text-emerald-400/70" />
        </div>
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4">
          <div className="text-xs text-slate-400">Accepted Risk</div>
          <div className="text-2xl font-bold text-indigo-300 mt-1">{summary.accepted_risk}</div>
        </div>
        <div className="bg-[#0c1526] border border-rose-500/35 rounded-xl p-4 flex items-center justify-between">
          <div>
            <div className="text-xs text-rose-300">Overdue Tasks</div>
            <div className="text-2xl font-bold text-rose-400 mt-1">{summary.overdue}</div>
          </div>
          <Clock className="w-5 h-5 text-rose-400/80" />
        </div>
      </div>

      <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex flex-wrap items-center gap-3">
        <select value={statusFilter} onChange={(e) => { setPage(1); setStatusFilter(e.target.value); }} className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-slate-200">
          <option value="">All Statuses</option>
          {['Open', 'In Progress', 'Resolved', 'Accepted Risk'].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <label className="flex items-center gap-2 text-sm text-slate-300 cursor-pointer">
          <input type="checkbox" checked={overdueOnly} onChange={(e) => { setPage(1); setOverdueOnly(e.target.checked); }} />
          Show Overdue Tasks Only
        </label>
      </div>

      {loading ? (
        <LoadingState />
      ) : tasks.length === 0 ? (
        <EmptyState title="No remediation tasks found" description="Create a remediation task to assign ownership and track resolution." />
      ) : (
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
              <tr>
                <th className="py-3 pr-3">Task</th>
                <th className="py-3 pr-3">Assignee</th>
                <th className="py-3 pr-3">Priority</th>
                <th className="py-3 pr-3">Status</th>
                <th className="py-3 pr-3">Due Date</th>
                <th className="py-3 pr-3">Notes</th>
                <th className="py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {tasks.map((t) => (
                <tr key={t.id} className="hover:bg-slate-800/30">
                  <td className="py-3 pr-3">
                    <div className="font-semibold text-white">{t.title}</div>
                    <div className="text-xs text-slate-400">{t.asset?.name || 'General'}</div>
                  </td>
                  <td className="py-3 pr-3 text-slate-200">{t.assigned_to}</td>
                  <td className="py-3 pr-3"><Badge className={severityBadgeClass(t.priority)}>{t.priority}</Badge></td>
                  <td className="py-3 pr-3"><Badge className={statusBadgeClass(t.status)}>{t.status}</Badge></td>
                  <td className="py-3 pr-3 text-xs">
                    <span className={isOverdue(t) ? 'text-rose-400 font-semibold' : 'text-slate-300'}>
                      {formatDate(t.due_date)} {isOverdue(t) ? '(Overdue)' : ''}
                    </span>
                  </td>
                  <td className="py-3 pr-3 text-xs text-slate-400 max-w-xs truncate">{t.notes || '—'}</td>
                  <td className="py-3 text-right">
                    {canWrite && (
                      <button onClick={() => openEdit(t)} className="p-1.5 rounded hover:bg-slate-700 text-cyan-300" title="Edit Task">
                        <Pencil className="w-4 h-4" />
                      </button>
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
            <h2 className="text-lg font-semibold text-white mb-4">{editing ? 'Update Remediation Task' : 'Create Remediation Task'}</h2>
            <form onSubmit={handleSave} className="space-y-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Task Title *</label>
                <input required value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Assigned To *</label>
                  <input required value={form.assigned_to} onChange={(e) => setForm({ ...form, assigned_to: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Due Date</label>
                  <input type="date" value={form.due_date} onChange={(e) => setForm({ ...form, due_date: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Priority</label>
                  <select value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white">
                    {['Critical', 'High', 'Medium', 'Low'].map((p) => <option key={p} value={p}>{p}</option>)}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Status</label>
                  <select value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white">
                    {['Open', 'In Progress', 'Resolved', 'Accepted Risk'].map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Linked Asset</label>
                  <select value={form.asset_id} onChange={(e) => setForm({ ...form, asset_id: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white">
                    <option value="">None</option>
                    {assets.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Linked Vulnerability</label>
                  <select value={form.vulnerability_id} onChange={(e) => setForm({ ...form, vulnerability_id: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white">
                    <option value="">None</option>
                    {vulns.map((v) => <option key={v.id} value={v.id}>{v.title}</option>)}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Remediation Notes</label>
                <textarea rows={3} value={form.notes} onChange={(e) => setForm({ ...form, notes: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
              </div>
              <div className="flex justify-end gap-3 pt-2">
                <button type="button" onClick={() => setModalOpen(false)} className="px-4 py-2 rounded-lg border border-slate-700 text-sm text-slate-300">Cancel</button>
                <button type="submit" disabled={saving} className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-medium">{saving ? 'Saving...' : 'Save Task'}</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
