import React, { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { AuditLog } from '../types';
import { AlertBanner, Badge, EmptyState, LoadingState, Pagination } from '../components/UI';
import { formatDateTime, statusBadgeClass } from '../utils/format';

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [resultFilter, setResultFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadLogs = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/audit-logs', {
        params: { page, limit: 15, search: search || undefined, result: resultFilter || undefined },
      });
      setLogs(res.data.data || []);
      setTotal(res.data.total || 0);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load audit logs'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadLogs();
  }, [page, resultFilter]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Audit Logs</h1>
        <p className="text-sm text-slate-400">
          Immutable trail of authentication events, inventory edits, scan imports, simulations, and report exports
        </p>
      </div>

      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}

      <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-4 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && (setPage(1), loadLogs())}
            placeholder="Search username, action, resource, or details..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white"
          />
        </div>
        <select value={resultFilter} onChange={(e) => { setPage(1); setResultFilter(e.target.value); }} className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-slate-200">
          <option value="">All Outcomes</option>
          <option value="Success">Success</option>
          <option value="Failure">Failure</option>
          <option value="Denied">Denied</option>
        </select>
        <button onClick={() => { setPage(1); loadLogs(); }} className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-white">
          Search
        </button>
      </div>

      {loading ? (
        <LoadingState />
      ) : logs.length === 0 ? (
        <EmptyState title="No audit logs found" description="No activity entries match your search filters." />
      ) : (
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
              <tr>
                <th className="py-3 pr-3">Timestamp</th>
                <th className="py-3 pr-3">User</th>
                <th className="py-3 pr-3">Action</th>
                <th className="py-3 pr-3">Resource</th>
                <th className="py-3 pr-3">Details</th>
                <th className="py-3 pr-3">Outcome</th>
                <th className="py-3">Source IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3 text-xs text-slate-400 whitespace-nowrap">{formatDateTime(l.created_at)}</td>
                  <td className="py-2.5 pr-3 font-medium text-cyan-300">{l.username}</td>
                  <td className="py-2.5 pr-3 font-mono text-xs text-slate-200">{l.action}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{l.resource} ({l.resource_id})</td>
                  <td className="py-2.5 pr-3 text-xs text-slate-300 max-w-md">{l.details}</td>
                  <td className="py-2.5 pr-3"><Badge className={statusBadgeClass(l.result)}>{l.result}</Badge></td>
                  <td className="py-2.5 font-mono text-xs text-slate-400">{l.ip_address}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pagination page={page} limit={15} total={total} onPageChange={setPage} />
        </div>
      )}
    </div>
  );
};
