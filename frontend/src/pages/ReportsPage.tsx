import React, { useEffect, useState } from 'react';
import { FileText, Download, PlusCircle } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { ReportRecord } from '../types';
import { useAuth } from '../hooks/useAuth';
import { AlertBanner, Badge, EmptyState, LoadingState } from '../components/UI';
import { formatDateTime } from '../utils/format';

export const ReportsPage: React.FC = () => {
  const { canWrite } = useAuth();
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [reportTypes, setReportTypes] = useState<string[]>([]);
  const [selectedType, setSelectedType] = useState('Executive Security Summary');
  const [selectedFormat, setSelectedFormat] = useState<'PDF' | 'CSV'>('PDF');
  const [customTitle, setCustomTitle] = useState('');
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const loadReports = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/reports');
      setReports(res.data.data || []);
      const types: string[] = res.data.report_types || [];
      setReportTypes(types);
      if (types.length > 0 && !types.includes(selectedType)) {
        setSelectedType(types[0]);
      }
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load reports'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadReports();
  }, []);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    setError('');
    setNotice('');
    try {
      const res = await api.post('/reports/generate', {
        report_type: selectedType,
        format: selectedFormat,
        title: customTitle.trim() || undefined,
      });
      setNotice(`Generated ${selectedFormat} report "${res.data.data.title}".`);
      setCustomTitle('');
      loadReports();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to generate report'));
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (rec: ReportRecord) => {
    try {
      const res = await api.get(`/reports/${rec.id}/download`, { responseType: 'blob' });
      const blob = new Blob([res.data], {
        type: rec.format === 'PDF' ? 'application/pdf' : 'text/csv;charset=utf-8;',
      });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', rec.file_name);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to download report'));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Security Reports</h1>
        <p className="text-sm text-slate-400">
          Generate and export live database-backed PDF and CSV security reports
        </p>
      </div>

      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      {notice && <AlertBanner type="success" message={notice} onClose={() => setNotice('')} />}

      {canWrite && (
        <form onSubmit={handleGenerate} className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Report Template</label>
            <select
              value={selectedType}
              onChange={(e) => setSelectedType(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white"
            >
              {reportTypes.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Export Format</label>
            <select
              value={selectedFormat}
              onChange={(e) => setSelectedFormat(e.target.value as 'PDF' | 'CSV')}
              className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white"
            >
              <option value="PDF">PDF Document</option>
              <option value="CSV">CSV Spreadsheet</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Custom Title (Optional)</label>
            <input
              value={customTitle}
              onChange={(e) => setCustomTitle(e.target.value)}
              placeholder="e.g. Monthly SOC Posture Brief"
              className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white"
            />
          </div>
          <button
            type="submit"
            disabled={generating}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-semibold disabled:opacity-50"
          >
            <PlusCircle className="w-4 h-4" />
            {generating ? 'Generating...' : 'Generate Report'}
          </button>
        </form>
      )}

      {loading ? (
        <LoadingState />
      ) : reports.length === 0 ? (
        <EmptyState title="No reports generated yet" description="Choose a report template above to compile live database findings into PDF or CSV." />
      ) : (
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
              <tr>
                <th className="py-3 pr-3">Report Title</th>
                <th className="py-3 pr-3">Template</th>
                <th className="py-3 pr-3">Format</th>
                <th className="py-3 pr-3">Author</th>
                <th className="py-3 pr-3">Generated At</th>
                <th className="py-3 text-right">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {reports.map((r) => (
                <tr key={r.id} className="hover:bg-slate-800/30">
                  <td className="py-3 pr-3 flex items-center gap-2 font-medium text-white">
                    <FileText className="w-4 h-4 text-cyan-400 shrink-0" />
                    {r.title}
                  </td>
                  <td className="py-3 pr-3 text-slate-300">{r.report_type}</td>
                  <td className="py-3 pr-3">
                    <Badge className={r.format === 'PDF' ? 'bg-rose-500/15 text-rose-300 border-rose-500/40' : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'}>
                      {r.format}
                    </Badge>
                  </td>
                  <td className="py-3 pr-3 text-slate-300">{r.generated_by_name}</td>
                  <td className="py-3 pr-3 text-xs text-slate-400">{formatDateTime(r.created_at)}</td>
                  <td className="py-3 text-right">
                    <button
                      onClick={() => handleDownload(r)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#111c32] hover:bg-slate-800 border border-[#1e2d4a] text-xs text-cyan-300"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Download
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
