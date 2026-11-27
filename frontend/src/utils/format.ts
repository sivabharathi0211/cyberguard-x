export function formatDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: '2-digit' });
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function severityBadgeClass(sev: string): string {
  switch (sev) {
    case 'Critical':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
    case 'High':
      return 'bg-orange-500/15 text-orange-300 border-orange-500/40';
    case 'Medium':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    case 'Low':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/40';
    case 'None':
      return 'bg-slate-600/20 text-slate-300 border-slate-600/40';
    default:
      return 'bg-slate-700/30 text-slate-300 border-slate-600/40';
  }
}

export function statusBadgeClass(status: string): string {
  switch (status) {
    case 'Completed':
    case 'Detected':
    case 'Resolved':
    case 'Success':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
    case 'In Progress':
    case 'Pending':
      return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40';
    case 'Accepted Risk':
      return 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40';
    case 'Missed':
    case 'Blocked':
    case 'Denied':
    case 'Failure':
    case 'Open':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
    default:
      return 'bg-slate-700/30 text-slate-300 border-slate-600/40';
  }
}
