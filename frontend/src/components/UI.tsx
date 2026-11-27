import React from 'react';
import { AlertTriangle, CheckCircle2, Info, XCircle, Loader2, ShieldAlert } from 'lucide-react';

export const Badge: React.FC<{ children: React.ReactNode; className?: string }> = ({
  children,
  className = 'bg-slate-700/30 text-slate-300 border-slate-600/40',
}) => (
  <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${className}`}>
    {children}
  </span>
);

export const LoadingState: React.FC<{ label?: string }> = ({ label = 'Loading security telemetry...' }) => (
  <div className="flex flex-col items-center justify-center py-16 text-slate-400 gap-3">
    <Loader2 className="w-8 h-8 animate-spin text-cyan-400" />
    <p className="text-sm">{label}</p>
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="flex flex-col items-center justify-center py-14 px-6 text-center bg-[#0c1526]/70 border border-[#1e2d4a] rounded-xl">
    <ShieldAlert className="w-10 h-10 text-cyan-400/70 mb-3" />
    <h3 className="text-base font-semibold text-slate-100">{title}</h3>
    <p className="text-sm text-slate-400 mt-1 max-w-md">{description}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
);

export const AlertBanner: React.FC<{
  type: 'error' | 'success' | 'info' | 'warning';
  message: string;
  onClose?: () => void;
}> = ({ type, message, onClose }) => {
  const styles = {
    error: 'bg-rose-950/60 border-rose-500/40 text-rose-200',
    success: 'bg-emerald-950/60 border-emerald-500/40 text-emerald-200',
    warning: 'bg-amber-950/60 border-amber-500/40 text-amber-200',
    info: 'bg-cyan-950/60 border-cyan-500/40 text-cyan-200',
  }[type];

  const Icon = {
    error: XCircle,
    success: CheckCircle2,
    warning: AlertTriangle,
    info: Info,
  }[type];

  return (
    <div className={`flex items-start justify-between gap-3 px-4 py-3 rounded-lg border text-sm ${styles}`}>
      <div className="flex items-start gap-2.5">
        <Icon className="w-4 h-4 mt-0.5 shrink-0" />
        <span>{message}</span>
      </div>
      {onClose && (
        <button onClick={onClose} className="text-xs opacity-75 hover:opacity-100 underline shrink-0">
          Dismiss
        </button>
      )}
    </div>
  );
};

export const ConfirmDialog: React.FC<{
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  loading?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}> = ({ open, title, message, confirmLabel = 'Confirm Delete', loading, onConfirm, onCancel }) => {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="bg-[#0f1a2e] border border-[#1e2d4a] rounded-xl max-w-md w-full p-6 shadow-2xl">
        <div className="flex items-center gap-3 text-rose-400 mb-3">
          <AlertTriangle className="w-6 h-6 shrink-0" />
          <h3 className="text-lg font-semibold text-slate-100">{title}</h3>
        </div>
        <p className="text-sm text-slate-300 leading-relaxed">{message}</p>
        <div className="flex justify-end gap-3 mt-6">
          <button
            onClick={onCancel}
            disabled={loading}
            className="px-4 py-2 text-sm rounded-lg border border-slate-700 text-slate-300 hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            onClick={onConfirm}
            disabled={loading}
            className="px-4 py-2 text-sm rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-medium disabled:opacity-50"
          >
            {loading ? 'Processing...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
};

export const Pagination: React.FC<{
  page: number;
  limit: number;
  total: number;
  onPageChange: (next: number) => void;
}> = ({ page, limit, total, onPageChange }) => {
  const totalPages = Math.max(1, Math.ceil(total / limit));
  if (total <= limit && page === 1) return null;
  return (
    <div className="flex items-center justify-between text-xs text-slate-400 pt-3">
      <span>
        Showing page <strong className="text-slate-200">{page}</strong> of{' '}
        <strong className="text-slate-200">{totalPages}</strong> ({total} total records)
      </span>
      <div className="flex items-center gap-2">
        <button
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
          className="px-3 py-1.5 rounded border border-[#1e2d4a] bg-[#0c1526] hover:bg-slate-800 disabled:opacity-40"
        >
          Previous
        </button>
        <button
          disabled={page >= totalPages}
          onClick={() => onPageChange(page + 1)}
          className="px-3 py-1.5 rounded border border-[#1e2d4a] bg-[#0c1526] hover:bg-slate-800 disabled:opacity-40"
        >
          Next
        </button>
      </div>
    </div>
  );
};
