import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Lock, User as UserIcon, AlertCircle } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { extractErrorMessage } from '../services/api';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(username.trim(), password);
      navigate('/');
    } catch (err) {
      setError(extractErrorMessage(err, 'Authentication failed'));
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemo = (u: string, p: string) => {
    setUsername(u);
    setPassword(p);
  };

  return (
    <div className="min-h-screen bg-[#060c18] flex items-center justify-center p-4 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_right,rgba(6,182,212,0.12),transparent_45%),radial-gradient(circle_at_bottom_left,rgba(59,130,246,0.12),transparent_45%)]" />
      <div className="relative z-10 w-full max-w-md bg-[#0c1526] border border-[#1e2d4a] rounded-2xl p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/25">
            <Shield className="w-6 h-6 text-white" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-wider text-white">CYBERGUARD X</h1>
            <p className="text-xs text-cyan-400">Integrated Cyber Defence &amp; Validation Suite</p>
          </div>
        </div>

        {error && (
          <div className="mb-4 flex items-start gap-2.5 p-3 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-200 text-sm">
            <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Username</label>
            <div className="relative">
              <UserIcon className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Enter username"
                className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold text-sm shadow-lg shadow-cyan-500/20 disabled:opacity-50 transition-all"
          >
            {submitting ? 'Authenticating...' : 'Sign In to SOC Console'}
          </button>
        </form>

        <div className="mt-6 pt-5 border-t border-[#1e2d4a]">
          <div className="text-[11px] uppercase tracking-wider text-slate-400 mb-2.5 font-semibold">
            Demo Accounts (Local Evaluation Only)
          </div>
          <div className="grid grid-cols-3 gap-2">
            <button
              type="button"
              onClick={() => fillDemo('admin', 'CyberGuard@2026!')}
              className="px-2.5 py-2 rounded-lg bg-[#111c32] hover:bg-slate-800 border border-[#1e2d4a] text-left"
            >
              <div className="text-xs font-semibold text-cyan-300">Admin</div>
              <div className="text-[10px] text-slate-400 truncate">admin</div>
            </button>
            <button
              type="button"
              onClick={() => fillDemo('analyst', 'Analyst@2026!')}
              className="px-2.5 py-2 rounded-lg bg-[#111c32] hover:bg-slate-800 border border-[#1e2d4a] text-left"
            >
              <div className="text-xs font-semibold text-blue-300">Analyst</div>
              <div className="text-[10px] text-slate-400 truncate">analyst</div>
            </button>
            <button
              type="button"
              onClick={() => fillDemo('viewer', 'Viewer@2026!')}
              className="px-2.5 py-2 rounded-lg bg-[#111c32] hover:bg-slate-800 border border-[#1e2d4a] text-left"
            >
              <div className="text-xs font-semibold text-slate-300">Viewer</div>
              <div className="text-[10px] text-slate-400 truncate">viewer</div>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
