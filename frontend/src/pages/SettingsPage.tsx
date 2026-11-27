import React, { useEffect, useState } from 'react';
import { KeyRound, Save, UserPlus, CheckCircle2, AlertTriangle } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { PlatformSetting, User } from '../types';
import { useAuth } from '../hooks/useAuth';
import { AlertBanner, Badge, LoadingState } from '../components/UI';

export const SettingsPage: React.FC = () => {
  const { user, isAdmin, refreshUser } = useAuth();
  const [settings, setSettings] = useState<PlatformSetting[]>([]);
  const [formValues, setFormValues] = useState<Record<string, string>>({});
  const [diagnostics, setDiagnostics] = useState<{ environment: string; database: string; nmap_available: boolean; nmap_binary: string } | null>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [pwdForm, setPwdForm] = useState({ current_password: '', new_password: '' });
  const [newUser, setNewUser] = useState({ username: '', email: '', full_name: '', password: '', role: 'Security Analyst' });

  const loadSettings = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/settings');
      const list: PlatformSetting[] = res.data.settings || [];
      setSettings(list);
      const map: Record<string, string> = {};
      list.forEach((s) => (map[s.key] = s.value));
      setFormValues(map);
      setDiagnostics(res.data.diagnostics);

      if (isAdmin) {
        const uRes = await api.get('/users');
        setUsers(uRes.data.users || []);
      }
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load settings'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSettings();
  }, [isAdmin]);

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      await api.post('/auth/change-password', pwdForm);
      setNotice('Password updated successfully.');
      setPwdForm({ current_password: '', new_password: '' });
      await refreshUser();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update password'));
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      await api.put('/settings', { settings: formValues });
      setNotice('Platform settings saved.');
      loadSettings();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update settings'));
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      await api.post('/users', newUser);
      setNotice(`User "${newUser.username}" created with role ${newUser.role}.`);
      setNewUser({ username: '', email: '', full_name: '', password: '', role: 'Security Analyst' });
      loadSettings();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to create user'));
    }
  };

  if (loading) return <LoadingState />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Platform Settings &amp; Security Controls</h1>
        <p className="text-sm text-slate-400">Manage account security, risk scoring weights, scanner diagnostics, and RBAC users</p>
      </div>

      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      {notice && <AlertBanner type="success" message={notice} onClose={() => setNotice('')} />}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Password Change */}
        <form onSubmit={handlePasswordChange} className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2 text-white font-semibold text-sm">
            <KeyRound className="w-4 h-4 text-cyan-400" />
            Account Password Security ({user?.username})
          </div>
          {user?.must_change_password && (
            <div className="text-xs text-amber-300 flex items-center gap-2 bg-amber-950/40 border border-amber-500/30 rounded-lg p-3">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              This demo account is using its default seeded password. Change it before any shared deployment.
            </div>
          )}
          <div>
            <label className="block text-xs text-slate-400 mb-1">Current Password</label>
            <input type="password" required value={pwdForm.current_password} onChange={(e) => setPwdForm({ ...pwdForm, current_password: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">New Password (min 8 characters)</label>
            <input type="password" required minLength={8} value={pwdForm.new_password} onChange={(e) => setPwdForm({ ...pwdForm, new_password: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
          </div>
          <button type="submit" className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-medium">
            Update Password
          </button>
        </form>

        {/* System & Integration Diagnostics */}
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">Runtime &amp; Scanner Integration Diagnostics</h2>
          {diagnostics && (
            <div className="space-y-3 text-sm">
              <div className="flex justify-between py-2 border-b border-[#1e2d4a]/60">
                <span className="text-slate-400">Environment</span>
                <span className="text-slate-100 font-mono">{diagnostics.environment}</span>
              </div>
              <div className="flex justify-between py-2 border-b border-[#1e2d4a]/60">
                <span className="text-slate-400">Database Engine</span>
                <span className="text-slate-100">{diagnostics.database}</span>
              </div>
              <div className="flex justify-between py-2 border-b border-[#1e2d4a]/60">
                <span className="text-slate-400">Nmap Discovery CLI ({diagnostics.nmap_binary})</span>
                {diagnostics.nmap_available ? (
                  <span className="inline-flex items-center gap-1 text-emerald-400 text-xs font-medium">
                    <CheckCircle2 className="w-4 h-4" /> Available
                  </span>
                ) : (
                  <span className="text-amber-300 text-xs">Not Installed (XML Import Active)</span>
                )}
              </div>
              <p className="text-xs text-slate-400">
                Docker Compose bundles Nmap inside the backend container automatically. For bare-metal Windows/Linux runs without Nmap, use the Nmap/OpenVAS XML importers.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Admin Platform Settings */}
      <form onSubmit={handleSaveSettings} className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Platform Configuration</h2>
          {!isAdmin && <span className="text-xs text-slate-400">Read-only (Admin role required to edit)</span>}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {settings.map((s) => (
            <div key={s.key}>
              <label className="block text-xs font-mono text-cyan-300 mb-1">{s.key}</label>
              <input
                disabled={!isAdmin}
                value={formValues[s.key] || ''}
                onChange={(e) => setFormValues({ ...formValues, [s.key]: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white disabled:opacity-60"
              />
              <p className="text-[11px] text-slate-500 mt-1">{s.description}</p>
            </div>
          ))}
        </div>
        {isAdmin && (
          <button type="submit" className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-medium">
            <Save className="w-4 h-4" /> Save Settings
          </button>
        )}
      </form>

      {/* Admin RBAC Users */}
      {isAdmin && (
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 space-y-5">
          <h2 className="text-sm font-semibold text-white">RBAC User Management</h2>
          <form onSubmit={handleCreateUser} className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
            <input required placeholder="Username" value={newUser.username} onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
            <input required type="email" placeholder="Email" value={newUser.email} onChange={(e) => setNewUser({ ...newUser, email: e.target.value })} className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
            <input required placeholder="Full Name" value={newUser.full_name} onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })} className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
            <input required type="password" minLength={8} placeholder="Password (8+ chars)" value={newUser.password} onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white" />
            <div className="flex gap-2">
              <select value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })} className="px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white flex-1">
                <option value="Admin">Admin</option>
                <option value="Security Analyst">Security Analyst</option>
                <option value="Viewer">Viewer</option>
              </select>
              <button type="submit" className="px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm" title="Add User">
                <UserPlus className="w-4 h-4" />
              </button>
            </div>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
                <tr>
                  <th className="py-2 pr-3">Username</th>
                  <th className="py-2 pr-3">Full Name</th>
                  <th className="py-2 pr-3">Email</th>
                  <th className="py-2 pr-3">Role</th>
                  <th className="py-2">Account Type</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e2d4a]/60">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2.5 pr-3 font-medium text-white">{u.username}</td>
                    <td className="py-2.5 pr-3 text-slate-300">{u.full_name}</td>
                    <td className="py-2.5 pr-3 text-slate-400">{u.email}</td>
                    <td className="py-2.5 pr-3"><Badge className="bg-cyan-500/15 text-cyan-300 border-cyan-500/40">{u.role}</Badge></td>
                    <td className="py-2.5 text-xs text-slate-400">{u.is_demo_account ? 'Demo Seeded' : 'Custom'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
