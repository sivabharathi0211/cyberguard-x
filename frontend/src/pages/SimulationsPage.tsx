import React, { useEffect, useState } from 'react';
import { ShieldCheck, Play, Plus, AlertTriangle } from 'lucide-react';
import api, { extractErrorMessage } from '../services/api';
import type { Asset, Simulation, SimulationScenario } from '../types';
import { useAuth } from '../hooks/useAuth';
import { AlertBanner, Badge, EmptyState, LoadingState } from '../components/UI';
import { formatDateTime, statusBadgeClass } from '../utils/format';

export const SimulationsPage: React.FC = () => {
  const { canWrite } = useAuth();
  const [sims, setSims] = useState<Simulation[]>([]);
  const [scenarios, setScenarios] = useState<SimulationScenario[]>([]);
  const [labAssets, setLabAssets] = useState<Asset[]>([]);
  const [safetyNotice, setSafetyNotice] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [name, setName] = useState('');
  const [scenarioType, setScenarioType] = useState('');
  const [assetId, setAssetId] = useState('');
  const [authorisedConfirmed, setAuthorisedConfirmed] = useState(false);

  const loadData = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/simulations');
      const list: Simulation[] = res.data.data || [];
      const scList: SimulationScenario[] = res.data.scenarios || [];
      const aList: Asset[] = res.data.authorised_assets || [];
      setSims(list);
      setScenarios(scList);
      setLabAssets(aList);
      setSafetyNotice(res.data.safety_notice || '');
      if (!scenarioType && scList.length > 0) setScenarioType(scList[0].type);
      if (!assetId && aList.length > 0) setAssetId(String(aList[0].id));
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load simulations'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleCreateAndRun = async (e: React.FormEvent, runImmediately: boolean) => {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    setNotice('');
    try {
      const createRes = await api.post('/simulations', {
        name,
        scenario_type: scenarioType,
        asset_id: Number(assetId),
        authorised_confirmed: authorisedConfirmed,
      });
      const created: Simulation = createRes.data.data;
      if (runImmediately) {
        const runRes = await api.post(`/simulations/${created.id}/run`, { authorised_confirmed: authorisedConfirmed });
        setNotice(`${runRes.data.message} — Test ID: ${created.test_id}`);
      } else {
        setNotice(`Queued safe simulation ${created.test_id}.`);
      }
      setName('');
      setAuthorisedConfirmed(false);
      loadData();
    } catch (err) {
      setError(extractErrorMessage(err, 'Simulation guardrail blocked or failed request'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleRunExisting = async (sim: Simulation) => {
    setError('');
    setNotice('');
    try {
      const res = await api.post(`/simulations/${sim.id}/run`, { authorised_confirmed: true });
      setNotice(`${res.data.message} (Test ID: ${sim.test_id})`);
      loadData();
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to run simulation'));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Authorised Security Simulations</h1>
        <p className="text-sm text-slate-400">
          Execute harmless synthetic security events strictly on explicitly authorised lab assets for SIEM/EDR validation
        </p>
      </div>

      <div className="p-4 rounded-xl bg-cyan-950/35 border border-cyan-500/35 flex items-start gap-3">
        <ShieldCheck className="w-5 h-5 text-cyan-400 mt-0.5 shrink-0" />
        <div className="text-xs text-cyan-100 leading-relaxed">
          <strong className="text-cyan-300">Controlled Environment Safety Guardrail:</strong>{' '}
          {safetyNotice || 'CyberGuard X never executes exploits, never targets public IPs, and never runs destructive payloads. All simulation outputs are synthetic telemetry labeled [SIMULATED].'}
        </div>
      </div>

      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      {notice && <AlertBanner type="success" message={notice} onClose={() => setNotice('')} />}

      {canWrite && (
        <form onSubmit={(e) => handleCreateAndRun(e, true)} className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">Create &amp; Run Safe Synthetic Simulation</h2>
          {labAssets.length === 0 ? (
            <div className="text-xs text-amber-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4" />
              No assets are marked as Authorised Lab Assets. Enable &quot;Authorised Lab&quot; on a private lab asset in Asset Management first.
            </div>
          ) : (
            <>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Exercise Name *</label>
                  <input
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="e.g. Q4 SIEM Login Alert Drill"
                    className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Authorised Lab Asset *</label>
                  <select
                    required
                    value={assetId}
                    onChange={(e) => setAssetId(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white"
                  >
                    {labAssets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.ip_or_hostname})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Harmless Scenario *</label>
                  <select
                    required
                    value={scenarioType}
                    onChange={(e) => setScenarioType(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#070e1c] border border-[#1e2d4a] text-sm text-white"
                  >
                    {scenarios.map((s) => (
                      <option key={s.type} value={s.type}>{s.type}</option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
                <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    required
                    checked={authorisedConfirmed}
                    onChange={(e) => setAuthorisedConfirmed(e.target.checked)}
                  />
                  I confirm this target is an explicitly authorised isolated lab asset for synthetic validation.
                </label>

                <div className="flex gap-2.5">
                  <button
                    type="button"
                    disabled={submitting || !authorisedConfirmed || !name}
                    onClick={(e) => handleCreateAndRun(e, false)}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#111c32] hover:bg-slate-800 border border-[#1e2d4a] text-xs font-medium text-slate-200 disabled:opacity-40"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Queue Only
                  </button>
                  <button
                    type="submit"
                    disabled={submitting || !authorisedConfirmed}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-xs font-semibold disabled:opacity-40"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {submitting ? 'Executing...' : 'Execute Safe Simulation'}
                  </button>
                </div>
              </div>
            </>
          )}
        </form>
      )}

      {loading ? (
        <LoadingState />
      ) : sims.length === 0 ? (
        <EmptyState title="No simulations recorded" description="Create and execute a safe synthetic simulation to generate a Test ID." />
      ) : (
        <div className="bg-[#0c1526] border border-[#1e2d4a] rounded-xl p-5 overflow-x-auto">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Simulation Execution Ledger</h2>
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-[#1e2d4a]">
              <tr>
                <th className="py-3 pr-3">Test ID</th>
                <th className="py-3 pr-3">Exercise &amp; Scenario</th>
                <th className="py-3 pr-3">Lab Target</th>
                <th className="py-3 pr-3">Confirmed By</th>
                <th className="py-3 pr-3">Status</th>
                <th className="py-3 pr-3">Executed</th>
                <th className="py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2d4a]/60">
              {sims.map((s) => (
                <tr key={s.id} className="hover:bg-slate-800/30">
                  <td className="py-3 pr-3 font-mono text-xs text-cyan-300 font-semibold">{s.test_id}</td>
                  <td className="py-3 pr-3">
                    <div className="font-medium text-white">{s.name}</div>
                    <div className="text-xs text-slate-400">{s.scenario_type} (Synthetic)</div>
                  </td>
                  <td className="py-3 pr-3 text-slate-300">{s.asset?.name || `Asset #${s.asset_id}`}</td>
                  <td className="py-3 pr-3 text-slate-300">{s.confirmed_by}</td>
                  <td className="py-3 pr-3"><Badge className={statusBadgeClass(s.status)}>{s.status}</Badge></td>
                  <td className="py-3 pr-3 text-xs text-slate-400">{formatDateTime(s.executed_at)}</td>
                  <td className="py-3 text-right">
                    {canWrite && s.status === 'Pending' && (
                      <button
                        onClick={() => handleRunExisting(s)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-600/80 hover:bg-cyan-500 text-xs text-white"
                      >
                        <Play className="w-3 h-3" /> Run
                      </button>
                    )}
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
