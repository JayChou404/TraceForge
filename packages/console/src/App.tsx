import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  KeyRound,
  Layers,
  Play,
  RefreshCw,
  ShieldAlert,
  Terminal,
  Workflow,
  XCircle,
} from 'lucide-react';
import {
  type ApprovalTicketItem,
  type AuditLogItem,
  type ConnectorItem,
  consoleApi,
  type CredentialMeta,
  type OverviewStats,
  type PipelineItem,
} from './api';

type TabKey = 'overview' | 'vault' | 'playground' | 'approvals' | 'audit';

function RiskBadge({ risk }: { risk: 'read' | 'write' | 'destructive' }) {
  const styles = {
    read: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    write: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    destructive: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ${styles[risk]}`}>
      {risk}
    </span>
  );
}

function HealthBadge({ health }: { health: string }) {
  const map: Record<string, string> = {
    healthy: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    expiring: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    expired: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    mfa_required: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30',
    unknown: 'bg-slate-700/60 text-slate-300 border-slate-600',
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ${map[health] ?? map.unknown}`}>
      {health}
    </span>
  );
}

export default function App() {
  const [tab, setTab] = useState<TabKey>('overview');
  const [stats, setStats] = useState<OverviewStats | null>(null);
  const [gatewayUrl, setGatewayUrl] = useState('');
  const [connectors, setConnectors] = useState<ConnectorItem[]>([]);
  const [credentials, setCredentials] = useState<CredentialMeta[]>([]);
  const [tickets, setTickets] = useState<ApprovalTicketItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [pipelines, setPipelines] = useState<PipelineItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [banner, setBanner] = useState<string | null>(null);

  // Playground state
  const [pgConnectorId, setPgConnectorId] = useState('');
  const [pgToolName, setPgToolName] = useState('');
  const [pgInputJson, setPgInputJson] = useState('{}');
  const [pgDryRun, setPgDryRun] = useState(true);
  const [pgSubjectId, setPgSubjectId] = useState('');
  const [pgOutput, setPgOutput] = useState<string>('');
  const [pgRunning, setPgRunning] = useState(false);

  // Vault quick-add state
  const [vConnId, setVConnId] = useState('');
  const [vScope, setVScope] = useState('operator');
  const [vSubject, setVSubject] = useState('default');
  const [vStrategy, setVStrategy] = useState('bearer-jwt');
  const [vSecretKey, setVSecretKey] = useState('accessToken');
  const [vSecretVal, setVSecretVal] = useState('');
  const [healthOutput, setHealthOutput] = useState<string>('');

  const refreshAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, cn, vt, ap, au, pl] = await Promise.all([
        consoleApi.getOverview(),
        consoleApi.getConnectors(),
        consoleApi.getVault(),
        consoleApi.getApprovals(),
        consoleApi.getAudit(),
        consoleApi.getPipelines(),
      ]);
      if (ov.ok) {
        setStats(ov.stats);
        setGatewayUrl(ov.gatewayUrl);
      }
      if (cn.ok) {
        setConnectors(cn.connectors);
        if (!pgConnectorId && cn.connectors.length > 0) {
          const first = cn.connectors[0]!;
          setPgConnectorId(first.manifest.id);
          setVConnId(first.manifest.id);
          if (first.tools[0]) setPgToolName(first.tools[0].name);
        }
      }
      if (vt.ok) setCredentials(vt.credentials);
      if (ap.ok) setTickets(ap.tickets);
      if (au.ok) setAuditLogs(au.logs);
      if (pl.ok) setPipelines(pl.pipelines);
    } finally {
      setLoading(false);
    }
  }, [pgConnectorId]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleReload = async () => {
    const res = await consoleApi.reloadConnectors();
    setBanner(`Reloaded connectors: ${res.report.loaded.join(', ') || 'none'}`);
    await refreshAll();
  };

  const handleRunPlayground = async () => {
    if (!pgConnectorId || !pgToolName) return;
    setPgRunning(true);
    try {
      const parsed = JSON.parse(pgInputJson || '{}') as Record<string, unknown>;
      const outcome = await consoleApi.invokePlayground({
        connectorId: pgConnectorId,
        toolName: pgToolName,
        input: parsed,
        dryRun: pgDryRun,
        ...(pgSubjectId.trim() ? { subjectId: pgSubjectId.trim() } : {}),
      });
      setPgOutput(JSON.stringify(outcome, null, 2));
      await refreshAll();
    } catch (err) {
      setPgOutput(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }, null, 2));
    } finally {
      setPgRunning(false);
    }
  };

  const handleSaveCred = async () => {
    if (!vConnId || !vSecretKey || !vSecretVal) return;
    await consoleApi.saveCredential({
      connectorId: vConnId,
      scope: vScope,
      subjectId: vSubject || 'default',
      strategy: vStrategy,
      secrets: { [vSecretKey]: vSecretVal },
    });
    setVSecretVal('');
    setBanner(`Encrypted credential saved for ${vConnId} (${vScope}/${vSubject})`);
    await refreshAll();
  };

  const handleHealthCheck = async (connectorId: string, scope?: string, subjectId?: string) => {
    const res = await consoleApi.checkHealth(connectorId, scope, subjectId);
    setHealthOutput(JSON.stringify(res, null, 2));
    await refreshAll();
  };

  const handleApprove = async (ticketId: string) => {
    const res = await consoleApi.approveTicket(ticketId, 'Approved via TraceForge Web Console');
    setBanner(res.ok ? `Ticket ${ticketId} approved and executed.` : `Approval failed: ${res.error}`);
    await refreshAll();
  };

  const handleReject = async (ticketId: string) => {
    const res = await consoleApi.rejectTicket(ticketId, 'Rejected via TraceForge Web Console');
    setBanner(res.ok ? `Ticket ${ticketId} rejected.` : `Reject failed: ${res.error}`);
    await refreshAll();
  };

  const selectedConnector = connectors.find((c) => c.manifest.id === pgConnectorId);
  const selectedTool = selectedConnector?.tools.find((t) => t.name === pgToolName);
  const pendingCount = tickets.filter((t) => t.status === 'pending').length;

  const navItems: Array<{ key: TabKey; label: string; icon: typeof Layers; badge?: number }> = [
    { key: 'overview', label: 'Overview & Apps', icon: Layers },
    { key: 'vault', label: 'Vault & Auth', icon: KeyRound },
    { key: 'playground', label: 'Tool Playground', icon: Play },
    { key: 'approvals', label: 'Approval Queue', icon: ShieldAlert, badge: pendingCount },
    { key: 'audit', label: 'Audit & Pipelines', icon: Activity },
  ];

  return (
    <div className="min-h-screen flex bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside className="w-64 border-r border-slate-800/80 bg-slate-900/50 flex flex-col">
        <div className="p-5 border-b border-slate-800/80">
          <div className="flex items-center gap-2.5">
            <div className="h-8 w-8 rounded-lg bg-indigo-600 flex items-center justify-center font-bold text-sm shadow-lg shadow-indigo-500/20">
              TF
            </div>
            <div>
              <h1 className="text-sm font-semibold tracking-tight">TraceForge</h1>
              <p className="text-[11px] text-slate-400">Agent Interface Control Plane</p>
            </div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = tab === item.key;
            return (
              <button
                key={item.key}
                onClick={() => setTab(item.key)}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                  active
                    ? 'bg-indigo-600/20 text-indigo-300 border border-indigo-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4" />
                  {item.label}
                </span>
                {item.badge !== undefined && item.badge > 0 && (
                  <span className="rounded-full bg-rose-500/20 border border-rose-500/40 text-rose-300 px-2 py-0.5 text-[11px] font-semibold">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/80 text-xs text-slate-500 space-y-1">
          <div className="flex items-center gap-1.5 text-slate-400">
            <Terminal className="w-3.5 h-3.5" />
            <span>MCP Hub</span>
          </div>
          <code className="block truncate text-[11px] text-indigo-300/90">
            {gatewayUrl ? `${gatewayUrl}/mcp` : '/mcp'}
          </code>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-slate-800/80 px-6 flex items-center justify-between bg-slate-900/30">
          <div className="text-sm font-medium text-slate-200">
            {navItems.find((n) => n.key === tab)?.label}
          </div>
          <div className="flex items-center gap-2.5">
            <button
              onClick={handleReload}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 transition"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              Hot Reload Connectors
            </button>
          </div>
        </header>

        <div className="flex-1 p-6 overflow-y-auto space-y-6">
          {banner && (
            <div className="rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-4 py-2.5 text-xs text-indigo-200 flex items-center justify-between">
              <span>{banner}</span>
              <button onClick={() => setBanner(null)} className="text-indigo-300 hover:text-white">
                Dismiss
              </button>
            </div>
          )}

          {/* TAB: OVERVIEW */}
          {tab === 'overview' && (
            <div className="space-y-6">
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                {[
                  { label: 'Registered Apps', value: stats?.connectorsCount ?? 0, sub: 'Hot-pluggable connectors' },
                  {
                    label: 'Agent Tools',
                    value: stats?.totalTools ?? 0,
                    sub: stats
                      ? `R:${stats.riskBreakdown.read} · W:${stats.riskBreakdown.write} · D:${stats.riskBreakdown.destructive}`
                      : '-',
                  },
                  { label: 'Pending Approvals', value: stats?.pendingApprovals ?? 0, sub: 'Destructive / policy gated' },
                  { label: 'Audit Invocations', value: stats?.recentInvocations ?? 0, sub: `${stats?.activePipelines ?? 0} tracked pipelines` },
                ].map((card) => (
                  <div
                    key={card.label}
                    className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-1"
                  >
                    <div className="text-xs text-slate-400">{card.label}</div>
                    <div className="text-2xl font-bold tracking-tight text-white">{card.value}</div>
                    <div className="text-[11px] text-slate-500">{card.sub}</div>
                  </div>
                ))}
              </div>

              <div className="space-y-3">
                <h2 className="text-sm font-semibold text-slate-200">Registered App Connectors</h2>
                {connectors.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-800 p-8 text-center text-sm text-slate-400">
                    No connectors loaded yet. Forge a new app via <code className="text-indigo-300">traceforge capture</code> + <code className="text-indigo-300">scaffold</code>, then click Hot Reload.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    {connectors.map((conn) => (
                      <div
                        key={conn.manifest.id}
                        className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4"
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div>
                            <div className="flex items-center gap-2">
                              <h3 className="font-semibold text-white">{conn.manifest.name}</h3>
                              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-300">
                                v{conn.manifest.version}
                              </span>
                              <span className="rounded bg-indigo-500/15 px-1.5 py-0.5 text-[11px] text-indigo-300">
                                {conn.manifest.appKind}
                              </span>
                            </div>
                            <p className="text-xs text-slate-400 mt-1">{conn.manifest.description}</p>
                            <code className="text-[11px] text-slate-500 block mt-1">{conn.manifest.baseUrl}</code>
                          </div>
                          <HealthBadge health={conn.credentials[0]?.health ?? 'unknown'} />
                        </div>

                        <div className="flex flex-wrap gap-1.5">
                          {conn.tools.map((t) => (
                            <span
                              key={t.name}
                              className="inline-flex items-center gap-1.5 rounded-md border border-slate-800 bg-slate-950/70 px-2 py-1 text-xs"
                            >
                              <code className="text-slate-200">{t.name}</code>
                              <RiskBadge risk={t.riskLevel} />
                            </span>
                          ))}
                        </div>

                        <div className="pt-2 border-t border-slate-800/80 grid grid-cols-2 gap-2 text-[11px] text-slate-400">
                          <div>
                            <span className="text-slate-500">MCP Endpoint:</span>
                            <code className="block text-indigo-300 truncate">/mcp/{conn.manifest.id}</code>
                          </div>
                          <div>
                            <span className="text-slate-500">OpenAPI 3.1:</span>
                            <code className="block text-emerald-300 truncate">
                              /api/v1/apps/{conn.manifest.id}/openapi.json
                            </code>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB: VAULT & AUTH */}
          {tab === 'vault' && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 space-y-4">
                <h2 className="text-sm font-semibold text-slate-200">Encrypted Vault Credentials (Masked Metadata Only)</h2>
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="px-4 py-3">Connector</th>
                        <th className="px-4 py-3">Scope / Subject</th>
                        <th className="px-4 py-3">Strategy</th>
                        <th className="px-4 py-3">Secret Keys</th>
                        <th className="px-4 py-3">Health</th>
                        <th className="px-4 py-3">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {credentials.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                            No credentials stored yet.
                          </td>
                        </tr>
                      ) : (
                        credentials.map((cr) => (
                          <tr key={`${cr.connectorId}:${cr.scope}:${cr.subjectId}`}>
                            <td className="px-4 py-3 font-medium text-white">{cr.connectorId}</td>
                            <td className="px-4 py-3 text-slate-300">
                              {cr.scope} / <code>{cr.subjectId}</code>
                            </td>
                            <td className="px-4 py-3 text-indigo-300">{cr.strategy}</td>
                            <td className="px-4 py-3 text-slate-400">
                              <code>{cr.secretKeys.join(', ')}</code>
                            </td>
                            <td className="px-4 py-3">
                              <HealthBadge health={cr.health} />
                            </td>
                            <td className="px-4 py-3">
                              <button
                                onClick={() => handleHealthCheck(cr.connectorId, cr.scope, cr.subjectId)}
                                className="rounded bg-slate-800 px-2.5 py-1 text-slate-200 hover:bg-slate-700"
                              >
                                Probe
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
                {healthOutput && (
                  <pre className="rounded-xl border border-slate-800 bg-slate-950 p-4 text-xs text-emerald-300 overflow-x-auto">
                    {healthOutput}
                  </pre>
                )}
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3 h-fit">
                <h3 className="text-sm font-semibold text-white">Store Encrypted Secret</h3>
                <p className="text-xs text-slate-400">
                  Values are encrypted with AES-256-GCM at rest and never exposed to LLMs or API readouts.
                </p>
                <div className="space-y-2.5 text-xs">
                  <input
                    value={vConnId}
                    onChange={(e) => setVConnId(e.target.value)}
                    placeholder="Connector ID (e.g. novadesk)"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <select
                      value={vScope}
                      onChange={(e) => setVScope(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                    >
                      <option value="operator">operator</option>
                      <option value="per-user">per-user</option>
                      <option value="service-account">service-account</option>
                    </select>
                    <input
                      value={vSubject}
                      onChange={(e) => setVSubject(e.target.value)}
                      placeholder="subjectId"
                      className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                    />
                  </div>
                  <select
                    value={vStrategy}
                    onChange={(e) => setVStrategy(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                  >
                    <option value="bearer-jwt">bearer-jwt</option>
                    <option value="cookie-csrf">cookie-csrf</option>
                    <option value="api-key">api-key</option>
                    <option value="oauth2-oidc">oauth2-oidc</option>
                    <option value="browser-session-mfa">browser-session-mfa</option>
                    <option value="custom-signer">custom-signer</option>
                  </select>
                  <input
                    value={vSecretKey}
                    onChange={(e) => setVSecretKey(e.target.value)}
                    placeholder="Secret key (accessToken / apiKey / hmacSecret)"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                  />
                  <input
                    type="password"
                    value={vSecretVal}
                    onChange={(e) => setVSecretVal(e.target.value)}
                    placeholder="Secret value"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                  />
                  <button
                    onClick={handleSaveCred}
                    className="w-full rounded-lg bg-indigo-600 py-2 font-medium text-white hover:bg-indigo-500 transition"
                  >
                    Encrypt & Save to Vault
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* TAB: PLAYGROUND */}
          {tab === 'playground' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
                <h2 className="text-sm font-semibold text-white">Interactive Tool Debugger</h2>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="block text-slate-400 mb-1">Connector</label>
                    <select
                      value={pgConnectorId}
                      onChange={(e) => {
                        const id = e.target.value;
                        setPgConnectorId(id);
                        const found = connectors.find((c) => c.manifest.id === id);
                        setPgToolName(found?.tools[0]?.name ?? '');
                      }}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
                    >
                      {connectors.map((c) => (
                        <option key={c.manifest.id} value={c.manifest.id}>
                          {c.manifest.name} ({c.manifest.id})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Tool</label>
                    <select
                      value={pgToolName}
                      onChange={(e) => setPgToolName(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2"
                    >
                      {selectedConnector?.tools.map((t) => (
                        <option key={t.name} value={t.name}>
                          {t.name} [{t.riskLevel}]
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {selectedTool && (
                  <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs space-y-1.5">
                    <div className="flex items-center gap-2">
                      <RiskBadge risk={selectedTool.riskLevel} />
                      <span className="text-slate-400">
                        dryRun={String(selectedTool.supportsDryRun)} · idempotent={String(selectedTool.idempotent)}
                      </span>
                    </div>
                    <p className="text-slate-300">{selectedTool.description}</p>
                  </div>
                )}

                <div className="text-xs">
                  <label className="block text-slate-400 mb-1">JSON Arguments</label>
                  <textarea
                    rows={6}
                    value={pgInputJson}
                    onChange={(e) => setPgInputJson(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100"
                  />
                </div>

                <div className="flex items-center justify-between gap-3 text-xs">
                  <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                    <input
                      type="checkbox"
                      checked={pgDryRun}
                      onChange={(e) => setPgDryRun(e.target.checked)}
                      className="rounded border-slate-600 bg-slate-900"
                    />
                    Dry-Run Mode (safe preview)
                  </label>
                  <input
                    value={pgSubjectId}
                    onChange={(e) => setPgSubjectId(e.target.value)}
                    placeholder="Optional subjectId"
                    className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs w-44"
                  />
                </div>

                <button
                  onClick={handleRunPlayground}
                  disabled={pgRunning || !pgToolName}
                  className="w-full rounded-lg bg-indigo-600 py-2.5 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50 transition"
                >
                  {pgRunning ? 'Executing...' : pgDryRun ? 'Run Dry-Run Preview' : 'Invoke Tool Live'}
                </button>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 flex flex-col">
                <h2 className="text-sm font-semibold text-white mb-3">Structured Outcome</h2>
                <pre className="flex-1 rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs text-slate-200 overflow-auto max-h-[460px]">
                  {pgOutput || '// Execute a tool to inspect context-shaped JSON output or approval tickets.'}
                </pre>
              </div>
            </div>
          )}

          {/* TAB: APPROVAL QUEUE */}
          {tab === 'approvals' && (
            <div className="space-y-4">
              <h2 className="text-sm font-semibold text-slate-200">
                Write / Destructive Action Approval Queue
              </h2>
              {tickets.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-800 p-8 text-center text-sm text-slate-400">
                  No approval tickets recorded yet. Destructive tool calls automatically queue here for human review.
                </div>
              ) : (
                <div className="space-y-3">
                  {tickets.map((t) => (
                    <div
                      key={t.ticketId}
                      className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5">
                          <code className="text-xs text-indigo-300 font-semibold">{t.ticketId}</code>
                          <span className="text-sm font-semibold text-white">
                            {t.connectorId}.{t.toolName}
                          </span>
                          <RiskBadge risk={t.riskLevel} />
                          <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] uppercase tracking-wide text-slate-300">
                            {t.status}
                          </span>
                        </div>
                        <span className="text-xs text-slate-500">
                          Caller: {t.callerId} ({t.identityScope}/{t.subjectId})
                        </span>
                      </div>

                      <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs text-slate-300 overflow-x-auto">
                        {JSON.stringify(t.redactedArgs, null, 2)}
                      </pre>

                      {t.status === 'pending' && (
                        <div className="flex items-center gap-2.5 pt-1">
                          <button
                            onClick={() => handleApprove(t.ticketId)}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
                          >
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            Approve & Execute
                          </button>
                          <button
                            onClick={() => handleReject(t.ticketId)}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600/80 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-rose-500"
                          >
                            <XCircle className="w-3.5 h-3.5" />
                            Reject
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* TAB: AUDIT & PIPELINES */}
          {tab === 'audit' && (
            <div className="space-y-6">
              <div className="space-y-3">
                <div className="flex items-center gap-2">
                  <Workflow className="w-4 h-4 text-indigo-400" />
                  <h2 className="text-sm font-semibold text-slate-200">App-Forging Pipelines</h2>
                </div>
                {pipelines.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
                    No active pipelines recorded yet.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {pipelines.map((p) => (
                      <div key={p.appId} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-sm text-white">{p.appId}</span>
                          <span className="rounded bg-indigo-500/20 border border-indigo-500/30 px-2 py-0.5 text-xs text-indigo-300">
                            {p.stage}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-500">{p.baseUrl ?? '-'}</div>
                        <div className="text-[11px] text-slate-400">
                          {p.history[p.history.length - 1]?.note}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-3">
                <h2 className="text-sm font-semibold text-slate-200">Invocation Audit Trail</h2>
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="px-4 py-2.5">Time</th>
                        <th className="px-4 py-2.5">Surface</th>
                        <th className="px-4 py-2.5">Tool</th>
                        <th className="px-4 py-2.5">Risk</th>
                        <th className="px-4 py-2.5">Caller</th>
                        <th className="px-4 py-2.5">Status</th>
                        <th className="px-4 py-2.5">Latency</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {auditLogs.length === 0 ? (
                        <tr>
                          <td colSpan={7} className="px-4 py-6 text-center text-slate-500">
                            No invocation logs recorded yet.
                          </td>
                        </tr>
                      ) : (
                        auditLogs.map((log) => (
                          <tr key={log.id}>
                            <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">
                              {new Date(log.timestamp).toLocaleTimeString()}
                            </td>
                            <td className="px-4 py-2.5 text-indigo-300">{log.surface}</td>
                            <td className="px-4 py-2.5 font-mono text-slate-200">
                              {log.connectorId}.{log.toolName}
                            </td>
                            <td className="px-4 py-2.5">
                              <RiskBadge risk={log.riskLevel} />
                            </td>
                            <td className="px-4 py-2.5 text-slate-300">{log.callerId}</td>
                            <td className="px-4 py-2.5 text-slate-200">
                              {log.status} {log.errorCode ? `(${log.errorCode})` : ''}
                            </td>
                            <td className="px-4 py-2.5 text-slate-400">{log.durationMs}ms</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
