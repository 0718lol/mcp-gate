import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Download,
  EyeOff,
  Fingerprint,
  History,
  Lock,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { api, createWsUrl } from './api';
import { computeLineDiff } from './diff';
import type {
  EventRecord,
  OverviewStats,
  PendingApproval,
  SnapshotWithDiff,
  ToolPinRecord,
  WsEnvelope,
} from './types';

type TabKey = 'events' | 'tools' | 'snapshots' | 'analytics';

function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function prettyJson(raw: string | null): string {
  if (!raw) return '—';
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function App() {
  const [tab, setTab] = useState<TabKey>('events');
  const [connected, setConnected] = useState(false);
  const [overview, setOverview] = useState<OverviewStats | null>(null);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [approvals, setApprovals] = useState<PendingApproval[]>([]);
  const [tools, setTools] = useState<ToolPinRecord[]>([]);
  const [snapshots, setSnapshots] = useState<SnapshotWithDiff[]>([]);

  const [decisionFilter, setDecisionFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);
  const [denyReasons, setDenyReasons] = useState<Record<string, string>>({});
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);
  const [rollbackTarget, setRollbackTarget] = useState<SnapshotWithDiff | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const rollbackDialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    if (approvals.length === 0) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(id);
  }, [approvals.length]);

  const exportJsonl = () => {
    const content = events.map((e) => JSON.stringify(e)).join('\n') + '\n';
    const blob = new Blob([content], { type: 'application/x-ndjson' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mcp-gate-audit-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.jsonl`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const refreshAll = useCallback(async () => {
    try {
      const [ov, ev, ap, tl, sn] = await Promise.all([
        api.overview(),
        api.events(decisionFilter, searchQuery),
        api.approvals(),
        api.tools(),
        api.snapshots(),
      ]);
      setOverview(ov);
      setEvents(ev);
      setApprovals(ap);
      setTools(tl);
      setSnapshots(sn);
    } catch (err) {
      console.error('Refresh error:', err);
    }
  }, [decisionFilter, searchQuery]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      ws = new WebSocket(createWsUrl());
      ws.onopen = () => setConnected(true);
      ws.onclose = () => {
        setConnected(false);
        if (!disposed) {
          retryTimer = window.setTimeout(connect, 2000);
        }
      };
      ws.onmessage = (msg) => {
        try {
          const envelope = JSON.parse(msg.data) as WsEnvelope;
          if (envelope.type === 'approval_requested') {
            setApprovals((prev) => [
              envelope.payload,
              ...prev.filter((a) => a.id !== envelope.payload.id),
            ]);
          } else if (envelope.type === 'approval_resolved') {
            setApprovals((prev) => prev.filter((a) => a.id !== envelope.payload.id));
            void refreshAll();
          } else {
            void refreshAll();
          }
        } catch {
          // ignore malformed frames
        }
      };
    };

    connect();
    return () => {
      disposed = true;
      if (retryTimer) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, [refreshAll]);

  useEffect(() => {
    const dialog = rollbackDialogRef.current;
    if (!dialog) return;
    if (rollbackTarget && !dialog.open) {
      dialog.showModal();
    } else if (!rollbackTarget && dialog.open) {
      dialog.close();
    }
  }, [rollbackTarget]);

  const handleDecision = async (
    id: string,
    decision: 'allow_once' | 'allow_session' | 'deny'
  ) => {
    try {
      await api.decideApproval(id, decision, denyReasons[id]);
      setApprovals((prev) => prev.filter((a) => a.id !== id));
      setBannerMsg(`Approval decision sent: ${decision.replace('_', ' ')}`);
      void refreshAll();
    } catch (err) {
      setBannerMsg(`Failed to submit decision: ${String(err)}`);
    }
  };

  const handleTrustTool = async (serverName: string, toolName: string) => {
    try {
      await api.trustTool(serverName, toolName);
      setBannerMsg(`Re-pinned tool ${serverName}/${toolName} as trusted.`);
      void refreshAll();
    } catch (err) {
      setBannerMsg(`Failed to trust tool: ${String(err)}`);
    }
  };

  const confirmRollback = async () => {
    if (!rollbackTarget) return;
    try {
      const res = await api.rollbackSnapshot(rollbackTarget.id);
      setBannerMsg(`Rolled back ${res.file_path} successfully.`);
      setRollbackTarget(null);
      void refreshAll();
    } catch (err) {
      setBannerMsg(`Rollback failed: ${String(err)}`);
      setRollbackTarget(null);
    }
  };

  const maxTokens = Math.max(
    1,
    ...(overview?.top_token_tools.map((t) => t.total_tokens) ?? [1])
  );

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <h1>
              mcp-gate <span className="badge allow">Zero-Trust</span>
            </h1>
            <p>Local MCP Firewall, Bidirectional Secret Redactor &amp; Flight Recorder</p>
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <button type="button" className="btn" onClick={() => void refreshAll()}>
            <RefreshCw size={14} /> Refresh
          </button>
          <span className="status-pill" aria-live="polite">
            <span className={`status-dot ${connected ? '' : 'offline'}`} />
            {connected ? 'Live Stream Connected' : 'Reconnecting…'}
          </span>
        </div>
      </header>

      {bannerMsg && (
        <div
          className="panel"
          style={{
            padding: '10px 14px',
            marginBottom: 16,
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
          }}
        >
          <span className="mono">{bannerMsg}</span>
          <button type="button" className="btn" onClick={() => setBannerMsg(null)}>
            Dismiss
          </button>
        </div>
      )}

      {/* KPI Strip */}
      <section className="kpi-grid" aria-label="Security overview metrics">
        <div className="kpi-card">
          <div className="kpi-label">
            <Activity size={13} /> Intercepted Calls
          </div>
          <div className="kpi-value">{overview?.total_events ?? 0}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            <ShieldAlert size={13} /> Blocked / Denied
          </div>
          <div className={`kpi-value ${(overview?.denied_count ?? 0) > 0 ? 'danger' : ''}`}>
            {overview?.denied_count ?? 0}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            <EyeOff size={13} /> Secrets Redacted
          </div>
          <div
            className={`kpi-value ${(overview?.secrets_redacted ?? 0) > 0 ? 'warn' : ''}`}
          >
            {overview?.secrets_redacted ?? 0}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            <Fingerprint size={13} /> Pinned / Flagged Tools
          </div>
          <div className={`kpi-value ${(overview?.flagged_tools ?? 0) > 0 ? 'danger' : 'ok'}`}>
            {overview?.pinned_tools ?? 0}
            {(overview?.flagged_tools ?? 0) > 0 ? ` (${overview?.flagged_tools}!)` : ''}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            <History size={13} /> Snapshots
          </div>
          <div className="kpi-value">{overview?.snapshots_count ?? 0}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            <BarChart3 size={13} /> Tool Tokens / Saved
          </div>
          <div className="kpi-value">
            {(overview?.total_est_tokens ?? 0).toLocaleString()}
          </div>
          {(overview?.total_tokens_saved ?? 0) > 0 && (
            <div className="mono" style={{ color: 'var(--ok)', fontSize: '0.74rem', marginTop: 2 }}>
              −{(overview?.total_tokens_saved ?? 0).toLocaleString()} saved
            </div>
          )}
        </div>
      </section>

      {/* Live Pending Approvals */}
      {approvals.length > 0 && (
        <section className="approval-zone" aria-label="Pending human approvals">
          {approvals.map((ap) => {
            const totalMs = Math.max(1000, ap.expires_at - ap.created_at);
            const remainMs = Math.max(0, ap.expires_at - nowMs);
            const remainSec = Math.ceil(remainMs / 1000);
            const pct = Math.min(100, Math.round((remainMs / totalMs) * 100));
            return (
              <div key={ap.id} className="approval-card">
                <div className="countdown-track" aria-hidden="true">
                  <div className="countdown-fill" style={{ width: `${pct}%` }} />
                </div>
                <div className="approval-header">
                  <div className="approval-title">
                    <AlertTriangle size={18} color="var(--warn)" />
                    <span>Approval Required:</span>
                    <code className="mono">{ap.tool_name}</code>
                    <span className="badge ask">{ap.server_name}</span>
                    {ap.loop_breaker_tripped && (
                      <span className="badge deny">Loop Breaker</span>
                    )}
                    {ap.taint_escalated && (
                      <span className="badge deny">Lethal Trifecta</span>
                    )}
                  </div>
                  <span className="mono" style={{ color: 'var(--warn)', fontWeight: 700 }}>
                    {remainSec}s left · rule: {ap.matched_rule}
                  </span>
                </div>
              {ap.reason && (
                <p style={{ margin: '0 0 8px', fontSize: '0.86rem' }}>{ap.reason}</p>
              )}
              <pre className="code-block">{prettyJson(ap.args_redacted_json)}</pre>
              <div className="approval-actions">
                <button
                  type="button"
                  className="btn primary"
                  onClick={() => void handleDecision(ap.id, 'allow_once')}
                >
                  <CheckCircle2 size={15} /> Allow Once
                </button>
                <button
                  type="button"
                  className="btn secondary"
                  onClick={() => void handleDecision(ap.id, 'allow_session')}
                >
                  <Lock size={15} /> Allow for Session
                </button>
                <input
                  type="text"
                  className="input"
                  placeholder="Optional reason returned to Agent on deny…"
                  value={denyReasons[ap.id] ?? ''}
                  onChange={(e) =>
                    setDenyReasons((prev) => ({ ...prev, [ap.id]: e.target.value }))
                  }
                />
                <button
                  type="button"
                  className="btn danger"
                  onClick={() => void handleDecision(ap.id, 'deny')}
                >
                  <XCircle size={15} /> Deny
                </button>
              </div>
            </div>
            );
          })}
        </section>
      )}

      {/* Navigation Tabs */}
      <nav className="tabs" aria-label="Console views">
        <button
          type="button"
          className={`tab-btn ${tab === 'events' ? 'active' : ''}`}
          onClick={() => setTab('events')}
        >
          <Activity size={15} /> Flight Recorder ({events.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'tools' ? 'active' : ''}`}
          onClick={() => setTab('tools')}
        >
          <Fingerprint size={15} /> Tool Integrity ({tools.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'snapshots' ? 'active' : ''}`}
          onClick={() => setTab('snapshots')}
        >
          <History size={15} /> Time-Travel Snapshots ({snapshots.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'analytics' ? 'active' : ''}`}
          onClick={() => setTab('analytics')}
        >
          <BarChart3 size={15} /> Context Bloat Analytics
        </button>
      </nav>

      {/* Tab 1: Flight Recorder */}
      {tab === 'events' && (
        <>
          <div className="toolbar">
            <input
              type="search"
              className="input"
              aria-label="Filter flight recorder events"
              placeholder="Search tool name, arguments, server, or policy rule…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <select
              className="select"
              aria-label="Filter by decision"
              value={decisionFilter}
              onChange={(e) => setDecisionFilter(e.target.value)}
            >
              <option value="all">All Decisions</option>
              <option value="allow">Allow</option>
              <option value="approved">Approved</option>
              <option value="deny">Denied</option>
              <option value="blocked_poisoning">Poisoning Blocked</option>
              <option value="timeout">Timeout</option>
            </select>
            <button
              type="button"
              className="btn"
              disabled={events.length === 0}
              onClick={exportJsonl}
            >
              <Download size={14} /> Export JSONL
            </button>
          </div>

          <div className="panel">
            {events.length === 0 ? (
              <div className="empty-state">
                No MCP traffic recorded yet. Run <code>mcp-gate demo</code> or wrap an MCP
                server to see live traces here.
              </div>
            ) : (
              <div
                tabIndex={0}
                role="region"
                aria-label="MCP Flight Recorder Events"
                className="table-wrapper"
              >
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Server / Tool</th>
                      <th>Decision</th>
                      <th>Rule</th>
                      <th>Secrets</th>
                      <th>Tokens</th>
                      <th>Latency</th>
                    </tr>
                  </thead>
                  <tbody>
                    {events.map((ev) => {
                      const isExpanded = expandedEventId === ev.id;
                      return (
                        <tr
                          key={ev.id}
                          className="clickable"
                          onClick={() => setExpandedEventId(isExpanded ? null : ev.id)}
                        >
                          <td className="mono">{formatTime(ev.created_at)}</td>
                          <td>
                            <div className="mono" style={{ fontWeight: 700 }}>
                              {ev.tool_name ?? ev.rpc_method}
                            </div>
                            <div className="mono" style={{ color: 'var(--muted)' }}>
                              {ev.server_name} · {ev.rpc_method}
                            </div>
                            {isExpanded && (
                              <div style={{ marginTop: 10 }}>
                                {ev.reason && (
                                  <div
                                    style={{
                                      color: 'var(--warn)',
                                      fontSize: '0.82rem',
                                      marginBottom: 6,
                                    }}
                                  >
                                    Reason: {ev.reason}
                                  </div>
                                )}
                                {ev.event_hash && (
                                  <div
                                    className="mono"
                                    style={{
                                      color: 'var(--ok)',
                                      fontSize: '0.76rem',
                                      marginBottom: 6,
                                    }}
                                  >
                                    SHA-256 Chain Receipt: {ev.event_hash.slice(0, 20)}…
                                  </div>
                                )}
                                <div className="mono" style={{ color: 'var(--muted)' }}>
                                  Redacted Arguments:
                                </div>
                                <pre className="code-block">
                                  {prettyJson(ev.args_redacted_json)}
                                </pre>
                                {ev.result_redacted_json && (
                                  <>
                                    <div
                                      className="mono"
                                      style={{ color: 'var(--muted)', marginTop: 8 }}
                                    >
                                      Redacted Result:
                                    </div>
                                    <pre className="code-block">
                                      {prettyJson(ev.result_redacted_json)}
                                    </pre>
                                  </>
                                )}
                              </div>
                            )}
                          </td>
                          <td>
                            <span className={`badge ${ev.decision}`}>{ev.decision}</span>
                          </td>
                          <td className="mono">{ev.matched_rule}</td>
                          <td>
                            {ev.secrets_redacted_count > 0 ? (
                              <span className="badge redacted">
                                {ev.secrets_redacted_count} redacted
                              </span>
                            ) : (
                              <span className="mono" style={{ color: 'var(--muted)' }}>
                                0
                              </span>
                            )}
                          </td>
                          <td className="mono">
                            <div>{ev.est_tokens.toLocaleString()}</div>
                            {(ev.tokens_saved ?? 0) > 0 && (
                              <div style={{ color: 'var(--ok)', fontSize: '0.72rem' }}>
                                −{(ev.tokens_saved ?? 0).toLocaleString()} saved
                              </div>
                            )}
                          </td>
                          <td className="mono">{ev.latency_ms} ms</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {/* Tab 2: Tool Integrity & Pinning */}
      {tab === 'tools' && (
        <div className="panel">
          {tools.length === 0 ? (
            <div className="empty-state">No MCP tools fingerprinted yet.</div>
          ) : (
            <div
              tabIndex={0}
              role="region"
              aria-label="Pinned MCP Tool Fingerprints"
              className="table-wrapper"
            >
              <table>
                <thead>
                  <tr>
                    <th>Server / Tool</th>
                    <th>Status</th>
                    <th>SHA-256 Fingerprint</th>
                    <th>Findings / Description</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {tools.map((t) => (
                    <tr key={`${t.server_name}:${t.tool_name}`}>
                      <td>
                        <div className="mono" style={{ fontWeight: 700 }}>
                          {t.tool_name}
                        </div>
                        <div className="mono" style={{ color: 'var(--muted)' }}>
                          {t.server_name}
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${t.status}`}>{t.status}</span>
                      </td>
                      <td className="mono">{t.schema_sha256.slice(0, 16)}…</td>
                      <td>
                        <div style={{ fontSize: '0.84rem' }}>{t.description || '—'}</div>
                        {t.poisoning_findings.map((f, i) => (
                          <div
                            key={i}
                            className="mono"
                            style={{ color: 'var(--danger)', marginTop: 4 }}
                          >
                            [{f.severity.toUpperCase()}] {f.rule_id}: {f.detail}
                          </div>
                        ))}
                      </td>
                      <td>
                        {t.status !== 'trusted' ? (
                          <button
                            type="button"
                            className="btn secondary"
                            onClick={() => void handleTrustTool(t.server_name, t.tool_name)}
                          >
                            Re-Trust Pin
                          </button>
                        ) : (
                          <span className="mono" style={{ color: 'var(--muted)' }}>
                            Pinned
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Tab 3: Time-Travel Snapshots */}
      {tab === 'snapshots' && (
        <div className="panel">
          {snapshots.length === 0 ? (
            <div className="empty-state">
              No workspace write snapshots captured yet. Write tools with{' '}
              <code>snapshot: true</code> appear here for instant rollback.
            </div>
          ) : (
            snapshots.map((snap) => (
              <div key={snap.id} className="snapshot-card">
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 12,
                    flexWrap: 'wrap',
                  }}
                >
                  <div>
                    <div className="mono" style={{ fontWeight: 700 }}>
                      {snap.file_path}
                    </div>
                    <div className="mono" style={{ color: 'var(--muted)' }}>
                      snapshot {snap.id.slice(0, 8)} · captured {formatTime(snap.created_at)}{' '}
                      {snap.rolled_back_at
                        ? `· rolled back at ${formatTime(snap.rolled_back_at)}`
                        : ''}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn danger"
                    onClick={() => setRollbackTarget(snap)}
                  >
                    <RotateCcw size={14} /> Rollback File
                  </button>
                </div>
                <div className="unified-diff" aria-label={`File diff for ${snap.file_path}`}>
                  {computeLineDiff(snap.before_preview, snap.after_preview).map((line, i) => (
                    <div key={i} className={`diff-line ${line.kind}`}>
                      {line.kind === 'add' ? '+ ' : line.kind === 'del' ? '- ' : '  '}
                      {line.text}
                    </div>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* Tab 4: Context Bloat Analytics */}
      {tab === 'analytics' && (
        <div className="panel">
          <div style={{ padding: '14px 16px', borderBottom: '1px solid var(--border)' }}>
            <strong>Top Context-Window Token Consumers by MCP Tool</strong>
            <p style={{ margin: '4px 0 0', fontSize: '0.82rem', color: 'var(--muted)' }}>
              Identify noisy MCP tools that return oversized payloads and bloat LLM prompts.
            </p>
          </div>
          {!overview || overview.top_token_tools.length === 0 ? (
            <div className="empty-state">No tool token telemetry collected yet.</div>
          ) : (
            overview.top_token_tools.map((item) => {
              const pct = Math.max(4, Math.round((item.total_tokens / maxTokens) * 100));
              return (
                <div key={item.tool_name} className="bar-row">
                  <div className="mono" style={{ fontWeight: 700 }}>
                    {item.tool_name}
                    <div style={{ color: 'var(--muted)', fontWeight: 400 }}>
                      {item.call_count} calls · {Math.round(item.avg_latency_ms)} ms avg
                    </div>
                  </div>
                  <div className="bar-track">
                    <div className="bar-fill" style={{ width: `${pct}%` }} />
                  </div>
                  <div className="mono" style={{ textAlign: 'right' }}>
                    {item.total_tokens.toLocaleString()} tok
                  </div>
                </div>
              );
            })
          )}
        </div>
      )}

      {/* Native <dialog> Confirmation Modal for Rollback */}
      <dialog
        ref={rollbackDialogRef}
        aria-labelledby="rollback-dialog-title"
        onClose={() => setRollbackTarget(null)}
      >
        <h2 id="rollback-dialog-title">Rollback file to captured snapshot?</h2>
        {rollbackTarget && (
          <p style={{ fontSize: '0.88rem', color: 'var(--muted)' }}>
            This will restore <code className="mono">{rollbackTarget.file_path}</code> to its
            exact state prior to event{' '}
            <code className="mono">{rollbackTarget.event_id.slice(0, 8)}</code>
            {!rollbackTarget.existed_before
              ? ' (which will delete the newly created file).'
              : '.'}
          </p>
        )}
        <div className="dialog-actions">
          <button
            type="button"
            className="btn"
            autoFocus
            onClick={() => setRollbackTarget(null)}
          >
            Cancel
          </button>
          <button type="button" className="btn danger" onClick={() => void confirmRollback()}>
            <RotateCcw size={14} /> Confirm Rollback
          </button>
        </div>
      </dialog>
    </div>
  );
}
