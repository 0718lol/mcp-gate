export interface EventRecord {
  id: string;
  session_id: string;
  server_name: string;
  rpc_method: string;
  tool_name: string | null;
  decision: string;
  matched_rule: string;
  reason: string | null;
  args_redacted_json: string;
  result_redacted_json: string | null;
  secrets_redacted_count: number;
  est_tokens: number;
  tokens_saved?: number;
  latency_ms: number;
  created_at: number;
  prev_hash?: string | null;
  event_hash?: string | null;
}

export interface PendingApproval {
  id: string;
  server_name: string;
  tool_name: string;
  matched_rule: string;
  reason: string | null;
  args_redacted_json: string;
  loop_breaker_tripped: boolean;
  taint_escalated?: boolean;
  created_at: number;
  expires_at: number;
}

export interface PoisoningFinding {
  rule_id: string;
  severity: 'high' | 'medium';
  detail: string;
}

export interface ToolPinRecord {
  server_name: string;
  tool_name: string;
  description: string;
  schema_sha256: string;
  poisoning_findings: PoisoningFinding[];
  status: 'trusted' | 'drifted' | 'poisoned' | string;
  first_seen_at: number;
  last_verified_at: number;
}

export interface SnapshotWithDiff {
  id: string;
  event_id: string;
  file_path: string;
  before_blob_sha256: string | null;
  after_blob_sha256: string | null;
  existed_before: boolean;
  rolled_back_at: number | null;
  created_at: number;
  before_preview: string | null;
  after_preview: string | null;
}

export interface ToolTokenStat {
  tool_name: string;
  call_count: number;
  total_tokens: number;
  avg_latency_ms: number;
}

export interface OverviewStats {
  total_events: number;
  allowed_count: number;
  denied_count: number;
  approved_count: number;
  secrets_redacted: number;
  total_est_tokens: number;
  total_tokens_saved?: number;
  pinned_tools: number;
  flagged_tools: number;
  snapshots_count: number;
  top_token_tools: ToolTokenStat[];
}

export type WsEnvelope =
  | { type: 'event'; payload: EventRecord }
  | { type: 'approval_requested'; payload: PendingApproval }
  | { type: 'approval_resolved'; payload: { id: string; outcome: string } }
  | { type: 'snapshot_created'; payload: { id: string; file_path: string } }
  | { type: 'tool_alert'; payload: { server_name: string; tool_name: string; status: string } };
