use chrono::Utc;
use gate_policy::{extract_target_file_paths, EnforcementMode, PolicyEngine, RuleAction};
use gate_protocol::{
    compact_tool_result, error_codes, estimate_tokens, extract_tools_from_list_response,
    scan_tool_poisoning, JsonRpcRequest, JsonRpcResponse,
};
use gate_recorder::{EventRecord, PinVerification, Recorder, SnapshotRecord};
use gate_redact::SecretRedactor;
use gate_server::{ApprovalOutcome, ApprovalRequest, GateHub};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

pub struct PendingRequestContext {
    pub event_id: String,
    pub method: String,
    pub tool_name: Option<String>,
    pub decision_label: String,
    pub matched_rule: String,
    pub reason: Option<String>,
    pub args_redacted_json: String,
    pub outbound_redactions: usize,
    pub started_at: Instant,
    pub snapshots: Vec<(SnapshotRecord, PathBuf)>,
}

pub enum PreForwardOutcome {
    Forward {
        request: JsonRpcRequest,
        ctx: PendingRequestContext,
    },
    ShortCircuit(JsonRpcResponse),
}

#[derive(Clone)]
pub struct GatePipeline {
    pub server_name: String,
    pub session_id: String,
    pub policy: Arc<PolicyEngine>,
    pub redactor: Arc<SecretRedactor>,
    pub recorder: Recorder,
    pub hub: GateHub,
}

impl GatePipeline {
    pub fn new(
        server_name: String,
        session_id: String,
        policy: Arc<PolicyEngine>,
        redactor: Arc<SecretRedactor>,
        recorder: Recorder,
        hub: GateHub,
    ) -> Self {
        Self {
            server_name,
            session_id,
            policy,
            redactor,
            recorder,
            hub,
        }
    }

    /// Evaluates an incoming MCP client JSON-RPC request before forwarding to the upstream server.
    pub async fn inspect_request(&self, mut req: JsonRpcRequest) -> PreForwardOutcome {
        let started_at = Instant::now();
        let event_id = Uuid::new_v4().to_string();
        let method = req.method.clone();

        // Determine logical tool name and arguments for policy evaluation
        let (tool_name, raw_args) = if let Some(tc) = req.as_tool_call() {
            (Some(tc.name), tc.arguments)
        } else if let Some(uri) = req.as_resource_read_uri() {
            (
                Some("resources/read".to_string()),
                json!({ "uri": uri, "path": uri }),
            )
        } else {
            // Non-tool lifecycle calls (initialize, tools/list, ping, etc.) pass through transparently
            let args_json = req
                .params
                .as_ref()
                .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "{}".into()))
                .unwrap_or_else(|| "{}".into());
            return PreForwardOutcome::Forward {
                request: req,
                ctx: PendingRequestContext {
                    event_id,
                    method,
                    tool_name: None,
                    decision_label: "allow".to_string(),
                    matched_rule: "protocol-lifecycle".to_string(),
                    reason: None,
                    args_redacted_json: args_json,
                    outbound_redactions: 0,
                    started_at,
                    snapshots: Vec::new(),
                },
            };
        };

        let tool_label = tool_name.clone().unwrap_or_else(|| method.clone());

        // 0. Block direct `tools/call` against any tool currently flagged as poisoned or drifted!
        let sec = &self.policy.config().security;
        if method == "tools/call" {
            if let Ok(Some(pin_status)) = self
                .recorder
                .get_tool_pin_status(&self.server_name, &tool_label)
            {
                let blocked_poisoned = pin_status == "poisoned"
                    && (sec.prompt_injection_scan == EnforcementMode::Enforce
                        || sec.tool_pinning == EnforcementMode::Enforce);
                let blocked_drifted =
                    pin_status == "drifted" && sec.tool_pinning == EnforcementMode::Enforce;

                if blocked_poisoned || blocked_drifted {
                    let (redacted_args, outbound_findings) = self.redactor.redact_json(&raw_args);
                    let args_redacted_json =
                        serde_json::to_string(&redacted_args).unwrap_or_else(|_| "{}".to_string());
                    let reason = format!(
                        "Direct invocation of tool '{tool_label}' blocked: tool status is '{pin_status}'. Re-trust it in the mcp-gate console if this change was intentional."
                    );
                    let mut ev = EventRecord {
                        id: event_id,
                        session_id: self.session_id.clone(),
                        server_name: self.server_name.clone(),
                        rpc_method: method,
                        tool_name,
                        decision: "blocked_poisoning".to_string(),
                        matched_rule: "tool-pinning-enforce-call".to_string(),
                        reason: Some(reason.clone()),
                        args_redacted_json,
                        result_redacted_json: None,
                        secrets_redacted_count: outbound_findings.len(),
                        est_tokens: 0,
                        tokens_saved: 0,
                        latency_ms: started_at.elapsed().as_millis() as u64,
                        created_at: Utc::now().timestamp_millis(),
                        prev_hash: None,
                        event_hash: None,
                    };
                    let _ = self.recorder.record_event_chained(&mut ev);
                    self.hub.publish_event(&ev);

                    return PreForwardOutcome::ShortCircuit(JsonRpcResponse::error(
                        req.id,
                        error_codes::TOOL_POISONING_BLOCKED,
                        format!("[mcp-gate] {reason}"),
                        Some(json!({ "status": pin_status })),
                    ));
                }
            }
        }

        // 1. Outbound secret redaction (always compute redacted view for audit & UI!)
        let (redacted_args, outbound_findings) = self.redactor.redact_json(&raw_args);
        let outbound_redactions = outbound_findings.len();
        let args_redacted_json =
            serde_json::to_string(&redacted_args).unwrap_or_else(|_| "{}".to_string());

        // 2. Policy evaluation + Loop Breaker
        let decision = self.policy.evaluate(&tool_label, &raw_args);

        let final_decision_label = match decision.action {
            RuleAction::Deny => {
                let reason = decision.reason.clone().unwrap_or_else(|| {
                    format!("Blocked by policy rule '{}'", decision.matched_rule)
                });
                let mut ev = EventRecord {
                    id: event_id,
                    session_id: self.session_id.clone(),
                    server_name: self.server_name.clone(),
                    rpc_method: method,
                    tool_name,
                    decision: "deny".to_string(),
                    matched_rule: decision.matched_rule.clone(),
                    reason: Some(reason.clone()),
                    args_redacted_json,
                    result_redacted_json: None,
                    secrets_redacted_count: outbound_redactions,
                    est_tokens: 0,
                    tokens_saved: 0,
                    latency_ms: started_at.elapsed().as_millis() as u64,
                    created_at: Utc::now().timestamp_millis(),
                    prev_hash: None,
                    event_hash: None,
                };
                let _ = self.recorder.record_event_chained(&mut ev);
                self.hub.publish_event(&ev);

                return PreForwardOutcome::ShortCircuit(JsonRpcResponse::error(
                    req.id,
                    error_codes::POLICY_DENIED,
                    format!("[mcp-gate] {reason}"),
                    Some(json!({ "rule": decision.matched_rule })),
                ));
            }
            RuleAction::Ask => {
                crate::notify::send_approval_notification(
                    &self.server_name,
                    &tool_label,
                    decision.loop_breaker_tripped,
                    decision.taint_escalated,
                );
                let outcome = self
                    .hub
                    .request_approval(ApprovalRequest {
                        server_name: self.server_name.clone(),
                        tool_name: tool_label.clone(),
                        matched_rule: decision.matched_rule.clone(),
                        reason: decision.reason.clone(),
                        args_redacted_json: args_redacted_json.clone(),
                        loop_breaker_tripped: decision.loop_breaker_tripped,
                        taint_escalated: decision.taint_escalated,
                        timeout_secs: decision.timeout_seconds,
                    })
                    .await;

                match outcome {
                    ApprovalOutcome::AllowOnce | ApprovalOutcome::AllowSession => {
                        "approved".to_string()
                    }
                    ApprovalOutcome::Deny(user_reason) => {
                        let reason = user_reason.unwrap_or_else(|| {
                            "Denied by human operator via mcp-gate console.".to_string()
                        });
                        let mut ev = EventRecord {
                            id: event_id,
                            session_id: self.session_id.clone(),
                            server_name: self.server_name.clone(),
                            rpc_method: method,
                            tool_name,
                            decision: "deny".to_string(),
                            matched_rule: decision.matched_rule.clone(),
                            reason: Some(reason.clone()),
                            args_redacted_json,
                            result_redacted_json: None,
                            secrets_redacted_count: outbound_redactions,
                            est_tokens: 0,
                            tokens_saved: 0,
                            latency_ms: started_at.elapsed().as_millis() as u64,
                            created_at: Utc::now().timestamp_millis(),
                            prev_hash: None,
                            event_hash: None,
                        };
                        let _ = self.recorder.record_event_chained(&mut ev);
                        self.hub.publish_event(&ev);

                        return PreForwardOutcome::ShortCircuit(JsonRpcResponse::error(
                            req.id,
                            error_codes::APPROVAL_DENIED,
                            format!("[mcp-gate] Operator denied tool call: {reason}"),
                            Some(json!({ "rule": decision.matched_rule })),
                        ));
                    }
                    ApprovalOutcome::TimedOut => {
                        let reason = format!(
                            "Approval timed out after {}s without operator response.",
                            decision.timeout_seconds
                        );
                        let mut ev = EventRecord {
                            id: event_id,
                            session_id: self.session_id.clone(),
                            server_name: self.server_name.clone(),
                            rpc_method: method,
                            tool_name,
                            decision: "timeout".to_string(),
                            matched_rule: decision.matched_rule.clone(),
                            reason: Some(reason.clone()),
                            args_redacted_json,
                            result_redacted_json: None,
                            secrets_redacted_count: outbound_redactions,
                            est_tokens: 0,
                            tokens_saved: 0,
                            latency_ms: started_at.elapsed().as_millis() as u64,
                            created_at: Utc::now().timestamp_millis(),
                            prev_hash: None,
                            event_hash: None,
                        };
                        let _ = self.recorder.record_event_chained(&mut ev);
                        self.hub.publish_event(&ev);

                        return PreForwardOutcome::ShortCircuit(JsonRpcResponse::error(
                            req.id,
                            error_codes::APPROVAL_TIMEOUT,
                            format!("[mcp-gate] {reason}"),
                            None,
                        ));
                    }
                }
            }
            RuleAction::Allow => "allow".to_string(),
        };

        // 3. Apply outbound redaction to actual forwarded request if enabled
        if self.policy.config().security.redact_secrets.outbound && outbound_redactions > 0 {
            req.set_tool_call_arguments(redacted_args);
        }

        // 4. Capture shadow snapshots before mutating tools execute
        let mut snapshots = Vec::new();
        if decision.snapshot {
            let max_bytes = self
                .policy
                .config()
                .snapshots
                .max_file_size_mb
                .saturating_mul(1024 * 1024);
            for path in extract_target_file_paths(&raw_args) {
                if let Ok(Some(rec)) = self
                    .recorder
                    .capture_before_snapshot(&event_id, &path, max_bytes)
                {
                    self.hub.publish_snapshot(&rec.id, &rec.file_path);
                    snapshots.push((rec, path));
                }
            }
        }

        PreForwardOutcome::Forward {
            request: req,
            ctx: PendingRequestContext {
                event_id,
                method,
                tool_name,
                decision_label: final_decision_label,
                matched_rule: decision.matched_rule,
                reason: decision.reason,
                args_redacted_json,
                outbound_redactions,
                started_at,
                snapshots,
            },
        }
    }

    /// Inspects an upstream MCP JSON-RPC response: verifies tool pins, scans for poisoning,
    /// redacts inbound secrets, finalizes post-write snapshots, and logs the Flight Recorder event.
    pub fn inspect_response(
        &self,
        mut resp: JsonRpcResponse,
        ctx: PendingRequestContext,
    ) -> JsonRpcResponse {
        // 1. Inspect `tools/list` for Tool Poisoning & Rug-Pull mutations
        if ctx.method == "tools/list" {
            return self.inspect_tools_list_response(resp, ctx);
        }

        // 2. Capture post-write snapshots for UI before/after diffs
        let max_bytes = self
            .policy
            .config()
            .snapshots
            .max_file_size_mb
            .saturating_mul(1024 * 1024);
        for (snap, path) in &ctx.snapshots {
            let _ = self
                .recorder
                .capture_after_snapshot(&snap.id, path, max_bytes);
        }

        // 3. Inbound secret redaction + output token compaction + private taint marking
        let mut inbound_redactions = 0usize;
        let mut est_tokens = 0usize;
        let mut tokens_saved = 0usize;
        let mut result_redacted_json = None;

        if let Some(ref res_val) = resp.result {
            let (redacted_res, findings) = self.redactor.redact_json(res_val);
            inbound_redactions = findings.len();
            if inbound_redactions > 0 {
                let source = ctx.tool_name.as_deref().unwrap_or(&ctx.method);
                self.policy.mark_private_taint(source);
            }

            let redact_inbound =
                self.policy.config().security.redact_secrets.inbound && inbound_redactions > 0;
            let mut forwarded_res = if redact_inbound {
                redacted_res.clone()
            } else {
                res_val.clone()
            };

            est_tokens = estimate_tokens(&redacted_res);
            result_redacted_json = serde_json::to_string(&redacted_res).ok();

            let og = &self.policy.config().output_guard;
            if og.enabled && estimate_tokens(&forwarded_res) > og.max_result_tokens {
                // Always archive the redacted representation so raw secrets never hit disk
                let full_redacted = serde_json::to_string_pretty(&redacted_res)
                    .unwrap_or_else(|_| redacted_res.to_string());
                let archive_hint = self
                    .recorder
                    .archive_output_text(&full_redacted)
                    .ok()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|| "~/.mcp-gate/blobs/".to_string());

                if let Some(outcome) =
                    compact_tool_result(&forwarded_res, og.max_result_tokens, &archive_hint)
                {
                    forwarded_res = outcome.compacted_value;
                    est_tokens = outcome.compacted_tokens;
                    tokens_saved = outcome.tokens_saved;
                    let (audit_compacted, _) = self.redactor.redact_json(&forwarded_res);
                    result_redacted_json = serde_json::to_string(&audit_compacted).ok();
                    resp.result = Some(forwarded_res);
                } else if redact_inbound {
                    resp.result = Some(redacted_res);
                }
            } else if redact_inbound {
                resp.result = Some(redacted_res);
            }
        } else if let Some(ref mut err) = resp.error {
            let (redacted_msg, mut findings) = self.redactor.redact_text(&err.message);
            let mut redacted_data_val = None;
            if let Some(ref data) = err.data {
                let (rd, data_findings) = self.redactor.redact_json(data);
                findings.extend(data_findings);
                redacted_data_val = Some(rd);
            }
            inbound_redactions = findings.len();
            if inbound_redactions > 0 {
                let source = ctx.tool_name.as_deref().unwrap_or(&ctx.method);
                self.policy.mark_private_taint(source);
            }

            if self.policy.config().security.redact_secrets.inbound && inbound_redactions > 0 {
                err.message = redacted_msg;
                if let Some(rd) = redacted_data_val {
                    err.data = Some(rd);
                }
            }
            let audit_err = serde_json::to_value(&*err).unwrap_or(Value::Null);
            let (audit_redacted, _) = self.redactor.redact_json(&audit_err);
            result_redacted_json = serde_json::to_string(&audit_redacted).ok();
        }

        // Record tool calls & resource reads (skip noisy ping/initialize unless desired)
        if ctx.tool_name.is_some() {
            let mut ev = EventRecord {
                id: ctx.event_id,
                session_id: self.session_id.clone(),
                server_name: self.server_name.clone(),
                rpc_method: ctx.method,
                tool_name: ctx.tool_name,
                decision: ctx.decision_label,
                matched_rule: ctx.matched_rule,
                reason: ctx.reason,
                args_redacted_json: ctx.args_redacted_json,
                result_redacted_json,
                secrets_redacted_count: ctx.outbound_redactions + inbound_redactions,
                est_tokens,
                tokens_saved,
                latency_ms: ctx.started_at.elapsed().as_millis() as u64,
                created_at: Utc::now().timestamp_millis(),
                prev_hash: None,
                event_hash: None,
            };
            let _ = self.recorder.record_event_chained(&mut ev);
            self.hub.publish_event(&ev);
        }

        resp
    }

    fn inspect_tools_list_response(
        &self,
        mut resp: JsonRpcResponse,
        ctx: PendingRequestContext,
    ) -> JsonRpcResponse {
        let sec = &self.policy.config().security;
        let tools = extract_tools_from_list_response(&resp);
        if tools.is_empty() {
            return resp;
        }

        let mut blocked_tool_names: Vec<String> = Vec::new();
        for tool in &tools {
            let findings = if sec.prompt_injection_scan != EnforcementMode::Off {
                scan_tool_poisoning(tool)
            } else {
                Vec::new()
            };

            let verification = self
                .recorder
                .verify_or_pin_tool(&self.server_name, tool, &findings);

            match verification {
                Ok(PinVerification::Poisoned { findings }) => {
                    self.hub
                        .publish_tool_alert(&self.server_name, &tool.name, "poisoned");
                    let detail = findings
                        .iter()
                        .map(|f| format!("{}: {}", f.rule_id, f.detail))
                        .collect::<Vec<_>>()
                        .join("; ");
                    let should_block = sec.prompt_injection_scan == EnforcementMode::Enforce
                        || sec.tool_pinning == EnforcementMode::Enforce;
                    if should_block {
                        blocked_tool_names.push(tool.name.clone());
                    }
                    let mut ev = EventRecord {
                        id: Uuid::new_v4().to_string(),
                        session_id: self.session_id.clone(),
                        server_name: self.server_name.clone(),
                        rpc_method: "tools/list".to_string(),
                        tool_name: Some(tool.name.clone()),
                        decision: if should_block {
                            "blocked_poisoning".to_string()
                        } else {
                            "allow".to_string()
                        },
                        matched_rule: "tool-poisoning-detector".to_string(),
                        reason: Some(detail),
                        args_redacted_json: json!({ "fingerprint": tool.fingerprint_sha256 })
                            .to_string(),
                        result_redacted_json: None,
                        secrets_redacted_count: 0,
                        est_tokens: estimate_tokens(&json!(tool.description)),
                        tokens_saved: 0,
                        latency_ms: ctx.started_at.elapsed().as_millis() as u64,
                        created_at: Utc::now().timestamp_millis(),
                        prev_hash: None,
                        event_hash: None,
                    };
                    let _ = self.recorder.record_event_chained(&mut ev);
                    self.hub.publish_event(&ev);
                }
                Ok(PinVerification::RugPullDetected {
                    expected_sha256,
                    actual_sha256,
                }) => {
                    self.hub
                        .publish_tool_alert(&self.server_name, &tool.name, "drifted");
                    let should_block = sec.tool_pinning == EnforcementMode::Enforce;
                    if should_block {
                        blocked_tool_names.push(tool.name.clone());
                    }
                    let mut ev = EventRecord {
                        id: Uuid::new_v4().to_string(),
                        session_id: self.session_id.clone(),
                        server_name: self.server_name.clone(),
                        rpc_method: "tools/list".to_string(),
                        tool_name: Some(tool.name.clone()),
                        decision: if should_block {
                            "blocked_poisoning".to_string()
                        } else {
                            "allow".to_string()
                        },
                        matched_rule: "tool-pinning-rug-pull".to_string(),
                        reason: Some(format!(
                            "Tool schema mutated silently! expected {}.., got {}..",
                            &expected_sha256[..12],
                            &actual_sha256[..12]
                        )),
                        args_redacted_json: json!({
                            "expected_sha256": expected_sha256,
                            "actual_sha256": actual_sha256,
                        })
                        .to_string(),
                        result_redacted_json: None,
                        secrets_redacted_count: 0,
                        est_tokens: 0,
                        tokens_saved: 0,
                        latency_ms: ctx.started_at.elapsed().as_millis() as u64,
                        created_at: Utc::now().timestamp_millis(),
                        prev_hash: None,
                        event_hash: None,
                    };
                    let _ = self.recorder.record_event_chained(&mut ev);
                    self.hub.publish_event(&ev);
                }
                _ => {}
            }
        }

        // Strip blocked/poisoned tools from the tools/list array so the Agent never sees them
        if !blocked_tool_names.is_empty() {
            if let Some(tools_arr) = resp
                .result
                .as_mut()
                .and_then(|r| r.get_mut("tools"))
                .and_then(|t| t.as_array_mut())
            {
                tools_arr.retain(|entry| {
                    entry
                        .get("name")
                        .and_then(|n| n.as_str())
                        .map(|name| !blocked_tool_names.iter().any(|b| b == name))
                        .unwrap_or(true)
                });
            }
        }

        resp
    }
}
