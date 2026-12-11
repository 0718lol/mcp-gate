use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::{header, HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use gate_recorder::{EventRecord, Recorder};
use rand::RngCore;
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

#[derive(Embed)]
#[folder = "../../web/dist"]
struct WebAssets;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("failed to bind local UI server: {0}")]
    Bind(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApproval {
    pub id: String,
    pub server_name: String,
    pub tool_name: String,
    pub matched_rule: String,
    pub reason: Option<String>,
    pub args_redacted_json: String,
    pub loop_breaker_tripped: bool,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    AllowOnce,
    AllowSession,
    Deny(Option<String>),
    TimedOut,
}

struct PendingEntry {
    info: PendingApproval,
    responder: oneshot::Sender<ApprovalOutcome>,
}

/// Coordinates real-time human approval decisions and WebSocket event broadcasts.
#[derive(Clone)]
pub struct GateHub {
    pending: Arc<Mutex<HashMap<String, PendingEntry>>>,
    session_allows: Arc<Mutex<HashSet<(String, String)>>>,
    ws_tx: broadcast::Sender<String>,
}

impl Default for GateHub {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub server_name: String,
    pub tool_name: String,
    pub matched_rule: String,
    pub reason: Option<String>,
    pub args_redacted_json: String,
    pub loop_breaker_tripped: bool,
    pub timeout_secs: u64,
}

impl GateHub {
    pub fn new() -> Self {
        let (ws_tx, _) = broadcast::channel(256);
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            session_allows: Arc::new(Mutex::new(HashSet::new())),
            ws_tx,
        }
    }

    pub fn is_session_allowed(&self, server_name: &str, tool_name: &str) -> bool {
        let set = self
            .session_allows
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set.contains(&(server_name.to_string(), tool_name.to_string()))
    }

    pub fn publish_event(&self, event: &EventRecord) {
        let envelope = serde_json::json!({
            "type": "event",
            "payload": event,
        });
        let _ = self.ws_tx.send(envelope.to_string());
    }

    pub fn publish_tool_alert(&self, server_name: &str, tool_name: &str, status: &str) {
        let envelope = serde_json::json!({
            "type": "tool_alert",
            "payload": {
                "server_name": server_name,
                "tool_name": tool_name,
                "status": status,
            }
        });
        let _ = self.ws_tx.send(envelope.to_string());
    }

    pub fn publish_snapshot(&self, id: &str, file_path: &str) {
        let envelope = serde_json::json!({
            "type": "snapshot_created",
            "payload": { "id": id, "file_path": file_path }
        });
        let _ = self.ws_tx.send(envelope.to_string());
    }

    pub fn list_pending(&self) -> Vec<PendingApproval> {
        let map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mut items: Vec<PendingApproval> = map.values().map(|e| e.info.clone()).collect();
        items.sort_by_key(|a| a.created_at);
        items
    }

    /// Suspends an in-flight tool call until approved/denied via Web UI or timeout elapses.
    pub async fn request_approval(&self, req: ApprovalRequest) -> ApprovalOutcome {
        if !req.loop_breaker_tripped && self.is_session_allowed(&req.server_name, &req.tool_name) {
            return ApprovalOutcome::AllowSession;
        }

        let id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp_millis();
        let timeout_secs = req.timeout_secs;
        let info = PendingApproval {
            id: id.clone(),
            server_name: req.server_name,
            tool_name: req.tool_name,
            matched_rule: req.matched_rule,
            reason: req.reason,
            args_redacted_json: req.args_redacted_json,
            loop_breaker_tripped: req.loop_breaker_tripped,
            created_at: now,
            expires_at: now + (timeout_secs as i64 * 1000),
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                id.clone(),
                PendingEntry {
                    info: info.clone(),
                    responder: tx,
                },
            );
        }

        let envelope = serde_json::json!({
            "type": "approval_requested",
            "payload": info,
        });
        let _ = self.ws_tx.send(envelope.to_string());

        match tokio::time::timeout(Duration::from_secs(timeout_secs), rx).await {
            Ok(Ok(outcome)) => outcome,
            _ => {
                let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&id);
                let _ = self.ws_tx.send(
                    serde_json::json!({
                        "type": "approval_resolved",
                        "payload": { "id": id, "outcome": "timeout" }
                    })
                    .to_string(),
                );
                ApprovalOutcome::TimedOut
            }
        }
    }

    pub fn resolve_approval(&self, id: &str, outcome: ApprovalOutcome) -> bool {
        let entry = {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(id)
        };
        let Some(entry) = entry else {
            return false;
        };

        if matches!(outcome, ApprovalOutcome::AllowSession) {
            let mut set = self
                .session_allows
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            set.insert((entry.info.server_name.clone(), entry.info.tool_name.clone()));
        }

        let label = match &outcome {
            ApprovalOutcome::AllowOnce => "allow_once",
            ApprovalOutcome::AllowSession => "allow_session",
            ApprovalOutcome::Deny(_) => "deny",
            ApprovalOutcome::TimedOut => "timeout",
        };
        let _ = entry.responder.send(outcome);
        let _ = self.ws_tx.send(
            serde_json::json!({
                "type": "approval_resolved",
                "payload": { "id": id, "outcome": label }
            })
            .to_string(),
        );
        true
    }
}

#[derive(Clone)]
struct AppState {
    recorder: Recorder,
    hub: GateHub,
    auth_token: String,
    bound_port: u16,
}

pub struct UiServerHandle {
    pub addr: SocketAddr,
    pub auth_token: String,
    pub dashboard_url: String,
}

/// Generates a 256-bit cryptographically random hex token for local console authentication.
pub fn generate_auth_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Spawns the localhost-only embedded Web UI & API server.
/// If `requested_port` is already in use, falls back cleanly to an ephemeral free port.
pub async fn spawn_ui_server(
    requested_port: u16,
    recorder: Recorder,
    hub: GateHub,
) -> Result<UiServerHandle, ServerError> {
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", requested_port)).await {
        Ok(l) => l,
        Err(_) if requested_port != 0 => tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?,
        Err(e) => return Err(ServerError::Bind(e)),
    };

    let addr = listener.local_addr()?;
    let auth_token = generate_auth_token();
    let dashboard_url = format!("http://127.0.0.1:{}/?token={}", addr.port(), auth_token);

    let state = AppState {
        recorder,
        hub,
        auth_token: auth_token.clone(),
        bound_port: addr.port(),
    };

    let app = Router::new()
        .route("/api/health", get(api_health))
        .route("/api/overview", get(api_overview))
        .route("/api/events", get(api_events))
        .route("/api/approvals", get(api_approvals))
        .route("/api/approvals/{id}/decide", post(api_decide_approval))
        .route("/api/tools", get(api_tools))
        .route("/api/tools/{server}/{tool}/trust", post(api_trust_tool))
        .route("/api/snapshots", get(api_snapshots))
        .route("/api/snapshots/{id}/rollback", post(api_rollback_snapshot))
        .route("/api/ws", get(api_ws))
        .fallback(static_handler)
        .with_state(state);

    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!("UI server terminated: {err}");
        }
    });

    Ok(UiServerHandle {
        addr,
        auth_token,
        dashboard_url,
    })
}

/// Validates Host (anti-DNS-rebinding), Origin (anti-CSRF), and constant-time Bearer token.
fn authorize_request(
    state: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
    require_origin_check: bool,
) -> Result<(), (StatusCode, String)> {
    // 1. Strict Host header check (prevents DNS rebinding)
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let allowed_a = format!("127.0.0.1:{}", state.bound_port);
        let allowed_b = format!("localhost:{}", state.bound_port);
        if host != allowed_a && host != allowed_b {
            return Err((
                StatusCode::FORBIDDEN,
                "Rejected invalid Host header".to_string(),
            ));
        }
    }

    // 2. Strict Origin check on state-changing requests (prevents localhost CSRF)
    if require_origin_check {
        if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let allowed_a = format!("http://127.0.0.1:{}", state.bound_port);
            let allowed_b = format!("http://localhost:{}", state.bound_port);
            if origin != allowed_a && origin != allowed_b {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Rejected cross-origin mutation".to_string(),
                ));
            }
        }
    }

    // 3. Bearer or query token check (constant-time equality)
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .or(query_token)
        .unwrap_or("");

    if !constant_time_eq(presented.as_bytes(), state.auth_token.as_bytes()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Missing or invalid mcp-gate session token".to_string(),
        ));
    }

    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn api_health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok", "service": "mcp-gate" }))
}

async fn api_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, false)?;
    let stats = state
        .recorder
        .overview_stats()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(stats))
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<usize>,
    decision: Option<String>,
    q: Option<String>,
}

async fn api_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, false)?;
    let events = state
        .recorder
        .list_events(
            q.limit.unwrap_or(100),
            q.decision.as_deref(),
            q.q.as_deref(),
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(events))
}

async fn api_approvals(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, false)?;
    Ok(Json(state.hub.list_pending()))
}

#[derive(Deserialize)]
struct DecidePayload {
    decision: String,
    reason: Option<String>,
}

async fn api_decide_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<DecidePayload>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, true)?;
    let outcome = match body.decision.as_str() {
        "allow_once" => ApprovalOutcome::AllowOnce,
        "allow_session" => ApprovalOutcome::AllowSession,
        "deny" => ApprovalOutcome::Deny(body.reason.filter(|s| !s.trim().is_empty())),
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unknown decision '{other}'"),
            ))
        }
    };
    if !state.hub.resolve_approval(&id, outcome) {
        return Err((
            StatusCode::NOT_FOUND,
            "approval request already resolved or expired".to_string(),
        ));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn api_tools(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, false)?;
    let pins = state
        .recorder
        .list_tool_pins()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(pins))
}

async fn api_trust_tool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((server, tool)): Path<(String, String)>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, true)?;
    state
        .recorder
        .trust_tool_pin(&server, &tool)
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    state.hub.publish_tool_alert(&server, &tool, "trusted");
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct SnapshotsQuery {
    limit: Option<usize>,
}

async fn api_snapshots(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SnapshotsQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, false)?;
    let snaps = state
        .recorder
        .list_snapshots(q.limit.unwrap_or(50))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(snaps))
}

async fn api_rollback_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, true)?;
    let restored = state
        .recorder
        .rollback(&id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "file_path": restored.file_path,
    })))
}

#[derive(Deserialize)]
struct WsQuery {
    token: Option<String>,
}

async fn api_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, q.token.as_deref(), false)?;
    let rx = state.hub.ws_tx.subscribe();
    Ok(ws.on_upgrade(move |socket| handle_ws(socket, rx)))
}

async fn handle_ws(socket: WebSocket, mut rx: broadcast::Receiver<String>) {
    let (mut sender, mut receiver) = socket.split();

    let send_task = tokio::spawn(async move {
        while let Ok(msg) = rx.recv().await {
            if sender.send(Message::Text(msg.into())).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(_)) = receiver.next().await {}
    send_task.abort();
}

async fn static_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let asset_path = if path.is_empty() { "index.html" } else { path };

    let security_headers = [
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            header::CONTENT_SECURITY_POLICY,
            "frame-ancestors 'none'; base-uri 'self'",
        ),
        (header::REFERRER_POLICY, "no-referrer"),
    ];

    if let Some(file) = WebAssets::get(asset_path) {
        let mime = mime_guess::from_path(asset_path).first_or_octet_stream();
        return (
            security_headers,
            [(header::CONTENT_TYPE, mime.as_ref())],
            file.data,
        )
            .into_response();
    }

    if let Some(index) = WebAssets::get("index.html") {
        return (
            security_headers,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            index.data,
        )
            .into_response();
    }

    (StatusCode::NOT_FOUND, "Embedded Web UI not built").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn test_state() -> AppState {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::open(dir.path()).unwrap();
        AppState {
            recorder,
            hub: GateHub::new(),
            auth_token: "super-secret-token-123".to_string(),
            bound_port: 7474,
        }
    }

    #[test]
    fn rejects_dns_rebinding_host_and_cross_origin_csrf() {
        let state = test_state();

        // Valid localhost + Bearer token succeeds
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:7474"));
        ok_headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:7474"),
        );
        ok_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer super-secret-token-123"),
        );
        assert!(authorize_request(&state, &ok_headers, None, true).is_ok());

        // DNS Rebinding Host header rejected
        let mut rebind_headers = ok_headers.clone();
        rebind_headers.insert(
            header::HOST,
            HeaderValue::from_static("evil.attacker.com:7474"),
        );
        assert_eq!(
            authorize_request(&state, &rebind_headers, None, false)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );

        // Cross-origin CSRF mutation rejected
        let mut csrf_headers = ok_headers.clone();
        csrf_headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert_eq!(
            authorize_request(&state, &csrf_headers, None, true)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );

        // Missing/wrong Bearer token rejected
        let mut bad_tok = ok_headers.clone();
        bad_tok.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        assert_eq!(
            authorize_request(&state, &bad_tok, None, false)
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
}
