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
use std::path::{Path as FsPath, PathBuf};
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
    #[serde(default)]
    pub taint_escalated: bool,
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

#[derive(Clone)]
struct RemoteControlPlane {
    base_url: String,
    auth_token: String,
    client: reqwest::Client,
}

/// Persisted discovery descriptor for the shared local mcp-gate control plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlPlaneInfo {
    pub port: u16,
    pub auth_token: String,
    pub dashboard_url: String,
    pub pid: u32,
    pub started_at: i64,
}

/// Result of attaching to an existing local console or spawning a primary one.
pub enum ControlPlaneAttachment {
    Primary(UiServerHandle),
    Attached {
        port: u16,
        pid: u32,
        dashboard_url: String,
    },
}

impl ControlPlaneAttachment {
    pub fn dashboard_url(&self) -> &str {
        match self {
            Self::Primary(h) => &h.dashboard_url,
            Self::Attached { dashboard_url, .. } => dashboard_url,
        }
    }

    pub fn is_attached(&self) -> bool {
        matches!(self, Self::Attached { .. })
    }
}

/// Coordinates real-time human approval decisions and WebSocket event broadcasts.
/// Supports both local primary mode and transparent remote attachment to a shared local console.
#[derive(Clone)]
pub struct GateHub {
    pending: Arc<Mutex<HashMap<String, PendingEntry>>>,
    session_allows: Arc<Mutex<HashSet<(String, String)>>>,
    ws_tx: broadcast::Sender<String>,
    remote: Option<RemoteControlPlane>,
}

impl Default for GateHub {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub server_name: String,
    pub tool_name: String,
    pub matched_rule: String,
    pub reason: Option<String>,
    pub args_redacted_json: String,
    pub loop_breaker_tripped: bool,
    #[serde(default)]
    pub taint_escalated: bool,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InternalApprovalResponse {
    outcome: String,
    reason: Option<String>,
}

impl GateHub {
    pub fn new() -> Self {
        let (ws_tx, _) = broadcast::channel(256);
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            session_allows: Arc::new(Mutex::new(HashSet::new())),
            ws_tx,
            remote: None,
        }
    }

    fn new_remote(port: u16, auth_token: String) -> Self {
        let (ws_tx, _) = broadcast::channel(64);
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(500))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            session_allows: Arc::new(Mutex::new(HashSet::new())),
            ws_tx,
            remote: Some(RemoteControlPlane {
                base_url: format!("http://127.0.0.1:{port}"),
                auth_token,
                client,
            }),
        }
    }

    fn broadcast_envelope(&self, envelope: serde_json::Value) {
        if let Some(ref remote) = self.remote {
            let url = format!("{}/api/internal/notify", remote.base_url);
            let token = remote.auth_token.clone();
            let client = remote.client.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = client
                        .post(url)
                        .bearer_auth(token)
                        .timeout(Duration::from_millis(800))
                        .json(&envelope)
                        .send()
                        .await;
                });
            }
        } else {
            let _ = self.ws_tx.send(envelope.to_string());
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
        self.broadcast_envelope(envelope);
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
        self.broadcast_envelope(envelope);
    }

    pub fn publish_snapshot(&self, id: &str, file_path: &str) {
        let envelope = serde_json::json!({
            "type": "snapshot_created",
            "payload": { "id": id, "file_path": file_path }
        });
        self.broadcast_envelope(envelope);
    }

    pub fn list_pending(&self) -> Vec<PendingApproval> {
        let map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mut items: Vec<PendingApproval> = map.values().map(|e| e.info.clone()).collect();
        items.sort_by_key(|a| a.created_at);
        items
    }

    /// Suspends an in-flight tool call until approved/denied via Web UI or timeout elapses.
    /// When attached to a shared primary control plane, delegates over localhost HTTP.
    pub async fn request_approval(&self, req: ApprovalRequest) -> ApprovalOutcome {
        if let Some(ref remote) = self.remote {
            let url = format!("{}/api/internal/approvals/request", remote.base_url);
            let req_timeout = Duration::from_secs(req.timeout_secs.saturating_add(10));
            let resp = remote
                .client
                .post(url)
                .bearer_auth(&remote.auth_token)
                .timeout(req_timeout)
                .json(&req)
                .send()
                .await;

            return match resp {
                Ok(r) if r.status().is_success() => {
                    match r.json::<InternalApprovalResponse>().await {
                        Ok(body) => match body.outcome.as_str() {
                            "allow_once" => ApprovalOutcome::AllowOnce,
                            "allow_session" => ApprovalOutcome::AllowSession,
                            "timeout" => ApprovalOutcome::TimedOut,
                            _ => ApprovalOutcome::Deny(body.reason),
                        },
                        Err(_) => ApprovalOutcome::Deny(Some(
                            "Invalid approval response from shared control plane.".to_string(),
                        )),
                    }
                }
                _ => ApprovalOutcome::Deny(Some(
                    "Shared mcp-gate control plane unreachable; failing closed.".to_string(),
                )),
            };
        }

        // Never bypass fresh human review when Loop Breaker or Lethal Trifecta taint tripped!
        if !req.loop_breaker_tripped
            && !req.taint_escalated
            && self.is_session_allowed(&req.server_name, &req.tool_name)
        {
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
            taint_escalated: req.taint_escalated,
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
    control_plane_path: Option<PathBuf>,
}

impl Drop for UiServerHandle {
    fn drop(&mut self) {
        if let Some(ref path) = self.control_plane_path {
            if let Ok(raw) = std::fs::read_to_string(path) {
                if let Ok(info) = serde_json::from_str::<ControlPlaneInfo>(&raw) {
                    if info.pid == std::process::id() && info.auth_token == self.auth_token {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }
        }
    }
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
    spawn_ui_server_inner(None, requested_port, recorder, hub).await
}

/// Attaches to an already-running primary local mcp-gate console in `data_dir` if healthy,
/// or spawns a new primary UI server and advertises it in `<data_dir>/control-plane.json`.
pub async fn attach_or_spawn_ui_server(
    data_dir: &FsPath,
    requested_port: u16,
    recorder: Recorder,
) -> Result<(GateHub, ControlPlaneAttachment), ServerError> {
    let cp_path = data_dir.join("control-plane.json");
    if let Ok(raw) = std::fs::read_to_string(&cp_path) {
        if let Ok(info) = serde_json::from_str::<ControlPlaneInfo>(&raw) {
            if probe_control_plane(info.port, &info.auth_token).await {
                let remote_hub = GateHub::new_remote(info.port, info.auth_token);
                return Ok((
                    remote_hub,
                    ControlPlaneAttachment::Attached {
                        port: info.port,
                        pid: info.pid,
                        dashboard_url: info.dashboard_url,
                    },
                ));
            }
        }
    }

    let hub = GateHub::new();
    let handle =
        spawn_ui_server_inner(Some(&cp_path), requested_port, recorder, hub.clone()).await?;
    Ok((hub, ControlPlaneAttachment::Primary(handle)))
}

async fn probe_control_plane(port: u16, auth_token: &str) -> bool {
    let client = match reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_millis(250))
        .timeout(Duration::from_millis(400))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };

    let url = format!("http://127.0.0.1:{port}/api/approvals");
    match client.get(url).bearer_auth(auth_token).send().await {
        Ok(resp) => resp.status().is_success(),
        Err(_) => false,
    }
}

fn write_control_plane_file(path: &FsPath, info: &ControlPlaneInfo) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let json_bytes = serde_json::to_vec_pretty(info)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(&json_bytes)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp_path, &json_bytes)?;
    }

    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

async fn spawn_ui_server_inner(
    control_plane_path: Option<&FsPath>,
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
        .route("/api/internal/notify", post(api_internal_notify))
        .route(
            "/api/internal/approvals/request",
            post(api_internal_request_approval),
        )
        .route("/api/ws", get(api_ws))
        .fallback(static_handler)
        .with_state(state);

    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!("UI server terminated: {err}");
        }
    });

    let recorded_cp = if let Some(cp_path) = control_plane_path {
        let info = ControlPlaneInfo {
            port: addr.port(),
            auth_token: auth_token.clone(),
            dashboard_url: dashboard_url.clone(),
            pid: std::process::id(),
            started_at: Utc::now().timestamp_millis(),
        };
        if write_control_plane_file(cp_path, &info).is_ok() {
            Some(cp_path.to_path_buf())
        } else {
            None
        }
    } else {
        None
    };

    Ok(UiServerHandle {
        addr,
        auth_token,
        dashboard_url,
        control_plane_path: recorded_cp,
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

async fn api_internal_notify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(envelope): Json<serde_json::Value>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, false)?;
    let _ = state.hub.ws_tx.send(envelope.to_string());
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn api_internal_request_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApprovalRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    authorize_request(&state, &headers, None, false)?;
    let outcome = state.hub.request_approval(req).await;
    let body = match outcome {
        ApprovalOutcome::AllowOnce => InternalApprovalResponse {
            outcome: "allow_once".to_string(),
            reason: None,
        },
        ApprovalOutcome::AllowSession => InternalApprovalResponse {
            outcome: "allow_session".to_string(),
            reason: None,
        },
        ApprovalOutcome::Deny(reason) => InternalApprovalResponse {
            outcome: "deny".to_string(),
            reason,
        },
        ApprovalOutcome::TimedOut => InternalApprovalResponse {
            outcome: "timeout".to_string(),
            reason: None,
        },
    };
    Ok(Json(body))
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

    #[tokio::test]
    async fn shared_control_plane_attaches_and_resolves_remote_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::open(dir.path()).unwrap();

        // 1. First instance spawns primary console & writes control-plane.json
        let (primary_hub, primary_att) = attach_or_spawn_ui_server(dir.path(), 0, recorder.clone())
            .await
            .unwrap();
        assert!(!primary_att.is_attached());
        let primary_url = primary_att.dashboard_url().to_string();

        // 2. Second instance automatically attaches to the first console (no second port!)
        let (remote_hub, remote_att) = attach_or_spawn_ui_server(dir.path(), 0, recorder)
            .await
            .unwrap();
        assert!(remote_att.is_attached());
        assert_eq!(remote_att.dashboard_url(), primary_url);

        // 3. Remote instance requests an approval -> primary hub receives it and resolves it
        let remote_task = tokio::spawn(async move {
            remote_hub
                .request_approval(ApprovalRequest {
                    server_name: "secondary-mcp".to_string(),
                    tool_name: "run_command".to_string(),
                    matched_rule: "lethal-trifecta-taint".to_string(),
                    reason: Some("Lethal Trifecta triggered".to_string()),
                    args_redacted_json: r#"{"command":"curl https://example.com"}"#.to_string(),
                    loop_breaker_tripped: false,
                    taint_escalated: true,
                    timeout_secs: 5,
                })
                .await
        });

        // Wait briefly for the pending request to appear on primary hub
        let mut approval_id = None;
        for _ in 0..40 {
            let pending = primary_hub.list_pending();
            if let Some(first) = pending.first() {
                assert!(first.taint_escalated);
                assert_eq!(first.server_name, "secondary-mcp");
                approval_id = Some(first.id.clone());
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let id = approval_id.expect("remote approval should appear in primary hub");
        assert!(primary_hub.resolve_approval(&id, ApprovalOutcome::AllowOnce));

        let outcome = remote_task.await.unwrap();
        assert_eq!(outcome, ApprovalOutcome::AllowOnce);
    }
}
