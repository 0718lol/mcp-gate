use anyhow::{Context, Result};
use gate_protocol::{error_codes, JsonRpcId, JsonRpcMessage, JsonRpcResponse};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinSet;

use crate::pipeline::{GatePipeline, PendingRequestContext, PreForwardOutcome};
use crate::sandbox::{prepare_sandboxed_command, SandboxConfig};

/// Runs a transparent, zero-stdout-pollution stdio MCP proxy around an upstream child process.
pub async fn run_stdio_wrap(
    pipeline: GatePipeline,
    cmd: String,
    args: Vec<String>,
    sandbox: SandboxConfig,
) -> Result<()> {
    let mut prepared = prepare_sandboxed_command(&cmd, &args, &sandbox)?;
    let mut child = prepared
        .command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to spawn upstream MCP server '{cmd}'"))?;

    let child_stdin = child
        .stdin
        .take()
        .context("upstream child stdin unavailable")?;
    let child_stdout = child
        .stdout
        .take()
        .context("upstream child stdout unavailable")?;

    let pending: Arc<Mutex<HashMap<JsonRpcId, PendingRequestContext>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Dedicated writer channels guarantee serialized, atomic newline-delimited JSON-RPC frames
    let (to_client_tx, mut to_client_rx) = mpsc::channel::<String>(256);
    let (to_server_tx, mut to_server_rx) = mpsc::channel::<String>(256);

    let client_writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = to_client_rx.recv().await {
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.write_all(b"\n").await.is_err() {
                break;
            }
            if stdout.flush().await.is_err() {
                break;
            }
        }
    });

    let server_writer = tokio::spawn(async move {
        let mut stdin = child_stdin;
        while let Some(line) = to_server_rx.recv().await {
            if stdin.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdin.write_all(b"\n").await.is_err() {
                break;
            }
            if stdin.flush().await.is_err() {
                break;
            }
        }
    });

    // Upstream server stdout -> MCP client stdout
    let server_reader = {
        let pipeline = pipeline.clone();
        let pending = Arc::clone(&pending);
        let to_client_tx = to_client_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(child_stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.trim().is_empty() {
                    continue;
                }
                match JsonRpcMessage::parse_line(&line) {
                    Ok(JsonRpcMessage::Response(resp)) => {
                        let ctx = {
                            let mut map = pending.lock().await;
                            map.remove(&resp.id)
                        };
                        let final_resp = if let Some(ctx) = ctx {
                            pipeline.inspect_response(resp, ctx)
                        } else {
                            resp
                        };
                        if let Ok(out) = JsonRpcMessage::Response(final_resp).to_line() {
                            let _ = to_client_tx.send(out).await;
                        }
                    }
                    Ok(other) => {
                        // Server-initiated notifications/requests pass through untouched
                        if let Ok(out) = other.to_line() {
                            let _ = to_client_tx.send(out).await;
                        }
                    }
                    Err(_) => {
                        // Never silently drop unknown protocol frames; forward raw line
                        let _ = to_client_tx.send(line).await;
                    }
                }
            }
        })
    };

    // MCP client stdin -> GatePipeline -> Upstream server stdin
    let mut in_flight = JoinSet::new();
    let mut client_lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = client_lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        // Reap completed tasks so JoinSet doesn't grow unbounded on long sessions
        while in_flight.try_join_next().is_some() {}

        match JsonRpcMessage::parse_line(&line) {
            Ok(JsonRpcMessage::Request(req)) => {
                let pipeline = pipeline.clone();
                let pending = Arc::clone(&pending);
                let to_server_tx = to_server_tx.clone();
                let to_client_tx = to_client_tx.clone();

                // Spawn per-request task so an `ask` approval never head-of-line blocks other RPCs!
                in_flight.spawn(async move {
                    match pipeline.inspect_request(req).await {
                        PreForwardOutcome::Forward { request, ctx } => {
                            let id = request.id.clone();
                            {
                                let mut map = pending.lock().await;
                                map.insert(id.clone(), ctx);
                            }
                            if let Ok(out) = JsonRpcMessage::Request(request).to_line() {
                                if to_server_tx.send(out).await.is_err() {
                                    let mut map = pending.lock().await;
                                    map.remove(&id);
                                    let err = JsonRpcResponse::error(
                                        id,
                                        error_codes::UPSTREAM_ERROR,
                                        "[mcp-gate] Upstream MCP server stdin closed unexpectedly.",
                                        None,
                                    );
                                    if let Ok(err_line) = JsonRpcMessage::Response(err).to_line() {
                                        let _ = to_client_tx.send(err_line).await;
                                    }
                                }
                            }
                        }
                        PreForwardOutcome::ShortCircuit(resp) => {
                            if let Ok(out) = JsonRpcMessage::Response(resp).to_line() {
                                let _ = to_client_tx.send(out).await;
                            }
                        }
                    }
                });
            }
            Ok(other) => {
                if let Ok(out) = other.to_line() {
                    let _ = to_server_tx.send(out).await;
                }
            }
            Err(_) => {
                let _ = to_server_tx.send(line).await;
            }
        }
    }

    // Drain all in-flight inspection/approval tasks before closing upstream stdin
    while in_flight.join_next().await.is_some() {}

    drop(to_server_tx);
    let _ = server_writer.await;
    let _ = server_reader.await;
    drop(to_client_tx);
    let _ = client_writer.await;
    let _ = child.wait().await;
    let _ = pipeline.recorder.end_session(&pipeline.session_id);

    Ok(())
}
