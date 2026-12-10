use anyhow::Result;
use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use gate_protocol::{error_codes, JsonRpcMessage, JsonRpcResponse};
use serde_json::Value;

use crate::pipeline::{GatePipeline, PreForwardOutcome};

#[derive(Clone)]
struct ProxyState {
    pipeline: GatePipeline,
    upstream_url: String,
    http_client: reqwest::Client,
}

/// Runs a Streamable HTTP JSON-RPC 2.0 reverse proxy in front of a remote MCP server.
pub async fn run_http_proxy(
    pipeline: GatePipeline,
    listen_addr: String,
    upstream_url: String,
) -> Result<()> {
    let state = ProxyState {
        pipeline,
        upstream_url: upstream_url.clone(),
        http_client: reqwest::Client::new(),
    };

    let app = Router::new()
        .route("/", post(handle_rpc))
        .route("/mcp", post(handle_rpc))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    eprintln!("[mcp-gate] HTTP MCP proxy listening on http://{listen_addr} -> {upstream_url}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn handle_rpc(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    match JsonRpcMessage::from_value(body.clone()) {
        Ok(JsonRpcMessage::Request(req)) => {
            let req_id = req.id.clone();
            match state.pipeline.inspect_request(req).await {
                PreForwardOutcome::ShortCircuit(resp) => {
                    (StatusCode::OK, Json(serde_json::to_value(resp).unwrap())).into_response()
                }
                PreForwardOutcome::Forward { request, ctx } => {
                    let mut outbound = state.http_client.post(&state.upstream_url).json(&request);

                    if let Some(auth) = headers.get(header::AUTHORIZATION) {
                        outbound = outbound.header(header::AUTHORIZATION, auth);
                    }
                    if let Some(sid) = headers.get("mcp-session-id") {
                        outbound = outbound.header("mcp-session-id", sid);
                    }

                    match outbound.send().await {
                        Ok(resp) => match resp.json::<Value>().await {
                            Ok(val) => match JsonRpcMessage::from_value(val.clone()) {
                                Ok(JsonRpcMessage::Response(rpc_resp)) => {
                                    let final_resp = state.pipeline.inspect_response(rpc_resp, ctx);
                                    (
                                        StatusCode::OK,
                                        Json(serde_json::to_value(final_resp).unwrap()),
                                    )
                                        .into_response()
                                }
                                _ => (StatusCode::OK, Json(val)).into_response(),
                            },
                            Err(e) => {
                                let err = JsonRpcResponse::error(
                                    req_id,
                                    error_codes::UPSTREAM_ERROR,
                                    format!("Upstream returned invalid JSON: {e}"),
                                    None,
                                );
                                (
                                    StatusCode::BAD_GATEWAY,
                                    Json(serde_json::to_value(err).unwrap()),
                                )
                                    .into_response()
                            }
                        },
                        Err(e) => {
                            let err = JsonRpcResponse::error(
                                req_id,
                                error_codes::UPSTREAM_ERROR,
                                format!("Failed to reach upstream MCP server: {e}"),
                                None,
                            );
                            (
                                StatusCode::BAD_GATEWAY,
                                Json(serde_json::to_value(err).unwrap()),
                            )
                                .into_response()
                        }
                    }
                }
            }
        }
        _ => {
            // Notifications or non-standard payloads forward directly
            match state
                .http_client
                .post(&state.upstream_url)
                .json(&body)
                .send()
                .await
            {
                Ok(resp) => {
                    let status =
                        StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
                    let text = resp.text().await.unwrap_or_default();
                    (status, text).into_response()
                }
                Err(e) => (StatusCode::BAD_GATEWAY, format!("Upstream error: {e}")).into_response(),
            }
        }
    }
}
