use anyhow::Result;
use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use gate_protocol::{error_codes, JsonRpcMessage, JsonRpcResponse};
use serde_json::Value;
use std::time::Duration;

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
    let http_client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(90))
        .build()?;

    let state = ProxyState {
        pipeline,
        upstream_url: upstream_url.clone(),
        http_client,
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

fn forward_request_headers(
    mut req: reqwest::RequestBuilder,
    headers: &HeaderMap,
) -> reqwest::RequestBuilder {
    for key in [header::AUTHORIZATION, header::ACCEPT] {
        if let Some(v) = headers.get(&key) {
            req = req.header(key, v);
        }
    }
    if let Some(sid) = headers.get("mcp-session-id") {
        req = req.header("mcp-session-id", sid);
    }
    if let Some(ver) = headers.get("mcp-protocol-version") {
        req = req.header("mcp-protocol-version", ver);
    }
    req
}

fn extract_mcp_response_headers(upstream_headers: &reqwest::header::HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    if let Some(sid) = upstream_headers.get("mcp-session-id") {
        if let Ok(hv) = HeaderValue::from_bytes(sid.as_bytes()) {
            out.insert("mcp-session-id", hv);
        }
    }
    out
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
                PreForwardOutcome::ShortCircuit(resp) => (
                    StatusCode::OK,
                    Json(serde_json::to_value(resp).unwrap_or(Value::Null)),
                )
                    .into_response(),
                PreForwardOutcome::Forward { request, ctx } => {
                    let outbound = forward_request_headers(
                        state.http_client.post(&state.upstream_url).json(&request),
                        &headers,
                    );

                    match outbound.send().await {
                        Ok(resp) => {
                            let status = StatusCode::from_u16(resp.status().as_u16())
                                .unwrap_or(StatusCode::OK);
                            let resp_headers = extract_mcp_response_headers(resp.headers());
                            let raw_text = resp.text().await.unwrap_or_default();
                            if raw_text.trim().is_empty() {
                                return (status, resp_headers, raw_text).into_response();
                            }
                            match serde_json::from_str::<Value>(&raw_text) {
                                Ok(val) => match JsonRpcMessage::from_value(val.clone()) {
                                    Ok(JsonRpcMessage::Response(rpc_resp)) => {
                                        let final_resp =
                                            state.pipeline.inspect_response(rpc_resp, ctx);
                                        (
                                            status,
                                            resp_headers,
                                            Json(
                                                serde_json::to_value(final_resp)
                                                    .unwrap_or(Value::Null),
                                            ),
                                        )
                                            .into_response()
                                    }
                                    _ => (status, resp_headers, Json(val)).into_response(),
                                },
                                Err(e) => {
                                    let err = JsonRpcResponse::error(
                                        req_id,
                                        error_codes::UPSTREAM_ERROR,
                                        format!("Upstream returned non-JSON body: {e}"),
                                        None,
                                    );
                                    (
                                        StatusCode::BAD_GATEWAY,
                                        resp_headers,
                                        Json(serde_json::to_value(err).unwrap_or(Value::Null)),
                                    )
                                        .into_response()
                                }
                            }
                        }
                        Err(e) => {
                            let err = JsonRpcResponse::error(
                                req_id,
                                error_codes::UPSTREAM_ERROR,
                                format!("Failed to reach upstream MCP server: {e}"),
                                None,
                            );
                            (
                                StatusCode::BAD_GATEWAY,
                                Json(serde_json::to_value(err).unwrap_or(Value::Null)),
                            )
                                .into_response()
                        }
                    }
                }
            }
        }
        _ => {
            // Notifications (e.g. notifications/initialized) forward with auth & session headers intact
            let outbound = forward_request_headers(
                state.http_client.post(&state.upstream_url).json(&body),
                &headers,
            );
            match outbound.send().await {
                Ok(resp) => {
                    let status =
                        StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
                    let resp_headers = extract_mcp_response_headers(resp.headers());
                    let text = resp.text().await.unwrap_or_default();
                    (status, resp_headers, text).into_response()
                }
                Err(e) => (StatusCode::BAD_GATEWAY, format!("Upstream error: {e}")).into_response(),
            }
        }
    }
}
