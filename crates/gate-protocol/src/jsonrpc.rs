use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Custom JSON-RPC 2.0 application error codes used by `mcp-gate`.
pub mod error_codes {
    pub const POLICY_DENIED: i64 = -32001;
    pub const APPROVAL_DENIED: i64 = -32002;
    pub const APPROVAL_TIMEOUT: i64 = -32003;
    pub const TOOL_POISONING_BLOCKED: i64 = -32004;
    pub const LOOP_BREAKER_TRIPPED: i64 = -32005;
    pub const UPSTREAM_ERROR: i64 = -32010;
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid JSON-RPC payload: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("message missing required JSON-RPC 2.0 fields")]
    InvalidStructure,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    Number(i64),
    String(String),
    Null,
}

impl std::fmt::Display for JsonRpcId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JsonRpcId::Number(n) => write!(f, "{n}"),
            JsonRpcId::String(s) => write!(f, "{s}"),
            JsonRpcId::Null => write!(f, "null"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn error(
        id: JsonRpcId,
        code: i64,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }

    pub fn ok(id: JsonRpcId, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum JsonRpcMessage {
    Request(JsonRpcRequest),
    Notification(JsonRpcNotification),
    Response(JsonRpcResponse),
}

impl JsonRpcMessage {
    /// Parse a single newline-delimited JSON-RPC 2.0 frame.
    pub fn parse_line(line: &str) -> Result<Self, ProtocolError> {
        let raw: Value = serde_json::from_str(line.trim())?;
        Self::from_value(raw)
    }

    pub fn from_value(val: Value) -> Result<Self, ProtocolError> {
        let obj = val.as_object().ok_or(ProtocolError::InvalidStructure)?;
        let has_method = obj.contains_key("method");
        let has_id = obj.contains_key("id");
        let has_result_or_error = obj.contains_key("result") || obj.contains_key("error");

        if has_method && has_id {
            Ok(Self::Request(serde_json::from_value(val)?))
        } else if has_method {
            Ok(Self::Notification(serde_json::from_value(val)?))
        } else if has_id && has_result_or_error {
            Ok(Self::Response(serde_json::from_value(val)?))
        } else {
            Err(ProtocolError::InvalidStructure)
        }
    }

    /// Serialize to a single-line JSON string guaranteed to contain no embedded newlines.
    pub fn to_line(&self) -> Result<String, ProtocolError> {
        let s = match self {
            JsonRpcMessage::Request(r) => serde_json::to_string(r)?,
            JsonRpcMessage::Notification(n) => serde_json::to_string(n)?,
            JsonRpcMessage::Response(r) => serde_json::to_string(r)?,
        };
        Ok(s)
    }
}

/// Parsed parameters for an MCP `tools/call` request.
#[derive(Debug, Clone)]
pub struct ToolCallParams {
    pub name: String,
    pub arguments: Value,
}

impl JsonRpcRequest {
    /// Extracts tool name and arguments if this request is an MCP `tools/call`.
    pub fn as_tool_call(&self) -> Option<ToolCallParams> {
        if self.method != "tools/call" {
            return None;
        }
        let params = self.params.as_ref()?.as_object()?;
        let name = params.get("name")?.as_str()?.to_string();
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        Some(ToolCallParams { name, arguments })
    }

    /// Extracts resource URI if this request is an MCP `resources/read`.
    pub fn as_resource_read_uri(&self) -> Option<&str> {
        if self.method != "resources/read" {
            return None;
        }
        self.params.as_ref()?.get("uri")?.as_str()
    }

    /// Replaces the `arguments` object of a `tools/call` request (e.g., after secret redaction).
    pub fn set_tool_call_arguments(&mut self, new_args: Value) {
        if self.method == "tools/call" {
            if let Some(obj) = self.params.as_mut().and_then(|v| v.as_object_mut()) {
                obj.insert("arguments".to_string(), new_args);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn roundtrip_request_and_response() {
        let line = r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"README.md"}}}"#;
        let msg = JsonRpcMessage::parse_line(line).unwrap();
        match msg {
            JsonRpcMessage::Request(req) => {
                assert_eq!(req.id, JsonRpcId::Number(42));
                let tc = req.as_tool_call().unwrap();
                assert_eq!(tc.name, "read_file");
                assert_eq!(tc.arguments["path"], json!("README.md"));
            }
            _ => panic!("expected request"),
        }
    }

    #[test]
    fn parse_notification_without_id() {
        let line = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let msg = JsonRpcMessage::parse_line(line).unwrap();
        assert!(matches!(msg, JsonRpcMessage::Notification(_)));
    }

    #[test]
    fn construct_policy_denied_response_single_line() {
        let resp = JsonRpcResponse::error(
            JsonRpcId::String("req-1".into()),
            error_codes::POLICY_DENIED,
            "Blocked by policy\nline2",
            None,
        );
        let serialized = JsonRpcMessage::Response(resp).to_line().unwrap();
        assert!(!serialized.contains('\n'));
        assert!(serialized.contains("-32001"));
    }
}
