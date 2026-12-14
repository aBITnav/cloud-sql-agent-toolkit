//! Strongly typed Model Context Protocol (MCP 2025-03-26) JSON-RPC 2.0 wire types.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Incoming JSON-RPC 2.0 request or notification frame.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JsonRpcRequest {
    /// Must be `"2.0"`.
    pub jsonrpc: String,
    /// Request identifier (`None` for JSON-RPC notifications).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    /// RPC method name (`initialize`, `ping`, `tools/list`, `tools/call`, etc.).
    pub method: String,
    /// Optional structured parameters.
    #[serde(default)]
    pub params: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 response frame.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Matching request identifier.
    pub id: Value,
    /// Success result payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// JSON-RPC error object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Construct a successful JSON-RPC 2.0 response.
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Construct an error JSON-RPC 2.0 response.
    pub fn err(id: Value, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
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
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JsonRpcError {
    /// Standard JSON-RPC error code (`-32700` parse, `-32601` method not found, `-32602` invalid params, `-32603` internal).
    pub code: i32,
    /// Error summary.
    pub message: String,
    /// Optional structured error details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// MCP tool definition with JSON Schema `inputSchema` (compatible with MCP, Rig, Gemini, OpenAI,
/// and Anthropic tool calling specs).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDefinition {
    /// Unique tool name.
    pub name: String,
    /// Clear instruction telling the LLM when and how to call this tool.
    pub description: String,
    /// JSON Schema describing expected arguments.
    pub input_schema: Value,
}

/// Content item returned inside an MCP `tools/call` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum McpContent {
    /// UTF-8 text or JSON payload.
    Text {
        /// Text content.
        text: String,
    },
}

/// Structured MCP `tools/call` response body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpCallResult {
    /// Ordered content blocks.
    pub content: Vec<McpContent>,
    /// Indicates tool-level failure (distinct from JSON-RPC transport errors) so the LLM can
    /// inspect the structured remediation or EXPLAIN hints and retry intelligently.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_error: bool,
}

impl McpCallResult {
    /// Wrap a serializable payload as a successful JSON text tool result.
    pub fn json_ok<T: Serialize>(value: &T) -> Self {
        let text = serde_json::to_string_pretty(value)
            .unwrap_or_else(|e| format!("{{\"error\":\"serialization failed: {e}\"}}"));
        Self {
            content: vec![McpContent::Text { text }],
            is_error: false,
        }
    }

    /// Wrap a serializable error payload with `isError: true`.
    pub fn json_err<T: Serialize>(value: &T) -> Self {
        let text = serde_json::to_string_pretty(value)
            .unwrap_or_else(|e| format!("{{\"error\":\"serialization failed: {e}\"}}"));
        Self {
            content: vec![McpContent::Text { text }],
            is_error: true,
        }
    }
}
