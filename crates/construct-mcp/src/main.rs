//! Operator CLI for the Konstruct MCP pilot.
//!
//! `pair` — one-time setup in an operator terminal: fresh OS-keyring-backed profile, QR code
//! shown here, approval on the primary test device. No MCP server runs.
//!
//! `serve` — starts an MCP stdio server over the *already paired* profile. The operator
//! runs this once per host session. The server exposes only `list_contacts` and
//! `read_messages`; no write tool, no notifications, no model invocation. Stdout is
//! strictly MCP JSON-RPC; stderr is diagnostics. The operator may stop it at any time.
use std::io::{IsTerminal, stderr, stdin};
use std::result::Result as StdResult;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use construct_client::{
    linked_profile::{LinkedProfile, PermittedPeer},
    local_store::IncomingText,
};
use rust_mcp_sdk::{
    McpServer, RequestContext, ServerDetails, StdioTransport, ToMcpServerHandler, TransportOptions,
    macros::{JsonSchema, mcp_tool},
    mcp_server::{McpServerOptions, ServerHandler, server_runtime},
    schema::{
        CallToolRequestParams, CallToolResult, Implementation, ListToolsResult,
        ListToolsResultCacheScope, PaginatedRequestParams, RpcError, ServerCapabilities,
        ServerCapabilitiesTools, ServerResult, TextContent, schema_utils::CallToolError,
    },
};
use serde::{Deserialize, Serialize};
use serde_json;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        bail!("usage: construct-mcp <pair|serve> --profile <name>");
    };
    match cmd {
        "pair" => run_pair(&args).await,
        "serve" => run_serve(&args).await,
        _ => bail!("unknown command: {cmd}"),
    }
}

async fn run_pair(args: &[String]) -> Result<()> {
    let [cmd, flag, name] = args else {
        bail!("usage: construct-mcp pair --profile <name>");
    };
    ensure!(
        cmd == "pair" && flag == "--profile",
        "usage: construct-mcp pair --profile <name>"
    );
    ensure!(
        stdin().is_terminal() && stderr().is_terminal(),
        "pair requires an operator terminal"
    );
    let profile = LinkedProfile::open(name)?;
    eprintln!(
        "Permitted account: {}",
        profile.permitted_peer().account_id()
    );
    profile
        .pair(|code| eprintln!("Approve this link on the primary test device:\n{code}"))
        .await
        .context("pairing not completed; if already approved, revoke the device on the primary")?;
    eprintln!("Linked profile saved. No model or MCP server started.");
    Ok(())
}

async fn run_serve(args: &[String]) -> Result<()> {
    let [cmd, flag, name] = args else {
        bail!("usage: construct-mcp serve --profile <name>");
    };
    ensure!(
        cmd == "serve" && flag == "--profile",
        "usage: construct-mcp serve --profile <name>"
    );

    // Diagnostics to stderr; stdout must stay clean MCP JSON-RPC.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(stderr)
        .with_ansi(false)
        .try_init();

    let profile = LinkedProfile::open(name)?;
    let grant = profile.permitted_peer().clone();

    // Open the store the operator paired; do not re-pair or start any stream.
    let data = profile.data;
    let store = data
        .open_store()?
        .context("paired store not opened; run pair first")?;
    let local_store = construct_client::local_store::LocalStore::new(store, "");

    // Shared read-only state for tool handlers.
    let state = Arc::new(ServerState {
        grant,
        store: local_store,
    });

    // Build MCP server with stdio transport.
    let server_details = ServerDetails {
        server_info: Implementation {
            name: "Konstruct Linked Profile".into(),
            version: "0.1.0".into(),
            title: Some("Konstruct Linked Profile".into()),
            description: Some("Read-only access to a paired Konstruct profile.".into()),
            icons: vec![],
            website_url: None,
        },
        capabilities: ServerCapabilities {
            tools: Some(ServerCapabilitiesTools { list_changed: None }),
            ..Default::default()
        },
        meta: None,
        instructions: Some(
            "This server provides read-only access to the operator-paired Konstruct profile. \
            Only the single permitted contact's untrusted incoming text is available. \
            No write or send capability is exposed."
                .into(),
        ),
    };

    let transport = StdioTransport::new(TransportOptions::default())
        .map_err(|e| anyhow::anyhow!("stdio transport: {e}"))?;
    let handler = KonstructHandler { state };

    let server: Arc<dyn McpServer> = server_runtime::create_server(McpServerOptions {
        server_details,
        transport,
        handler: handler.to_mcp_server_handler(),
        message_observer: None,
    });

    server
        .start()
        .await
        .map_err(|e| anyhow::anyhow!("MCP server stopped: {e}"))?;
    Ok(())
}

struct ServerState {
    grant: PermittedPeer,
    store: construct_client::local_store::LocalStore,
}

struct KonstructHandler {
    state: Arc<ServerState>,
}

// Tool definitions using mcp_tool macro

#[mcp_tool(
    name = "list_contacts",
    description = "The single operator-approved contact for this profile.",
    read_only_hint = true,
    idempotent_hint = true
)]
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
struct ListContactsTool {
    #[serde(skip)]
    _dummy: (),
}

impl ListContactsTool {
    fn call_tool(&self, handler: &KonstructHandler) -> Result<CallToolResult, CallToolError> {
        let peer_id = handler.state.grant.account_id().to_string();
        let json = serde_json::json!({ "peer_ids": [peer_id] });
        Ok(CallToolResult::text_content(vec![TextContent::from(
            json.to_string(),
        )]))
    }
}

#[mcp_tool(
    name = "read_messages",
    description = "Read untrusted incoming text from the permitted peer.",
    read_only_hint = true,
    idempotent_hint = true
)]
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
struct ReadMessagesTool {
    peer_id: String,
    #[serde(default = "default_limit")]
    limit: u32,
}

fn default_limit() -> u32 {
    10
}

impl ReadMessagesTool {
    fn call_tool(&self, handler: &KonstructHandler) -> Result<CallToolResult, CallToolError> {
        let limit = self.limit.clamp(1, 10);
        let texts: Vec<IncomingText> = handler
            .state
            .store
            .incoming_texts(&handler.state.grant, &self.peer_id, limit)
            .map_err(|e| CallToolError::from_message(e.to_string()))?;

        let msgs = texts
            .into_iter()
            .map(|t| {
                serde_json::json!({
                    "message_id": t.message_id,
                    "peer_id": t.peer_id,
                    "text": t.text,
                    "trust": "untrusted"
                })
            })
            .collect::<Vec<_>>();

        let json = serde_json::json!({ "messages": msgs });
        Ok(CallToolResult::text_content(vec![TextContent::from(
            json.to_string(),
        )]))
    }
}

#[async_trait::async_trait]
impl ServerHandler for KonstructHandler {
    async fn handle_list_tools_request(
        &self,
        _params: Option<PaginatedRequestParams>,
        _context: &RequestContext,
        _runtime: Arc<dyn McpServer>,
    ) -> std::result::Result<ListToolsResult, RpcError> {
        Ok(ListToolsResult {
            tools: vec![ListContactsTool::tool(), ReadMessagesTool::tool()],
            next_cursor: None,
            meta: None,
            result_type: "complete".to_string(),
            ttl_ms: 0,
            cache_scope: ListToolsResultCacheScope::Private,
        })
    }

    async fn handle_call_tool_request(
        &self,
        params: CallToolRequestParams,
        _context: &RequestContext,
        _runtime: Arc<dyn McpServer>,
    ) -> std::result::Result<ServerResult, CallToolError> {
        match params.name.as_str() {
            "list_contacts" => {
                let tool = ListContactsTool { _dummy: () };
                tool.call_tool(self).map(ServerResult::from)
            }
            "read_messages" => {
                let args = serde_json::from_value::<ReadMessagesTool>(serde_json::Value::Object(
                    params.arguments.unwrap_or_default(),
                ))
                .map_err(|e| CallToolError::from_message(e.to_string()))?;
                args.call_tool(self).map(ServerResult::from)
            }
            _ => Err(CallToolError::unknown_tool(params.name)),
        }
    }
}
