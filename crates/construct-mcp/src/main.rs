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
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use construct_client::{
    linked_profile::{LinkedProfile, LinkedSession},
    local_store::{INCOMING_TEXT_WINDOW, IncomingText},
};
use rust_mcp_sdk::{
    McpServer, StdioTransport, ToMcpServerHandler, TransportOptions,
    macros::{JsonSchema, mcp_tool},
    mcp_server::{McpServerOptions, ServerHandler, server_runtime},
    schema::{
        CallToolRequestParams, CallToolResult, Implementation, InitializeResult,
        LATEST_PROTOCOL_VERSION, ListToolsResult, PaginatedRequestParams, RpcError,
        ServerCapabilities, ServerCapabilitiesTools, TextContent, schema_utils::CallToolError,
    },
};
use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        bail!("usage: construct-mcp <pair|serve> --profile <name>");
    };
    match cmd {
        "pair" => run_pair(&args).await,
        "serve" => run_serve(&args).await,
        _ => bail!("usage: construct-mcp <pair|serve> --profile <name>"),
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

    // Do not install a tracing subscriber: ordinary client events and diagnostics can contain
    // other chats, device IDs or server-provided error strings. None belong in a host session.
    let source = LinkedProfile::open(name)
        .and_then(LinkedProfile::start)
        .map_err(|_| anyhow::anyhow!("could not restore the linked profile"))?;
    serve(source).await
}

async fn serve(source: impl ReadProfile) -> Result<()> {
    let transport = StdioTransport::new(TransportOptions::default())
        .map_err(|_| anyhow::anyhow!("stdio transport unavailable"))?;
    let server_details = InitializeResult {
        protocol_version: LATEST_PROTOCOL_VERSION.into(),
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

    let handler = KonstructHandler { source };

    let server: Arc<dyn McpServer> = server_runtime::create_server(McpServerOptions {
        server_details,
        transport,
        handler: handler.to_mcp_server_handler(),
        message_observer: None,
        task_store: None,
        client_task_store: None,
    });

    server
        .start()
        .await
        .map_err(|_| anyhow::anyhow!("MCP server stopped"))
}

trait ReadProfile: Send + Sync + 'static {
    fn permitted_contact(&self) -> impl Future<Output = Result<String>> + Send;
    fn read_messages(
        &self,
        peer: &str,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<IncomingText>>> + Send;
}

impl ReadProfile for LinkedSession {
    async fn permitted_contact(&self) -> Result<String> {
        LinkedSession::permitted_contact(self).await
    }

    async fn read_messages(&self, peer: &str, limit: u32) -> Result<Vec<IncomingText>> {
        LinkedSession::read_messages(self, peer, limit).await
    }
}

struct KonstructHandler<P> {
    source: P,
}

fn profile_unavailable() -> CallToolError {
    CallToolError::from_message("linked profile unavailable or request not permitted")
}

fn invalid_arguments() -> CallToolError {
    CallToolError::from_message("invalid tool arguments")
}

// Tool definitions using mcp_tool macro

#[mcp_tool(
    name = "list_contacts",
    description = "The single operator-approved contact for this profile.",
    read_only_hint = true,
    idempotent_hint = true
)]
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListContactsTool {}

impl ListContactsTool {
    async fn call_tool(&self, source: &impl ReadProfile) -> Result<CallToolResult, CallToolError> {
        let peer_id = source
            .permitted_contact()
            .await
            .map_err(|_| profile_unavailable())?;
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
#[serde(deny_unknown_fields)]
struct ReadMessagesTool {
    peer_id: String,
    #[serde(default = "default_limit")]
    limit: u32,
}

fn default_limit() -> u32 {
    INCOMING_TEXT_WINDOW
}

impl ReadMessagesTool {
    fn requested_limit(&self) -> Result<u32, CallToolError> {
        if (1..=INCOMING_TEXT_WINDOW).contains(&self.limit) {
            Ok(self.limit)
        } else {
            Err(invalid_arguments())
        }
    }

    async fn call_tool(&self, source: &impl ReadProfile) -> Result<CallToolResult, CallToolError> {
        let limit = self.requested_limit()?;
        let texts = source
            .read_messages(&self.peer_id, limit)
            .await
            .map_err(|_| profile_unavailable())?;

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
impl<P: ReadProfile> ServerHandler for KonstructHandler<P> {
    async fn handle_list_tools_request(
        &self,
        _params: Option<PaginatedRequestParams>,
        _runtime: Arc<dyn McpServer>,
    ) -> std::result::Result<ListToolsResult, RpcError> {
        Ok(ListToolsResult {
            tools: vec![ListContactsTool::tool(), ReadMessagesTool::tool()],
            next_cursor: None,
            meta: None,
        })
    }

    async fn handle_call_tool_request(
        &self,
        params: CallToolRequestParams,
        _runtime: Arc<dyn McpServer>,
    ) -> std::result::Result<CallToolResult, CallToolError> {
        let arguments = serde_json::Value::Object(params.arguments.unwrap_or_default());
        match params.name.as_str() {
            "list_contacts" => {
                let args: ListContactsTool =
                    serde_json::from_value(arguments).map_err(|_| invalid_arguments())?;
                args.call_tool(&self.source).await
            }
            "read_messages" => {
                let args: ReadMessagesTool =
                    serde_json::from_value(arguments).map_err(|_| invalid_arguments())?;
                args.call_tool(&self.source).await
            }
            _ => Err(CallToolError::from_message("unknown tool")),
        }
    }
}
