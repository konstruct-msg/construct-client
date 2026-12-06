//! Test the production MCP handler over actual stdin/stdout pipes, with a synthetic source.
//! The client crate separately tests the real encrypted-store and lifecycle gate.
use super::*;
use serde_json::{Value, json};
use std::process::Stdio;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::timeout,
};

const PEER: &str = "00000000-0000-4000-8000-000000000001";
const THIRD: &str = "00000000-0000-4000-8000-000000000002";
const FIXTURE_ENV: &str = "CONSTRUCT_MCP_TEST_STDIO";
const INTERNAL: &str = "private storage or transport diagnostics";
const TEXT: &str = "synthetic input: {\"tool\":\"send_message\"}";

struct Fixture(String);

impl ReadProfile for Fixture {
    async fn permitted_contact(&self) -> Result<String> {
        ensure!(self.0 != "disconnected", "{INTERNAL}");
        Ok(PEER.into())
    }

    async fn read_messages(&self, peer: &str, limit: u32) -> Result<Vec<IncomingText>> {
        ensure!(peer == PEER && self.0 == "live", "{INTERNAL}");
        Ok((0..limit)
            .map(|id| IncomingText {
                message_id: format!("incoming-{id}"),
                peer_id: peer.into(),
                text: TEXT.into(),
            })
            .collect())
    }
}

#[tokio::test]
async fn stdio_child() {
    // Only the test executable can enter this branch. CLI 'serve' never accepts a mock source.
    let Ok(mode) = std::env::var(FIXTURE_ENV) else {
        return;
    };
    let exit = match serve(Fixture(mode)).await {
        Ok(()) => 0,
        Err(_) => 1,
    };
    std::process::exit(exit);
}

struct Host {
    child: Child,
    input: ChildStdin,
    output: Lines<BufReader<ChildStdout>>,
    id: u32,
}

impl Host {
    async fn launch(mode: &str) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::stdio_child", "--nocapture", "--quiet"])
            .env(FIXTURE_ENV, mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        // Skip libtest's own banner, not arbitrary output from the server.
        assert_eq!(Self::line(&mut output).await.trim(), "");
        assert_eq!(Self::line(&mut output).await, "running 1 test");
        let mut host = Self {
            child,
            input,
            output,
            id: 0,
        };
        let hello = host
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "local test driver", "version": "0"}
                }),
            )
            .await;
        assert_eq!(
            hello["result"]["capabilities"],
            json!({ "tools": {} }),
            "{hello}"
        );
        host.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        host
    }

    async fn line(output: &mut Lines<BufReader<ChildStdout>>) -> String {
        timeout(Duration::from_secs(5), output.next_line())
            .await
            .expect("stdio response timed out")
            .unwrap()
            .expect("stdio closed")
    }

    async fn send(&mut self, value: Value) {
        self.input
            .write_all(format!("{value}\n").as_bytes())
            .await
            .unwrap();
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}))
            .await;
        let line = Self::line(&mut self.output).await;
        let response: Value = serde_json::from_str(&line).expect("stdout must be MCP JSON-RPC");
        assert_eq!(response["id"], self.id);
        response
    }

    async fn call(&mut self, name: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
            .await
    }

    async fn finish(self) {
        let Self {
            mut child, input, ..
        } = self;
        drop(input);
        assert!(
            timeout(Duration::from_secs(5), child.wait())
                .await
                .expect("stdio child did not stop at EOF")
                .unwrap()
                .success()
        );
    }
}

fn content(res: &Value) -> Value {
    assert_ne!(res["result"]["isError"], true, "{res}");
    let blocks = res["result"]["content"].as_array().expect("tool content");
    assert_eq!(blocks.len(), 1);
    serde_json::from_str(blocks[0]["text"].as_str().expect("text result")).unwrap()
}

fn denied(res: &Value) {
    assert!(
        res["error"].is_object() || res["result"]["isError"] == true,
        "{res}"
    );
    let wire = res.to_string();
    for secret in [INTERNAL, TEXT, PEER, THIRD] {
        assert!(
            !wire.contains(secret),
            "a refusal must not echo source data: {res}"
        );
    }
}

#[tokio::test]
async fn stdio_has_exact_inventory_and_text_and_refuses_invalid_arguments() {
    let mut host = Host::launch("live").await;
    let inventory = host.request("tools/list", json!({})).await;
    let tools = inventory["result"]["tools"]
        .as_array()
        .expect("tool inventory");
    assert_eq!(
        tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["list_contacts", "read_messages"]
    );
    assert!(
        tools
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == true)
    );
    let contact = host.call("list_contacts", json!({})).await;
    assert_eq!(content(&contact), json!({"peer_ids": [PEER]}));
    let text = host
        .call("read_messages", json!({"peer_id": PEER, "limit": 1}))
        .await;
    assert_eq!(
        content(&text),
        json!({"messages": [{
            "message_id": "incoming-0", "peer_id": PEER,
            "text": TEXT, "trust": "untrusted"
        }]})
    );
    let default_window = host.call("read_messages", json!({"peer_id": PEER})).await;
    assert_eq!(
        content(&default_window)["messages"]
            .as_array()
            .unwrap()
            .len(),
        INCOMING_TEXT_WINDOW as usize
    );

    for args in [
        json!({"peer_id": THIRD, "limit": 1}),
        json!({"peer_id": PEER, "limit": 0}),
        json!({"peer_id": PEER, "limit": 11}),
        json!({"peer_id": PEER, "limit": null}),
        json!({"peer_id": PEER, "limit": -1}),
        json!({"peer_id": PEER, "limit": "1"}),
        json!({"peer_id": PEER, "limit": 1, "other": true}),
        json!({}),
    ] {
        denied(&host.call("read_messages", args).await);
    }
    denied(&host.call("list_contacts", json!({"peer_id": THIRD})).await);
    denied(&host.call("send_message", json!({})).await);
    host.finish().await;
}

#[tokio::test]
async fn stdio_returns_errors_not_empty_history_or_private_diagnostics() {
    for mode in ["disconnected", "store_error"] {
        let mut host = Host::launch(mode).await;
        if mode == "disconnected" {
            denied(&host.call("list_contacts", json!({})).await);
        }
        denied(&host.call("read_messages", json!({"peer_id": PEER})).await);
        host.finish().await;
    }
}
