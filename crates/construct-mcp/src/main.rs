//! Operator command only. No MCP transport, no model invocation, no write tool.
use std::io::{IsTerminal, stderr, stdin};

use anyhow::{Context, Result, bail, ensure};
use construct_client::linked_profile::LinkedProfile;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [cmd, flag, name] = &args[..] else {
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
