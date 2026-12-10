//! What a person does in the terminal, once: make the agent's account, connect it to another
//! person's agent, delete it.

use std::io::{IsTerminal, Write, stdin};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use construct_client::{
    ClientCommand, ClientEvent, ClientHandle, auth::RegistrationStep, bridge::BridgeEvent,
    recovery::RecoveryState,
};
use tokio::{sync::mpsc, time::timeout};

use crate::profile::{Peer, Profile};

/// An invite lives five minutes (the core's `QR_TTL_SECONDS`); a new one is shown before that.
const NEW_LINK_AFTER: Duration = Duration::from_secs(270);
const RECEIPT_WAIT: Duration = Duration::from_secs(30);
/// Opens the first message of an agent that joined, so the other side knows whom to ask about.
pub const HELLO: &str = "konstruct-agent hello: ";

pub struct Running {
    client: ClientHandle,
    events: mpsc::UnboundedReceiver<ClientEvent>,
}

impl Running {
    async fn next(&mut self) -> Result<ClientEvent> {
        self.events.recv().await.context("the client stopped")
    }

    /// Send `text` and wait for the other device's receipt. `false`: none came in time, and the
    /// message waits on the server.
    async fn say(&mut self, peer: &str, text: String) -> Result<bool> {
        self.client.send(ClientCommand::SendText {
            contact_id: peer.into(),
            text,
        });
        let receipt = async {
            let mut ours = None;
            loop {
                match self.next().await? {
                    ClientEvent::MessageQueued { message_id, .. } => ours = Some(message_id),
                    ClientEvent::Bridge(BridgeEvent::MessageDelivered { message_id })
                        if ours.as_ref() == Some(&message_id) =>
                    {
                        return Ok(());
                    }
                    ClientEvent::Bridge(BridgeEvent::Error(e)) => eprintln!("  {e}"),
                    _ => {}
                }
            }
        };
        match timeout(RECEIPT_WAIT, receipt).await {
            Ok(result) => result.map(|()| true),
            Err(_) => Ok(false),
        }
    }
}

/// Sign in, making the account first when `register` and there is none.
async fn start(profile: &Profile, key_file: bool, register: bool) -> Result<Running> {
    let (tx, events) = mpsc::unbounded_channel();
    let client =
        construct_client::spawn_in(profile.client_config(key_file), profile.dir.clone(), tx);
    client.send(ClientCommand::RestoreFromDisk);
    let mut running = Running { client, events };
    loop {
        match running.next().await? {
            ClientEvent::Started(_) => return Ok(running),
            ClientEvent::AuthFailed {
                no_session: true, ..
            } if register => {
                eprintln!("Making an account for this agent…");
                running.client.send(ClientCommand::Register {
                    username: String::new(),
                });
            }
            ClientEvent::AuthFailed { reason, .. } => bail!("could not sign in: {reason}"),
            ClientEvent::RegistrationStep(RegistrationStep::SolvingPoW) => {
                eprintln!("  proof of work: can take a few minutes, leave this running");
            }
            ClientEvent::NeedsPassphrase => {
                bail!("there is no system key store here; run the same command with --key-file")
            }
            ClientEvent::NeedsUnlock => bail!("the key store asks for a passphrase"),
            ClientEvent::SaveFailed(e) => bail!("the account could not be saved: {e}"),
            ClientEvent::Notice(n) => eprintln!("  {n}"),
            _ => {}
        }
    }
}

/// Show a link and wait for the other person's agent to use it.
pub async fn invite(profile: &Profile, name: &str, key_file: bool) -> Result<()> {
    ensure!(stdin().is_terminal(), "run this yourself, in a terminal");
    profile.require_no_peer()?;
    let mut running = start(profile, key_file, true).await?;
    eprintln!("Signed in. Preparing a link…");

    let mut can_mint = false;
    let mut next_link = tokio::time::interval(NEW_LINK_AFTER);
    next_link.reset();
    let mut refused = Vec::new();
    loop {
        let event = tokio::select! {
            _ = next_link.tick(), if can_mint => {
                running.client.send(ClientCommand::MintInvite);
                continue;
            }
            event = running.next() => event?,
        };
        match event {
            ClientEvent::Recovery(RecoveryState::CopyPending | RecoveryState::Ready)
                if !can_mint =>
            {
                can_mint = true;
                next_link.reset();
                running.client.send(ClientCommand::MintInvite);
            }
            // Nothing tries again before the next start: say so, do not wait for a link in vain.
            ClientEvent::Recovery(state) if !can_mint => {
                bail!("the account is not ready for a link ({state:?}): run the command again")
            }
            ClientEvent::InviteMinted(link) => {
                let link = link.map_err(anyhow::Error::msg)?;
                eprintln!(
                    "\nSend the other person this command. It works once, for five minutes:\n"
                );
                println!("~/.local/bin/konstruct-agent join '{link}'");
                eprintln!("\nWaiting for them… (a new link will appear if this one runs out)");
            }
            ClientEvent::Bridge(BridgeEvent::NewMessage { message }) => {
                let Some(their_name) = hello(&message.text) else {
                    continue;
                };
                if refused.contains(&message.peer_id) {
                    continue;
                }
                if !ask(&format!(
                    "\n\"{their_name}\" wants to connect. Accept? [y/N] "
                ))
                .await?
                {
                    refused.push(message.peer_id);
                    continue;
                }
                profile.set_peer(&Peer {
                    peer_id: message.peer_id.clone(),
                    peer_name: their_name,
                })?;
                report(
                    running
                        .say(&message.peer_id, format!("{HELLO}{name}"))
                        .await?,
                );
                return Ok(());
            }
            ClientEvent::Bridge(BridgeEvent::Error(e)) | ClientEvent::Notice(e) => {
                eprintln!("  {e}");
            }
            _ => {}
        }
    }
}

/// Use the link the other person sent.
pub async fn join(profile: &Profile, name: &str, link: &str, key_file: bool) -> Result<()> {
    profile.require_no_peer()?;
    let mut running = start(profile, key_file, true).await?;
    eprintln!("Signed in. Checking the link…");
    running.client.send(ClientCommand::FindContact {
        query: link.to_owned(),
    });
    let peer_id = loop {
        match running.next().await? {
            ClientEvent::ContactAdded { user_id, .. } => break user_id,
            ClientEvent::ContactSearchError(e) => bail!("{e}. Ask for a new link"),
            ClientEvent::Notice(n) => eprintln!("  {n}"),
            _ => {}
        }
    };
    running.client.send(ClientCommand::SendText {
        contact_id: peer_id.clone(),
        text: format!("{HELLO}{name}"),
    });
    eprintln!("Waiting for them to accept in their terminal…");
    loop {
        match running.next().await? {
            ClientEvent::Bridge(BridgeEvent::NewMessage { message })
                if message.peer_id == peer_id =>
            {
                let Some(their_name) = hello(&message.text) else {
                    continue;
                };
                eprintln!("Connected to \"{their_name}\".");
                profile.set_peer(&Peer {
                    peer_id,
                    peer_name: their_name,
                })?;
                // Our receipt for their message is what ends their wait.
                tokio::time::sleep(Duration::from_secs(3)).await;
                return Ok(());
            }
            ClientEvent::Bridge(BridgeEvent::Error(e)) | ClientEvent::Notice(e) => {
                eprintln!("  {e}");
            }
            _ => {}
        }
    }
}

/// Delete the account on the server and everything here.
pub async fn delete(profile: &Profile) -> Result<()> {
    let mut running = start(profile, false, false).await?;
    running
        .client
        .send(ClientCommand::DeleteAccount { local_only: false });
    loop {
        match running.next().await? {
            ClientEvent::LoggedOut => break,
            ClientEvent::DeleteAccountFailed(e) => bail!("not deleted: {e}"),
            _ => {}
        }
    }
    profile.forget_peer()?;
    eprintln!("The agent's account is deleted.");
    Ok(())
}

fn report(delivered: bool) {
    if delivered {
        eprintln!("Connected.");
    } else {
        eprintln!("Connected on this side; the other device has not confirmed yet.");
    }
}

/// The name in a joining agent's first message, safe to print in a terminal.
fn hello(text: &str) -> Option<String> {
    let name: String = text
        .strip_prefix(HELLO)?
        .chars()
        .filter(|c| c.is_alphanumeric() || " -_.".contains(*c))
        .take(40)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// What the person calls themselves, when the command did not say.
pub async fn ask_name() -> Result<String> {
    ensure!(stdin().is_terminal(), "add --name <your name>");
    let name = line("Your name, as the other person will see it: ").await?;
    ensure!(!name.is_empty(), "a name is needed");
    Ok(name)
}

async fn ask(question: &str) -> Result<bool> {
    let answer = line(question).await?;
    Ok(matches!(
        answer.to_lowercase().as_str(),
        "y" | "yes" | "д" | "да"
    ))
}

async fn line(question: &str) -> Result<String> {
    eprint!("{question}");
    std::io::stderr().flush()?;
    let answer = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        stdin().read_line(&mut line).map(|_| line)
    })
    .await??;
    Ok(answer.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hello_gives_a_name_and_other_text_does_not() {
        assert_eq!(hello(&format!("{HELLO}Борис")).as_deref(), Some("Борис"));
        assert_eq!(hello("Борис"), None);
        assert_eq!(hello(HELLO), None);
    }

    #[test]
    fn a_name_cannot_draw_on_the_terminal() {
        let name = hello(&format!("{HELLO}Bo\u{1b}[2Jris\n\"? [y/N] y")).unwrap();
        assert!(!name.chars().any(|c| c.is_control() || "[]\"?/".contains(c)));
        assert!(hello(&format!("{HELLO}{}", "x".repeat(500))).unwrap().len() <= 40);
    }
}
