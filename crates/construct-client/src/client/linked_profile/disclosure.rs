//! The linked client's narrow disclosure API. No MCP dependency and no offline read API.
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use tokio::sync::mpsc;

use super::{LinkedProfile, PermittedPeer};
use crate::{
    client::{Client, ClientConfig, Inbox},
    config::TransportConfig,
    grpc::{self, GrpcClient},
    local_store::{IncomingText, LocalStore},
    streaming::{HEARTBEAT_INTERVAL, StreamEvent},
};

/// Bound how long a tool can wait for its fresh server checks, not how long a grant lasts.
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// One-way shutdown for this pilot process. The ordinary client may keep reconnecting, but a
/// disclosure session that observed a failure cannot reopen without an operator restart.
#[derive(Clone)]
pub(crate) struct ReadAccess(Arc<Access>);

struct Access {
    account: String,
    device: String,
    stream: Mutex<StreamAccess>,
}

enum StreamAccess {
    AwaitingHeartbeat,
    Confirmed(Instant),
    Closed,
}

impl ReadAccess {
    pub(crate) fn new(account: &str, device: &str) -> Self {
        Self(Arc::new(Access {
            account: account.to_owned(),
            device: device.to_owned(),
            stream: Mutex::new(StreamAccess::AwaitingHeartbeat),
        }))
    }

    pub(crate) fn matches(&self, account: &str, device: &str, token: &str) -> bool {
        account == self.0.account && device == self.0.device && !token.is_empty()
    }

    pub(crate) fn observe(&self, event: &StreamEvent) {
        match event {
            StreamEvent::Heartbeat { timestamp, .. } if *timestamp != 0 => {
                let mut stream = self.0.stream.lock().expect("read access mutex poisoned");
                if !matches!(*stream, StreamAccess::Closed) {
                    *stream = StreamAccess::Confirmed(Instant::now());
                }
            }
            StreamEvent::Disconnected
            | StreamEvent::AuthRequired
            | StreamEvent::MailboxGap(_)
            | StreamEvent::StreamError { .. } => self.close(),
            _ => {}
        }
    }

    pub(crate) fn close(&self) {
        *self.0.stream.lock().expect("read access mutex poisoned") = StreamAccess::Closed;
    }

    pub(crate) fn require_stream(&self) -> Result<()> {
        let stream = self.0.stream.lock().expect("read access mutex poisoned");
        // Even a half-open stream that never reported a disconnect can stop answering.
        // A recent heartbeat is necessary, never sufficient: every disclosure also checks
        // the device and block list directly with the server.
        ensure!(
            matches!(*stream, StreamAccess::Confirmed(ack) if ack.elapsed() < HEARTBEAT_INTERVAL * 2),
            "message stream not confirmed"
        );
        Ok(())
    }
}

/// A running read-only view of a dedicated linked client, not the database or device keys.
pub struct LinkedSession {
    inbox: mpsc::UnboundedSender<Inbox>,
    restore: tokio::task::AbortHandle,
    reader: Reader,
}

impl std::fmt::Debug for LinkedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkedSession").finish_non_exhaustive()
    }
}

struct Reader {
    gate: ReadAccess,
    config: PathBuf,
    policy: Vec<u8>,
    grant: PermittedPeer,
    store: LocalStore,
    grpc: GrpcClient,
}

impl LinkedProfile {
    /// Restore the isolated profile using the normal client, without re-pairing or importing history.
    /// Must be called from the running Tokio runtime. Tools refuse while authentication and the
    /// message stream are still starting.
    ///
    /// # Errors
    /// The profile must have its paired session, keys and a working OS-keyring-backed store.
    pub fn start(self) -> Result<LinkedSession> {
        let raw_store = self.data.open_linked_store()?;
        let (inbox, commands) = mpsc::unbounded_channel();
        let (events, mut discard) = mpsc::unbounded_channel();
        let mut client = Client::new(
            ClientConfig {
                server_url: self.settings.server,
                transport: TransportConfig::Direct,
                no_encrypt: false,
                pq_active: true,
            },
            events,
            inbox.clone(),
        );
        client.data = Some(self.data);
        let (store, session) = super::super::auth::saved_account(raw_store)?;
        ensure!(
            !session.user_id.is_empty()
                && !session.device_id.is_empty()
                && store.secure_load(crate::prekeys::KEY_RECORD)?.is_some(),
            "incomplete linked session"
        );
        ensure!(
            session.user_id != self.settings.peer_id.account_id(),
            "cannot grant own account"
        );
        store.require_no_mailbox_gap()?;

        let gate = ReadAccess::new(&session.user_id, &session.device_id);
        client.linked_access = Some(gate.clone());
        client.store = Some(store.clone());
        client.start_veil();
        let reader = Reader {
            gate,
            config: self.config,
            policy: self.policy,
            grant: self.settings.peer_id,
            store,
            grpc: client.grpc.clone(),
        };
        let restore = client.authenticate_saved_task(session);
        let gate = reader.gate.clone();
        tokio::spawn(async move {
            struct CloseOnExit(ReadAccess);
            impl Drop for CloseOnExit {
                fn drop(&mut self) {
                    self.0.close();
                }
            }
            let _guard = CloseOnExit(gate);
            // Normal engine events include other chats. Keep them inside the client, not in MCP.
            tokio::select! {
                () = client.run(commands) => {}
                () = async { while discard.recv().await.is_some() {} } => {}
            }
        });
        Ok(LinkedSession {
            inbox,
            restore,
            reader,
        })
    }
}

impl LinkedSession {
    /// Return the sole permitted contact ID, after a fresh access check.
    ///
    /// # Errors
    /// Access, provider or local data could not be verified.
    pub async fn permitted_contact(&self) -> Result<String> {
        let peer = self.reader.grant.account_id();
        self.reader
            .disclose(self.reader.confirm(), || {
                self.reader
                    .store
                    .require_permitted_contact(&self.reader.grant, peer)?;
                Ok(peer.to_owned())
            })
            .await
    }

    /// Return only eligible incoming plain text, after a fresh access check.
    ///
    /// # Errors
    /// Invalid arguments, lost access or unreadable local data are errors, never empty history.
    pub async fn read_messages(&self, peer: &str, limit: u32) -> Result<Vec<IncomingText>> {
        ensure!(peer == self.reader.grant.account_id(), "peer not permitted");
        ensure!(
            (1..=crate::local_store::INCOMING_TEXT_WINDOW).contains(&limit),
            "invalid text window"
        );
        self.reader
            .disclose(self.reader.confirm(), || {
                self.reader
                    .store
                    .incoming_texts(&self.reader.grant, peer, limit)
            })
            .await
    }
}

impl Drop for LinkedSession {
    fn drop(&mut self) {
        self.reader.gate.close();
        self.restore.abort();
        let _ = self.inbox.send(Inbox::StopLinked);
    }
}

impl Reader {
    fn check_local_access(&self) -> Result<()> {
        self.gate.require_stream()?;
        if !std::fs::read(&self.config).is_ok_and(|bytes| bytes == self.policy) {
            self.gate.close();
            anyhow::bail!("linked profile policy changed");
        }
        self.store.require_no_mailbox_gap()
    }

    async fn confirm(&self) -> Result<()> {
        let route = grpc::route::current();
        ensure!(
            route.0 == grpc::route::Route::Direct,
            "direct authentication required"
        );
        let blocked = grpc::complete_blocked_users(&self.grpc).await?;
        ensure!(
            !blocked.iter().any(|id| id == self.grant.account_id()),
            "peer not permitted"
        );
        // ListDevices is authenticated and only lists active devices. A response that omits
        // this device is a refusal even if the server still accepts its bearer for other RPCs.
        let devices = grpc::list_devices(&self.grpc).await?;
        ensure!(
            super::super::auth::direct_throughout(route, grpc::route::current()),
            "route changed"
        );
        require_current_link(&devices, &self.gate.0.device)
    }

    async fn disclose<T>(
        &self,
        confirm: impl Future<Output = Result<()>>,
        read: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.check_local_access()?;
        let confirmed = match tokio::time::timeout(CHECK_TIMEOUT, confirm).await {
            Ok(result) => result,
            Err(error) => Err(anyhow::Error::new(error).context("access check timed out")),
        };
        confirmed.inspect_err(|_| self.gate.close())?;
        self.check_local_access()?;
        let value = read()?;
        // Shutdown, a gap or a configuration change while the store was being read wins.
        self.check_local_access()?;
        Ok(value)
    }
}

fn require_current_link(devices: &[grpc::Device], device: &str) -> Result<()> {
    ensure!(
        devices
            .iter()
            .any(|d| d.is_current && d.device_id == device && !d.is_primary),
        "linked device not active"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
