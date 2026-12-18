//! The core's block wishes, persisted here and sent to the server.
//!
//! The local flag suppresses incoming messages; the server's row refuses calls and carries a
//! block to other devices. The core owns recording, settlement, retry decisions and adoption
//! (vault TODO 378/B4). This module owns storage I/O and the worker's network calls and wakeups.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use construct_core::rule_state::contacts::block_sync::{self, Disposition};
use tokio::sync::{Notify, mpsc};

pub use construct_core::rule_state::contacts::block_sync::{Intent, Wishes};

use crate::client::ClientEvent;
use crate::grpc::{GrpcClient, GrpcError};
use crate::local_store::LocalStore;

// Only storage I/O is substituted in tests; the queue and RPC path stay real.
trait WishesStore {
    fn load_wishes(&self) -> Result<Wishes>;
    fn save_wishes(&self, wishes: &Wishes) -> Result<()>;
}

impl WishesStore for LocalStore {
    fn load_wishes(&self) -> Result<Wishes> {
        self.block_wishes()
    }

    fn save_wishes(&self, wishes: &Wishes) -> Result<()> {
        self.set_block_wishes(wishes)
    }
}

/// Serialises each load/change/save: the command records while the worker settles.
static WISHES: Mutex<()> = Mutex::new(());

/// Record the core's latest wish for `account`.
///
/// # Errors
/// Returns the storage error without replacing a queue that could not be read.
pub fn record(
    store: &LocalStore,
    account: &str,
    blocked: bool,
    reason: Option<&str>,
) -> Result<()> {
    record_in(store, account, blocked, reason)
}

fn record_in(
    store: &impl WishesStore,
    account: &str,
    blocked: bool,
    reason: Option<&str>,
) -> Result<()> {
    let _guard = WISHES.lock().expect("block wishes mutex poisoned");
    let mut wishes = store.load_wishes()?;
    wishes.record(account, blocked, reason);
    store.save_wishes(&wishes)
}

fn confirm(store: &impl WishesStore, account: &str, sent: &Intent) -> Result<()> {
    let _guard = WISHES.lock().expect("block wishes mutex poisoned");
    let mut wishes = store.load_wishes()?;
    wishes.settled(account, sent);
    store.save_wishes(&wishes)
}

/// A running worker; a wake during a pass is kept for the next pass.
#[derive(Clone)]
pub struct Worker {
    wake: Arc<Notify>,
}

impl Worker {
    pub fn wake(&self) {
        self.wake.notify_one();
    }
}

/// Start the account's worker, reporting adopted server blocks through `events`.
pub fn spawn(
    grpc: GrpcClient,
    store: LocalStore,
    events: mpsc::UnboundedSender<ClientEvent>,
) -> (Worker, tokio::task::AbortHandle) {
    let wake = Arc::new(Notify::new());
    wake.notify_one();
    let worker = Worker { wake: wake.clone() };
    let task = tokio::spawn(async move {
        loop {
            wake.notified().await;
            if let Err(e) = pass(&grpc, &store, &events).await {
                tracing::warn!("block sync: queue not read or saved — next wake: {e:#}");
            }
        }
    });
    (worker, task.abort_handle())
}

async fn pass(
    grpc: &GrpcClient,
    store: &LocalStore,
    events: &mpsc::UnboundedSender<ClientEvent>,
) -> Result<()> {
    pass_with(grpc, store, events, tokio::time::sleep).await
}

async fn pass_with<Pause, Wait>(
    grpc: &GrpcClient,
    store: &LocalStore,
    events: &mpsc::UnboundedSender<ClientEvent>,
    mut pause: Pause,
) -> Result<()>
where
    Pause: FnMut(Duration) -> Wait,
    Wait: std::future::Future<Output = ()>,
{
    let mut attempt = 0;
    loop {
        let Some(failure) = flush(grpc, store).await? else {
            return read_back(grpc, store, events).await;
        };
        let Some(wait_ms) = block_sync::backoff_ms(attempt) else {
            break;
        };
        attempt += 1;
        let wait =
            Duration::from_millis(u64::try_from(wait_ms).context("negative block-sync wait")?);
        tracing::info!(error = %failure, "block sync: the path is not ready — again in {wait:?}");
        pause(wait).await;
    }
    tracing::info!(
        queued = store.block_wishes()?.len(),
        "block sync: still queued — next start, request or reconnect"
    );
    Ok(())
}

/// A network failure stops this pass for retry; a storage failure stops it without read-back.
async fn flush(grpc: &GrpcClient, store: &impl WishesStore) -> Result<Option<GrpcError>> {
    let wishes = store.load_wishes()?;
    for (account, intent) in wishes.pending() {
        let sent = if intent.blocked {
            crate::grpc::block_user(grpc, account, intent.reason.as_deref()).await
        } else {
            crate::grpc::unblock_user(grpc, account).await
        };
        if let Err(e) = sent {
            match block_sync::disposition(e.as_send_error()) {
                Disposition::Retry => return Ok(Some(e)),
                Disposition::Drop => {
                    tracing::error!(
                        error = %e,
                        blocked = intent.blocked,
                        "block sync refused for {}…",
                        account.chars().take(8).collect::<String>()
                    );
                }
            }
        }
        confirm(store, account, intent)?;
    }
    Ok(None)
}

async fn read_back(
    grpc: &GrpcClient,
    store: &LocalStore,
    events: &mpsc::UnboundedSender<ClientEvent>,
) -> Result<()> {
    let server_blocked = match crate::grpc::blocked_users(grpc).await {
        Ok(list) => list,
        Err(e) => {
            tracing::info!(error = %e, "block sync: the server's list is not read");
            return Ok(());
        }
    };
    tracing::info!(
        held = server_blocked.len(),
        "block sync: the server's list read"
    );
    let adopt = store
        .block_wishes()?
        .to_adopt(&server_blocked, |id| store.is_blocked(id));
    for account in adopt {
        // A person with no row here has nobody to show it on.
        if !matches!(store.set_blocked(&account, true), Ok(true)) {
            continue;
        }
        tracing::info!("block sync: a server block was not shown here — now shown");
        if let Ok(Some(contact)) = store.get_contact_by_id(&account) {
            let _ = events.send(ClientEvent::Bridge(
                crate::bridge::BridgeEvent::ContactUpdated { contact },
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
