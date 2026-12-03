//! Events from the client layer to the front end, and the access-token renewal timer.

use tokio::sync::mpsc;

use crate::local_store::StoredMessage;

// ── Public event type ─────────────────────────────────────────────────────────

/// Events from the bridge to the UI layer.
#[derive(Debug, Clone)]
pub enum BridgeEvent {
    /// A new message was decrypted and stored. UI should refresh.
    NewMessage { message: StoredMessage },
    /// A message we sent from another device of this account, copied here.
    OwnMessage { message: StoredMessage },
    /// A message held changed: edited by its author, or its reactions.
    MessageChanged { message: StoredMessage },
    /// A message was deleted on this device.
    MessageDeleted { peer_id: String, message_id: String },
    /// A message we sent was acknowledged by the server.
    MessageDelivered { message_id: String },
    /// A person's name or avatar changed: a profile they shared, or its avatar downloaded.
    ContactUpdated {
        contact: crate::local_store::StoredContact,
    },
    /// Stream connection status changed (connected / disconnected).
    StreamStatus { connected: bool },
    /// Stream is retrying after a drop.
    StreamReconnecting { attempt: u32, delay_ms: u64 },
    /// A platform-level error worth surfacing.
    Error(String),
    /// Double Ratchet session with this contact is ready for encrypt/decrypt.
    SessionReady { contact_id: String },
    /// The 1:1 call changed: its snapshot, or `None` when the call ended.
    CallState {
        call: Option<crate::calls::CallState>,
    },
    /// Devices of this contact's account that no device we trust vouched for: perhaps the
    /// contact linked a device without a certificate, perhaps the server added one. Only an
    /// alarm — they still receive messages (decisions/devices-of-an-account-sign-each-other.md).
    UnvouchedDevices {
        peer_id: String,
        device_ids: Vec<String>,
    },
}

// ── Token renewal timer ───────────────────────────────────────────────────────

/// Messages from the token renewal timer to the app.
#[derive(Debug)]
pub enum TokenRefreshMsg {
    /// The access token is due: sign in with the device key. There are no refresh tokens
    /// (vault decisions/access-renews-by-device-signature.md): until 2026-12-02 this presented
    /// one to `RefreshToken`, which server #202 refuses, so every renewal was a refusal and then
    /// the sign-in — and with the RPC removed it would be `UNIMPLEMENTED`, which nothing read
    /// as "sign in". `expires_at` names the token the timer was set for: a sign-in since then
    /// set its own timer, and this one is for a token already replaced.
    Due { expires_at: i64 },
}

/// Spawn a timer that says the token expiring at `expires_at` is due, `in_secs` from now: when
/// the core's `access_renewal` says (`renew_in_secs`, or `next_renewal_in_secs` after a sign-in).
///
/// Sends at most one `TokenRefreshMsg` per lifetime; the app starts a new timer after each
/// sign-in.
pub fn spawn_token_refresh(expires_at: i64, in_secs: u64) -> mpsc::Receiver<TokenRefreshMsg> {
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        tokio::time::sleep(tokio::time::Duration::from_secs(in_secs)).await;
        let _ = tx.send(TokenRefreshMsg::Due { expires_at }).await;
    });
    rx
}

#[cfg(test)]
mod renewal_tests {
    /// Nothing calls `RefreshToken`: a renewal is the device's sign-in. Server #202 refuses every
    /// refresh token, and the step after it removes the RPC — a call left anywhere would then get
    /// UNIMPLEMENTED, which nothing reads as "sign in" (vault
    /// decisions/access-renews-by-device-signature.md, "Выкат 2026-12-02").
    /// Mutation: build a `RefreshTokenRequest` anywhere in `src` — this reddens.
    #[test]
    fn nothing_calls_the_refresh_rpc() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("src readable").flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        assert!(files.len() > 50, "the walk found the sources");
        let this = std::path::Path::new(file!())
            .file_name()
            .map(|n| n.to_owned());
        let callers: Vec<String> = files
            .iter()
            .filter(|p| p.file_name().map(|n| n.to_owned()) != this)
            .filter(|p| {
                let text = std::fs::read_to_string(p).unwrap_or_default();
                text.contains("RefreshTokenRequest") || text.contains("AuthService/RefreshToken")
            })
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(callers, Vec::<String>::new());
    }
}
