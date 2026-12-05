//! People: username search, invite redemption, adding and removing, and the contact set the
//! message stream is subscribed for.

use super::{Client, ClientEvent, Inbox};
use crate::local_store::StoredContact;

/// One FindUser hit.
#[derive(Debug, Clone)]
pub struct SearchResult {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
}

/// What a [`ClientCommand::FindContact`](super::ClientCommand::FindContact) started.
pub enum FindStarted {
    UsernameSearch,
    InviteRedemption,
}

impl Client {
    /// Look a person up: an invite link is redeemed, anything else is a username search.
    /// What started arrives as [`ClientEvent::SearchStarted`], results as `ContactSearchResult`
    /// / `ContactAdded` / `ContactSearchError`.
    pub(super) fn find_contact(&self, raw: &str) {
        let raw = raw.trim();
        if looks_like_invite(raw) {
            return match self.redeem_invite(raw) {
                Ok(()) => self.emit(ClientEvent::SearchStarted(FindStarted::InviteRedemption)),
                Err(e) => self.emit(ClientEvent::ContactSearchError(e)),
            };
        }
        let query = crate::grpc::users::normalize_username(raw);
        if !crate::grpc::users::username_is_searchable(&query) {
            return self.emit(ClientEvent::ContactSearchError(
                "Username: 3–30 chars, letters/digits/_  (no @)".into(),
            ));
        }
        let tx = self.events.clone();
        let grpc = self.grpc.clone();
        tokio::spawn(async move {
            let event = match crate::grpc::find_user(&grpc, &query).await {
                Ok(Some(user_id)) => ClientEvent::ContactSearchResult(vec![SearchResult {
                    user_id,
                    username: query.clone(),
                    display_name: query,
                }]),
                Ok(None) => ClientEvent::ContactSearchResult(vec![]),
                Err(e) => ClientEvent::ContactSearchError(e.to_string()),
            };
            let _ = tx.send(event);
        });
        self.emit(ClientEvent::SearchStarted(FindStarted::UsernameSearch));
    }

    fn redeem_invite(&self, raw: &str) -> Result<(), String> {
        let invite = construct_core::invite::parse(raw).map_err(|e| format!("Bad invite: {e}"))?;
        invite
            .check_time(now_secs())
            .map_err(|e| format!("Invite: {e}"))?;
        let inbox = self.inbox.clone();
        let events = self.events.clone();
        let grpc = self.grpc.clone();
        let username = invite
            .un
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| invite.uuid[..8.min(invite.uuid.len())].to_string());
        tokio::spawn(async move {
            // The redeem's trust root is here, not at the server (iOS and Android
            // `InviteVerifier`): the inviter's device keys, checked by the core against the
            // invite — its life, the device it names, the signature over the address. The server's
            // AcceptInvite only burns the jti. Until 0.88 this client trusted the server's word.
            if let Err(e) = verify_invite(&grpc, &invite).await {
                let _ = events.send(ClientEvent::ContactSearchError(format!("Invite: {e}")));
                return;
            }
            match crate::grpc::accept_invite(&grpc, &invite).await {
                Ok(accepted) => {
                    let _ = inbox.send(Inbox::InviteAccepted {
                        user_id: accepted.user_id,
                        username,
                    });
                }
                Err(e) => {
                    let _ = events.send(ClientEvent::ContactSearchError(format!("Invite: {e}")));
                }
            }
        });
        Ok(())
    }

    /// Store a person, subscribe the stream to them, and tell the orchestrator.
    pub(super) fn add_contact(&mut self, user_id: String, username: String) {
        if let Some(ref storage) = self.store {
            let _ = storage.upsert_contact(&StoredContact {
                user_id: user_id.clone(),
                display_name: username.clone(),
                identity_key_b64: String::new(),
                ..Default::default()
            });
        }
        if !self.contact_ids.contains(&user_id) {
            self.contact_ids.push(user_id.clone());
        }
        self.resubscribe_stream();
        if let Some(ref orch) = self.orch_handle {
            orch.remember_contact(user_id.clone());
        }
        self.emit(ClientEvent::ContactAdded { user_id, username });
    }

    /// Remove a person and their messages.
    pub(super) fn delete_contact(&mut self, peer_id: String) {
        if let Some(Err(e)) = self.store.as_ref().map(|s| s.delete_contact(&peer_id)) {
            return self.emit(ClientEvent::Notice(format!("Delete failed: {e}")));
        }
        if let Some(ref orch) = self.orch_handle {
            orch.forget_contact(peer_id.clone());
        }
        self.contact_ids.retain(|id| *id != peer_id);
        self.resubscribe_stream();
        self.emit(ClientEvent::ContactRemoved { peer_id });
    }

    /// Block or unblock `contact_id`. The flag is set here first: it is what drops what arrives.
    /// The server's row follows from the queue, and a block of the person's own retires the key
    /// they hold of ours (`decisions/intake-key-is-the-accounts-not-the-devices.md`, point 4).
    /// Nobody to block — no row for them here — changes nothing.
    pub(super) fn set_blocked(&mut self, contact_id: String, blocked: bool) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        match store.set_blocked(&contact_id, blocked) {
            Ok(true) => {}
            Ok(false) => return self.emit(ClientEvent::Notice("No such contact".into())),
            Err(e) => {
                return self.emit(ClientEvent::Notice(format!("Block not saved: {e}")));
            }
        }
        match crate::block_sync::record(store, &contact_id, blocked, None) {
            Ok(()) => self.sync_blocks(),
            Err(e) => tracing::warn!("block wish not kept: {e:#}"),
        }
        if let Ok(Some(contact)) = store.get_contact_by_id(&contact_id) {
            self.emit(ClientEvent::Bridge(
                crate::bridge::BridgeEvent::ContactUpdated { contact },
            ));
        }
        if blocked && let Some(ref orch) = self.orch_handle {
            orch.blocked(contact_id);
        }
    }

    /// Send what is waiting for the server, and read its list back.
    pub(super) fn sync_blocks(&self) {
        if let Some((worker, _)) = &self.block_sync {
            worker.wake();
        }
    }

    /// Re-subscribe the stream for the full contact set — never a subset.
    fn resubscribe_stream(&self) {
        let Some(ref stream_tx) = self.stream_tx else {
            return;
        };
        let stream_cursor = self
            .store
            .as_ref()
            .and_then(|storage| storage.load_stream_cursor().ok().flatten());
        let _ = stream_tx.try_send(crate::streaming::StreamCmd::Subscribe(
            self.contact_ids.clone(),
            stream_cursor,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ClientCommand, ClientConfig};
    use crate::config::TransportConfig;
    use tokio::sync::mpsc;

    fn client() -> (Client, mpsc::UnboundedReceiver<ClientEvent>) {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let (inbox_tx, _inbox_rx) = mpsc::unbounded_channel();
        let client = Client::new(
            ClientConfig {
                server_url: "https://localhost".into(),
                transport: TransportConfig::Direct,
                no_encrypt: true,
                pq_active: true,
            },
            events_tx,
            inbox_tx,
        );
        (client, events_rx)
    }

    fn last_subscription(rx: &mut mpsc::Receiver<crate::streaming::StreamCmd>) -> Vec<String> {
        let mut last = None;
        while let Ok(cmd) = rx.try_recv() {
            if let crate::streaming::StreamCmd::Subscribe(ids, _) = cmd {
                last = Some(ids);
            }
        }
        last.expect("a subscription was sent")
    }

    /// Adding or removing one person re-subscribes for everyone, not just for them — a
    /// subscription for a subset silently stops delivery from the rest.
    #[test]
    fn the_stream_is_resubscribed_for_the_full_contact_set() {
        let (mut client, _events) = client();
        let (stream_tx, mut stream_rx) = mpsc::channel(8);
        client.stream_tx = Some(stream_tx);

        client.handle(ClientCommand::AddContact {
            user_id: "alice".into(),
            username: "Alice".into(),
        });
        client.handle(ClientCommand::AddContact {
            user_id: "bob".into(),
            username: "Bob".into(),
        });
        assert_eq!(last_subscription(&mut stream_rx), vec!["alice", "bob"]);

        client.handle(ClientCommand::AddContact {
            user_id: "alice".into(),
            username: "Alice".into(),
        });
        assert_eq!(
            last_subscription(&mut stream_rx),
            vec!["alice", "bob"],
            "adding someone already there does not duplicate them"
        );

        client.handle(ClientCommand::DeleteContact {
            peer_id: "alice".into(),
        });
        assert_eq!(last_subscription(&mut stream_rx), vec!["bob"]);
    }

    /// A block sets the flag that drops what arrives, queues the server's row for the sync worker
    /// and tells the front end the contact changed; blocking nobody changes nothing.
    #[test]
    fn blocking_sets_the_flag_queues_the_row_and_reports_back() {
        let (mut client, mut events) = client();
        let store = crate::local_store::LocalStore::open_in_memory().unwrap();
        store
            .upsert_contact(&StoredContact {
                user_id: "bob".into(),
                display_name: "Bob".into(),
                ..Default::default()
            })
            .unwrap();
        client.store = Some(store.clone());

        client.handle(ClientCommand::SetBlocked {
            contact_id: "bob".into(),
            blocked: true,
        });
        assert!(store.is_blocked("bob"));
        let wishes = store.block_wishes().unwrap();
        let wish = wishes.get("bob").unwrap();
        assert!(wish.blocked && wish.reason.is_none());
        assert!(matches!(
            events.try_recv(),
            Ok(ClientEvent::Bridge(crate::bridge::BridgeEvent::ContactUpdated { contact }))
                if contact.user_id == "bob" && contact.blocked
        ));

        client.handle(ClientCommand::SetBlocked {
            contact_id: "bob".into(),
            blocked: false,
        });
        assert!(!store.is_blocked("bob"));
        assert!(
            !store.block_wishes().unwrap().get("bob").unwrap().blocked,
            "the later wish replaces the earlier"
        );
        assert!(matches!(
            events.try_recv(),
            Ok(ClientEvent::Bridge(crate::bridge::BridgeEvent::ContactUpdated { contact }))
                if !contact.blocked
        ));

        client.handle(ClientCommand::SetBlocked {
            contact_id: "nobody".into(),
            blocked: true,
        });
        assert!(store.block_wishes().unwrap().get("nobody").is_none());
        assert!(matches!(events.try_recv(), Ok(ClientEvent::Notice(_))));
        assert!(events.try_recv().is_err());
    }

    /// A front end learns of a change only from events — the command alone changes nothing
    /// it can see. An add that emitted nothing would leave the list on screen stale.
    #[test]
    fn adding_and_removing_report_back() {
        let (mut client, mut events) = client();
        client.handle(ClientCommand::AddContact {
            user_id: "alice".into(),
            username: "Alice".into(),
        });
        client.handle(ClientCommand::DeleteContact {
            peer_id: "alice".into(),
        });
        assert!(matches!(
            events.try_recv(),
            Ok(ClientEvent::ContactAdded { ref user_id, .. }) if user_id == "alice"
        ));
        assert!(matches!(
            events.try_recv(),
            Ok(ClientEvent::ContactRemoved { ref peer_id }) if peer_id == "alice"
        ));
    }
}

/// Whether `raw` is meant as an invite (a link, or a code the core reads), and not a username.
fn looks_like_invite(raw: &str) -> bool {
    let t = raw.trim();
    t.contains("invite=")
        || t.starts_with("konstruct://")
        || t.contains("konstruct.cc/add")
        || construct_core::invite::parse(t).is_ok()
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The inviter's device as the server serves it, checked by the core against the invite.
/// `get_pre_key_bundles` already leaves out a bundle whose device id does not derive from its
/// identity key; `verify` checks the invite's device against it again.
async fn verify_invite(
    grpc: &crate::grpc::GrpcClient,
    invite: &construct_core::invite::Invite,
) -> Result<(), String> {
    let bundles =
        crate::grpc::get_pre_key_bundles(grpc, &invite.uuid, vec![invite.device_id.clone()], false)
            .await
            .map_err(|e| format!("could not fetch the inviter's keys: {e}"))?;
    let device = bundles
        .bundles
        .iter()
        .find(|b| b.device_id == invite.device_id)
        .ok_or("the inviter's device is not on the server")?;
    let x3dh = &device.bundle.x3dh;
    invite
        .verify(&x3dh.verifying_key, &x3dh.identity_public, now_secs())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod invite_tests {
    use super::looks_like_invite;

    #[test]
    fn links_are_invites_and_names_are_not() {
        assert!(looks_like_invite("https://konstruct.cc/add?invite=Q0l2MQ"));
        assert!(looks_like_invite("konstruct://add?invite=abc"));
        assert!(!looks_like_invite("hardwax"));
    }
}
