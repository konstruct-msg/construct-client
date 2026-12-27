//! Sending messages, answers, edits and reactions, and reading a conversation's history.

use uuid::Uuid;

use super::{Client, ClientEvent, TranscriptTarget};
use crate::bridge::BridgeEvent;
use crate::content::{Content, QUOTE_PREVIEW_CHARS, Quote};
use crate::local_store::StoredMessage;

impl Client {
    /// Hand a message to the orchestrator.
    pub(super) fn send_text(&self, contact_id: String, text: String, quote: Option<Quote>) {
        let message_id = Uuid::new_v4().to_string();
        if let Some(ref orch) = self.orch_handle {
            orch.send_content(
                contact_id.clone(),
                message_id.clone(),
                Content::Message {
                    text: text.clone(),
                    quote: quote.clone(),
                    attachment: None,
                },
            );
        }
        self.emit(ClientEvent::MessageQueued {
            contact_id,
            message_id,
            text,
            quote,
        });
    }

    /// Answer message `to`; the quote shows what it said, as its sender wrote it.
    pub(super) fn reply(&self, contact_id: String, text: String, to: String) {
        let Some(quoted) = self.held(&to) else {
            return self.emit(ClientEvent::Notice("The message is no longer here".into()));
        };
        let quote = Quote {
            message_id: quoted.id.clone(),
            preview: quote_preview(&quoted),
        };
        self.send_text(contact_id, text, Some(quote));
    }

    /// Replace the text of our message; the orchestrator refuses one that is not ours.
    pub(super) fn edit_message(&self, message_id: String, text: String) {
        let Some(message) = self.held(&message_id) else {
            return;
        };
        if message.direction != "sent" || text.trim().is_empty() || text == message.text {
            return;
        }
        self.send_action(
            message.peer_id,
            Content::Edit {
                target: message_id,
                text,
            },
        );
    }

    /// A tap on `emoji` on a message: ours set to it, or taken off when it is the one we have
    /// there already (the core's `reactions` rule). Nothing goes when `emoji` is not one emoji —
    /// until the rule this sent whatever the screens gave it.
    pub(super) fn react(&self, message_id: String, emoji: String) {
        let Some(message) = self.held(&message_id) else {
            return;
        };
        let Some(content) = reaction_tap(&message, &self.user_id, &emoji, now_ms()) else {
            return tracing::info!("reaction not sent: not one emoji");
        };
        self.send_action(message.peer_id, content);
    }

    /// Delete a message here, and tell the screens.
    pub(super) fn delete_message(&self, message_id: String) {
        let Some(message) = self.held(&message_id) else {
            return;
        };
        let Some(store) = self.store.as_ref() else {
            return;
        };
        match store.delete_message(&message_id) {
            Ok(()) => {
                self.on_orchestrator_event(ClientEvent::Bridge(BridgeEvent::MessageDeleted {
                    peer_id: message.peer_id,
                    message_id,
                }))
            }
            Err(e) => self.emit(ClientEvent::Notice(format!("Not deleted: {e}"))),
        }
    }

    /// Send a file the person chose: prepared (a photo loses its metadata), sealed by the core,
    /// uploaded, then sent like any message. Runs aside; the screens see it once it is kept
    /// ([`crate::bridge::BridgeEvent::OwnMessage`]), and a failure as a notice.
    pub(super) fn send_file(
        &self,
        contact_id: String,
        name: String,
        bytes: Vec<u8>,
        caption: String,
    ) {
        let Some(orch) = self.orch_handle.clone() else {
            return;
        };
        let grpc = self.grpc.clone();
        let events = self.events.clone();
        tokio::spawn(async move {
            let fail = |reason: String| {
                tracing::warn!("file not sent: {reason}");
                let _ = events.send(ClientEvent::Notice(format!("File not sent: {reason}")));
            };
            let file = crate::outgoing::prepare(&name, bytes);
            let sealed = match construct_core::media::seal_media(&file.bytes) {
                Ok(sealed) => sealed,
                Err(e) => return fail(e.to_string()),
            };
            let uploaded =
                match crate::grpc::upload_media(&grpc, &sealed.blob, &sealed.sha256).await {
                    Ok(uploaded) => uploaded,
                    Err(e) => return fail(e.to_string()),
                };
            tracing::info!(media_id = %uploaded.media_id, kind = ?file.kind, "file uploaded");
            let payload = crate::outgoing::content(&file, &uploaded, &sealed, &caption, None);
            orch.send_payload(contact_id, Uuid::new_v4().to_string(), payload);
        });
    }

    /// Send a voice note: sealed by the core, uploaded, then sent like any message. Runs aside,
    /// as [`Self::send_file`] does.
    pub(super) fn send_voice(&self, contact_id: String, voice: crate::outgoing::Voice) {
        let Some(orch) = self.orch_handle.clone() else {
            return;
        };
        let grpc = self.grpc.clone();
        let events = self.events.clone();
        tokio::spawn(async move {
            let fail = |reason: String| {
                tracing::warn!("voice note not sent: {reason}");
                let _ = events.send(ClientEvent::Notice(format!(
                    "Voice note not sent: {reason}"
                )));
            };
            if let Err(reason) = crate::outgoing::check_voice(&voice) {
                return fail(reason.into());
            }
            let sealed = match construct_core::media::seal_media(&voice.bytes) {
                Ok(sealed) => sealed,
                Err(e) => return fail(e.to_string()),
            };
            let uploaded =
                match crate::grpc::upload_media(&grpc, &sealed.blob, &sealed.sha256).await {
                    Ok(uploaded) => uploaded,
                    Err(e) => return fail(e.to_string()),
                };
            tracing::info!(media_id = %uploaded.media_id, ms = voice.duration_ms, "voice note uploaded");
            let payload = crate::outgoing::voice_content(&voice, &uploaded, &sealed);
            orch.send_payload(contact_id, Uuid::new_v4().to_string(), payload);
        });
    }

    /// Fetch and open file `index` of message `message_id`; the result comes as
    /// [`ClientEvent::Media`]. Runs aside, so a large download holds up nothing else.
    pub(super) fn load_media(&self, message_id: String, index: usize) {
        let (Some(store), Some(data)) = (self.store.as_ref(), self.data.as_ref()) else {
            return;
        };
        let file = match store.media_files(&message_id) {
            Ok(mut files) if index < files.len() => files.swap_remove(index),
            Ok(_) => {
                return self.emit(ClientEvent::Media {
                    message_id,
                    index,
                    result: Err("the message carries no such file".into()),
                });
            }
            Err(e) => {
                return self.emit(ClientEvent::Media {
                    message_id,
                    index,
                    result: Err(e.to_string()),
                });
            }
        };
        let cache = crate::media::MediaCache::new(data.media_dir());
        let local_key = store.media_local_key(&file.media_id);
        let anonymous = self.anonymous.clone();
        let events = self.events.clone();
        tokio::spawn(async move {
            let result = crate::media::open(
                &cache,
                &anonymous,
                &file,
                local_key.as_deref().map(|k| &k[..]),
            )
            .await;
            if let Err(e) = &result {
                tracing::warn!("media {} not opened: {e}", file.media_id);
            }
            let _ = events.send(ClientEvent::Media {
                message_id,
                index,
                result,
            });
        });
    }

    /// An edit or a reaction, under an id of its own (iOS: a fresh action id each).
    fn send_action(&self, peer: String, content: Content) {
        if let Some(ref orch) = self.orch_handle {
            orch.send_content(peer, Uuid::new_v4().to_string(), content);
        }
    }

    fn held(&self, message_id: &str) -> Option<StoredMessage> {
        self.store.as_ref()?.message(message_id).ok()?
    }

    pub(super) fn on_orchestrator_event(&self, event: ClientEvent) {
        let peer = match &event {
            ClientEvent::Bridge(BridgeEvent::NewMessage { message }) => {
                if self.visible_chat.as_deref() != Some(&message.peer_id)
                    && let Some(store) = &self.store
                    && let Err(error) = store.count_unread(&message.peer_id)
                {
                    tracing::warn!(%error, "could not record unread message");
                }
                Some(message.peer_id.as_str())
            }
            ClientEvent::Bridge(
                BridgeEvent::OwnMessage { message } | BridgeEvent::MessageChanged { message },
            ) => Some(message.peer_id.as_str()),
            ClientEvent::Bridge(BridgeEvent::MessageDeleted { peer_id, .. }) => {
                Some(peer_id.as_str())
            }
            _ => None,
        };
        if let Some(peer) = peer {
            self.emit_chat_summary(peer);
        }
        self.emit(event);
    }

    pub(super) fn load_chat_summaries(&self) {
        let Some(store) = &self.store else { return };
        match store.chat_summaries() {
            Ok(rows) => self.emit(ClientEvent::ChatSummaries(rows)),
            Err(error) => tracing::warn!(%error, "could not read chats"),
        }
    }

    fn emit_chat_summary(&self, peer: &str) {
        let Some(store) = &self.store else { return };
        match store.chat_summary(peer) {
            Ok(Some(row)) => self.emit(ClientEvent::ChatSummaries(vec![row])),
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "could not read chat"),
        }
    }

    pub(super) fn set_visible_chat(&mut self, peer: Option<String>) {
        if let (Some(peer), Some(store)) = (&peer, &self.store) {
            match store.read_chat(peer) {
                Ok(()) => self.emit_chat_summary(peer),
                Err(error) => tracing::warn!(%error, "could not mark chat read"),
            }
        }
        self.visible_chat = peer;
    }

    pub(super) fn find_in_chat(&self, peer_id: String, query: String) {
        let Some(store) = &self.store else { return };
        match store.search_chat(&peer_id, &query) {
            Ok(message_ids) => self.emit(ClientEvent::ChatMatches {
                peer_id,
                query,
                message_ids,
            }),
            Err(error) => self.emit(ClientEvent::Notice(format!("Search failed: {error}"))),
        }
    }

    pub(super) fn read_transcript(&self, peer_id: String, target: TranscriptTarget, request: u32) {
        let Some(store) = &self.store else { return };
        match store.transcript(&peer_id, &target) {
            Ok((messages, anchor, has_newer)) => self.emit(ClientEvent::Transcript {
                peer_id,
                request,
                messages,
                anchor,
                has_newer,
                first_unread: matches!(target, TranscriptTarget::FirstUnread),
            }),
            Err(error) => self.emit(ClientEvent::Notice(format!(
                "Could not open history: {error}"
            ))),
        }
    }

    /// The last `limit` stored messages with one person, oldest first.
    pub(super) fn load_history(&self, peer_id: String, limit: usize) {
        let messages = self
            .store
            .as_ref()
            .and_then(|s| s.get_messages(&peer_id, limit).ok())
            .unwrap_or_default();
        self.emit(ClientEvent::History { peer_id, messages });
    }
}

/// What a quote of `message` shows: its text, cut to what the wire carries.
fn quote_preview(message: &StoredMessage) -> String {
    message.text.chars().take(QUOTE_PREVIEW_CHARS).collect()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// What a tap on `emoji` on `message` sends, `me` reacting at `now_ms`: the core's `reactions` rule
/// over the reaction `me` holds there.
fn reaction_tap(message: &StoredMessage, me: &str, emoji: &str, now_ms: i64) -> Option<Content> {
    use construct_core::rule_state::chat::reactions;
    let ours = message
        .reactions
        .iter()
        .find(|r| r.reactor_id == me)
        .map(|r| r.emoji.as_str());
    let plan = reactions::send_plan(&message.id, ours, emoji, now_ms)?;
    Some(Content::Reaction {
        target: plan.target_message_id,
        emoji: match plan.incoming {
            reactions::Incoming::Add { emoji } => Some(emoji),
            reactions::Incoming::Remove => None,
        },
        timestamp_ms: plan.timestamp_ms,
    })
}

#[cfg(test)]
mod reaction_tests {
    use super::*;
    use crate::local_store::StoredReaction;

    /// Our reaction is the one taken off by a second tap — not the peer's same emoji. Mutations
    /// that redden it: look for ours by anything but our id; send without the rule.
    #[test]
    fn a_tap_on_our_emoji_takes_it_off_and_text_sends_nothing() {
        let held = |reactor: &str| StoredMessage {
            id: "m1".into(),
            reactions: vec![StoredReaction {
                reactor_id: reactor.into(),
                emoji: "👍".into(),
            }],
            ..Default::default()
        };
        let sent = |message: &StoredMessage, emoji: &str| reaction_tap(message, "me", emoji, 9);
        let add = Some(Content::Reaction {
            target: "m1".into(),
            emoji: Some("👍".into()),
            timestamp_ms: 9,
        });
        let remove = Some(Content::Reaction {
            target: "m1".into(),
            emoji: None,
            timestamp_ms: 9,
        });
        assert_eq!(sent(&held("me"), "👍"), remove);
        assert_eq!(sent(&held("bob"), "👍"), add, "bob's 👍 is not ours");
        assert_eq!(sent(&held("me"), "ж"), None);
    }
}
