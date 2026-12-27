//! The client's view of the local store.
//!
//! The schema, the queries and the encryption are `construct-store`'s, one for every client
//! (decisions/local-store-in-the-core.md); this file only says how this client's calls map onto
//! it and turns rows into what the screens read. One [`LocalStore`] is shared by the orchestrator
//! task and the client: the store serialises its own writes.

use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use construct_core::cfe::{self, CfeMessageType};
use construct_core::rule_state;
use construct_store::{
    Chat, Contact, IssuedInvite, Message, OwnProfile, PartOutcome, PeerDevice, Reaction, Store,
    delivery, payload,
};

pub use crate::content::{Attachment, MediaInfo, Quote};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

// Earlier builds wrote JSON; migrate these records until LEGACY_JSON_UNTIL.
fn looks_like_legacy_json(data: &[u8]) -> bool {
    matches!(
        data.iter()
            .copied()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r')),
        Some(b'{') | Some(b'[')
    )
}

// ── What the screens read ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: String,
    /// The account on the other side (the conversation).
    pub peer_id: String,
    pub text: String,
    /// `"sent"` | `"received"`
    pub direction: String,
    /// Unix milliseconds.
    pub timestamp_ms: i64,
    /// `"delivered"` once the peer's receipt came, else `""`.
    pub delivery_status: String,
    /// Its author changed the text after sending.
    #[serde(default)]
    pub edited: bool,
    /// The message this one answers.
    #[serde(default)]
    pub quote: Option<Quote>,
    /// What it carries besides `text` (which is then its caption, or a sticker's emoji).
    #[serde(default)]
    pub attachment: Option<Attachment>,
    /// One per person, oldest first.
    #[serde(default)]
    pub reactions: Vec<StoredReaction>,
    /// The files it carries, in display order; fetched by index ([`LocalStore::media_files`]).
    #[serde(default)]
    pub media: Vec<MediaInfo>,
    /// The sticker it is; its picture comes from the pack (`stickers::Library::image`).
    #[serde(default)]
    pub sticker: Option<crate::stickers::StickerRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredReaction {
    pub reactor_id: String,
    pub emoji: String,
}

const PREF_DELIVERY_RECEIPTS: &str = "pref.delivery_receipts";
const PREF_DISCOVERABLE: &str = "pref.discoverable";
const PREF_MEDIA: &str = "pref.media";
const PREF_MEDIA_LOCAL_KEY: &str = "media.local_key.";

/// The rows a history export reads: messages with their chat's peer, oldest first.
pub(crate) struct HistoryRows {
    pub contacts: Vec<Contact>,
    pub chats: Vec<Chat>,
    pub messages: Vec<(Message, Option<String>)>,
    pub reactions: Vec<Reaction>,
    pub peer_devices: Vec<PeerDevice>,
    pub calls: Vec<construct_store::CallRecord>,
}

/// How attachments are fetched and kept, as iOS offers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaPrefs {
    pub auto_download: crate::media::AutoDownload,
    /// Bytes the cache may take; `None` for no limit.
    pub quota: Option<u64>,
    /// Days a fetched file is kept; `None` for always.
    pub keep_days: Option<u32>,
}

impl Default for MediaPrefs {
    /// iOS's: small files on arrival, 1 GB, kept always.
    fn default() -> Self {
        Self {
            auto_download: crate::media::AutoDownload::Small,
            quota: Some(1 << 30),
            keep_days: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct StoredContact {
    pub user_id: String,
    pub display_name: String,
    /// Base-64 encoded identity public key (for safety number display).
    pub identity_key_b64: String,
    /// The picture they shared, as it came (a JPEG with zeros after it).
    pub avatar: Option<Vec<u8>>,
    /// We share our profile with them.
    pub sharing: bool,
    /// The name we gave them ourselves; it never leaves this device.
    pub alias: Option<String>,
    /// We blocked them: what they send is dropped after it is opened (`crate::block_sync`).
    pub blocked: bool,
}

/// The latest stored message and local unread count of one chat.
#[derive(Debug, Clone)]
pub struct ChatSummary {
    pub peer_id: String,
    pub preview: Option<String>,
    pub timestamp_ms: Option<i64>,
    pub unread: u32,
}

/// Our profile as we share it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnProfileView {
    pub display_name: String,
    pub username: String,
    pub avatar: Option<Vec<u8>>,
    /// The version contacts hold it at; 0 before the first edit.
    pub edited_at_ms: i64,
}

// ── The store ─────────────────────────────────────────────────────────────────

const STREAM_CURSOR_KEY: &str = "stream_cursor";
const MAILBOX_GAP_KEY: &str = "mailbox_gap.v1";
const BLOCK_WISHES_KEY: &str = "block_sync.pending.v1";

/// Until 2027-01-31 (Unix seconds) a state an earlier build kept as JSON is read once and
/// rewritten as CFE (`load_state`, rule 6 of construct-docs `decisions/rules-from-the-first-year.md`).
/// After it the JSON reading goes: `the_json_reading_has_an_end` fails until it does (rule 11).
#[cfg_attr(not(test), allow(dead_code))]
const LEGACY_JSON_UNTIL: u64 = 1_801_353_600;

#[derive(Clone)]
pub struct LocalStore {
    store: Arc<Store>,
    /// Our account: the `from` of what we send, the `to` of what we receive.
    own_account: String,
}

impl LocalStore {
    pub(crate) fn opened_messages(&self) -> construct_core::orchestration::opened::Opened {
        construct_core::orchestration::opened::Opened::new(self.store.clone())
    }

    pub fn new(store: Store, own_account: &str) -> Self {
        Self {
            store: Arc::new(store),
            own_account: own_account.to_string(),
        }
    }

    /// The same store, writing `own_account` as our side of each message.
    pub fn for_account(self, own_account: &str) -> Self {
        Self {
            store: self.store,
            own_account: own_account.to_string(),
        }
    }

    /// A throwaway store for tests, under the same encryption code path.
    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        Ok(Self::new(Store::open_in_memory(&[7u8; 32])?, "me"))
    }

    /// Close the store and delete its files, if this is the last handle. The caller deletes the
    /// key.
    pub fn wipe(self) -> Result<()> {
        match Arc::try_unwrap(self.store) {
            Ok(store) => Ok(store.wipe()?),
            Err(shared) => {
                if let Some(path) = shared.path() {
                    let path = path.to_path_buf();
                    drop(shared);
                    Store::remove_files(&path)?;
                }
                Ok(())
            }
        }
    }

    // ── Secrets the core and the client keep (sessions, key records, cursors) ──

    pub fn secure_save(&self, key: &str, value: &[u8]) -> Result<()> {
        Ok(self.store.put(key, value)?)
    }

    /// Store non-empty data, or delete the key when the core sends its empty payload delete
    /// sentinel.
    pub fn secure_save_or_delete(&self, key: &str, value: &[u8]) -> Result<()> {
        if value.is_empty() {
            self.secure_delete(key)
        } else {
            self.secure_save(key, value)
        }
    }

    pub fn secure_load(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.store.get(key)?)
    }

    pub fn secure_delete(&self, key: &str) -> Result<()> {
        Ok(self.store.remove(key)?)
    }

    // ── Choices the person made in settings, kept with the rest of the account ──

    /// Whether this device tells senders a message arrived (iOS `sendDeliveryReceipts`, on by
    /// default).
    pub fn sends_delivery_receipts(&self) -> bool {
        self.flag(PREF_DELIVERY_RECEIPTS).unwrap_or(true)
    }

    pub fn set_sends_delivery_receipts(&self, on: bool) -> Result<()> {
        self.secure_save(PREF_DELIVERY_RECEIPTS, &[u8::from(on)])
    }

    /// Whether the account can be found by its username, as last set here; the server does not
    /// say (iOS keeps it the same way).
    pub fn discoverable(&self) -> Option<bool> {
        self.flag(PREF_DISCOVERABLE)
    }

    pub fn set_discoverable(&self, on: bool) -> Result<()> {
        self.secure_save(PREF_DISCOVERABLE, &[u8::from(on)])
    }

    /// How attachments are fetched and kept (Settings → Data and storage).
    pub fn media_prefs(&self) -> MediaPrefs {
        match self.secure_load(PREF_MEDIA) {
            Ok(Some(v)) if v.len() == 13 => MediaPrefs {
                auto_download: crate::media::AutoDownload::from_byte(v[0]),
                quota: Some(u64::from_le_bytes(v[1..9].try_into().unwrap())).filter(|q| *q > 0),
                keep_days: Some(u32::from_le_bytes(v[9..13].try_into().unwrap()))
                    .filter(|d| *d > 0),
            },
            _ => MediaPrefs::default(),
        }
    }

    pub fn set_media_prefs(&self, prefs: &MediaPrefs) -> Result<()> {
        let mut v = vec![prefs.auto_download.to_byte()];
        v.extend_from_slice(&prefs.quota.unwrap_or(0).to_le_bytes());
        v.extend_from_slice(&prefs.keep_days.unwrap_or(0).to_le_bytes());
        self.secure_save(PREF_MEDIA, &v)
    }

    /// An invite this device handed out, so it can be revoked while unused (iOS `InviteJournal`;
    /// the server keeps no list of them).
    pub fn record_issued_invite(
        &self,
        jti: &str,
        kind: &str,
        issued_at_ms: i64,
        ttl: u32,
    ) -> Result<()> {
        Ok(self.store.record_issued_invite(&IssuedInvite {
            jti: jti.to_owned(),
            kind: kind.to_owned(),
            issued_at: issued_at_ms,
            ttl_seconds: ttl,
            sitting: None,
        })?)
    }

    /// The invites still redeemable at `now_ms`, newest first; the expired are forgotten.
    pub fn live_invites(&self, now_ms: i64) -> Result<Vec<IssuedInvite>> {
        let (live, expired): (Vec<_>, Vec<_>) = self
            .store
            .issued_invites()?
            .into_iter()
            .partition(|i| i.issued_at + i64::from(i.ttl_seconds) * 1000 > now_ms);
        if !expired.is_empty() {
            let jtis: Vec<String> = expired.into_iter().map(|i| i.jti).collect();
            self.store.delete_issued_invites(&jtis)?;
        }
        Ok(live)
    }

    pub fn forget_invites(&self, jtis: &[String]) -> Result<()> {
        Ok(self.store.delete_issued_invites(jtis)?)
    }

    /// Our username, as last set from this device: the server does not tell it back
    /// (`GetUserProfile` leaves it out for our own account), so it is kept here, as on iOS.
    pub fn own_username(&self) -> Option<String> {
        Some(self.own_profile().ok()?.username).filter(|u| !u.is_empty())
    }

    /// The username does not version the profile: contacts learn it from the server.
    pub fn set_own_username(&self, username: &str) -> Result<()> {
        let mut p = self.own_profile()?;
        p.username = username.to_owned();
        self.save_own_profile(&p)
    }

    // ── Profiles: ours, and the ones shared with us ──

    pub fn own_profile(&self) -> Result<OwnProfileView> {
        Ok(self
            .store
            .own_profile()?
            .map(|p| OwnProfileView {
                display_name: p.display_name,
                username: p.username,
                avatar: p.avatar,
                edited_at_ms: p.profile_edited_at_ms,
            })
            .unwrap_or_default())
    }

    fn save_own_profile(&self, p: &OwnProfileView) -> Result<()> {
        Ok(self.store.set_own_profile(&OwnProfile {
            account_id: self.own_account.clone(),
            username: p.username.clone(),
            display_name: p.display_name.clone(),
            avatar: p.avatar.clone(),
            profile_edited_at_ms: p.edited_at_ms,
        })?)
    }

    /// A new version of our name and avatar, stamped `now_ms` (never older than the last).
    pub fn edit_own_profile(
        &self,
        display_name: String,
        avatar: Option<Vec<u8>>,
        now_ms: i64,
    ) -> Result<OwnProfileView> {
        let mut p = self.own_profile()?;
        p.display_name = display_name;
        p.avatar = avatar;
        p.edited_at_ms = now_ms.max(p.edited_at_ms + 1);
        self.save_own_profile(&p)?;
        Ok(p)
    }

    /// A profile that has never been stamped gets one now, once: what makes it a version is
    /// that sending it again does not change it (iOS `prepareProfile`).
    pub fn stamped_own_profile(&self, now_ms: i64) -> Result<OwnProfileView> {
        let mut p = self.own_profile()?;
        if p.edited_at_ms == 0 {
            p.edited_at_ms = now_ms;
            self.save_own_profile(&p)?;
        }
        Ok(p)
    }

    /// The people we share our profile with.
    pub fn sharing_with(&self) -> Result<Vec<String>> {
        Ok(self.store.sharing_with(Some(&self.own_account))?)
    }

    /// Our own name for `id`, kept here only; `None` or blank removes it.
    pub fn set_alias(&self, id: &str, alias: Option<&str>) -> Result<bool> {
        let alias = alias.map(str::trim).filter(|a| !a.is_empty());
        Ok(self.store.set_contact_alias(id, alias)?)
    }

    pub fn set_sharing_with(&self, id: &str, sharing: bool) -> Result<bool> {
        Ok(self.store.set_sharing_with(id, sharing)?)
    }

    /// `profile` from `sender`, applied if it is newer than the one held and `sender` is a
    /// person we hold. Returns what then happens to their avatar; `None`: ignored.
    pub fn apply_profile(
        &self,
        sender: &str,
        profile: &crate::profile::SharedProfile,
        now_ms: i64,
    ) -> Result<Option<crate::profile::AvatarAction>> {
        use crate::profile::AvatarAction;
        let Some(held) = self.store.contact(sender)? else {
            return Ok(None);
        };
        let Some(action) = profile.decision(held.profile_edited_at_ms) else {
            return Ok(None);
        };
        // The sender's whole state: no chosen name means none, and the username shows again.
        self.store.apply_shared_profile(
            sender,
            &profile.chosen_name(sender).unwrap_or_default(),
            now_ms,
            i64::try_from(profile.edited_at_ms).unwrap_or(i64::MAX),
        )?;
        match &action {
            AvatarAction::Download { avatar } => {
                self.store
                    .set_pending_avatar(sender, &avatar.encode(), now_ms)?;
            }
            AvatarAction::Clear => {
                self.store.set_contact_avatar(sender, None, None, None)?;
            }
            AvatarAction::Keep => {}
        }
        Ok(Some(action))
    }

    /// The avatar `id` announced and since when, if one waits to be downloaded.
    pub fn pending_avatar(&self, id: &str) -> Result<Option<(Vec<u8>, i64)>> {
        Ok(self.store.contact(id)?.and_then(|c| {
            c.pending_avatar_ref
                .map(|r| (r, c.pending_avatar_since.unwrap_or(0)))
        }))
    }

    pub fn contacts_with_pending_avatar(&self) -> Result<Vec<String>> {
        Ok(self
            .store
            .contacts_with_pending_avatar()?
            .into_iter()
            .map(|c| c.id)
            .collect())
    }

    /// The download of `expected` finished; false when a newer one was announced meanwhile.
    pub fn complete_pending_avatar(
        &self,
        id: &str,
        expected: &[u8],
        avatar: &[u8],
    ) -> Result<bool> {
        Ok(self.store.complete_pending_avatar(id, expected, avatar)?)
    }

    /// The wait for `expected` ends without it; the avatar shown stays.
    pub fn drop_pending_avatar(&self, id: &str, expected: &[u8]) -> Result<bool> {
        Ok(self.store.drop_pending_avatar(id, expected)?)
    }

    fn flag(&self, key: &str) -> Option<bool> {
        match self.secure_load(key) {
            Ok(Some(v)) => v.first().map(|b| *b != 0),
            _ => None,
        }
    }

    // ── Stream cursor (Redis stream id, advanced only after durable persist) ──

    pub fn load_stream_cursor(&self) -> Result<Option<String>> {
        Ok(self
            .secure_load(STREAM_CURSOR_KEY)?
            .and_then(|b| String::from_utf8(b).ok())
            .filter(|s| !s.is_empty()))
    }

    /// Persist `cursor` only if it is strictly after the stored value. Returns whether the stored
    /// watermark moved.
    pub fn save_stream_cursor(&self, cursor: &str) -> Result<bool> {
        if cursor.is_empty() {
            return Ok(false);
        }
        if let Some(old) = self.load_stream_cursor()?
            && !cursor_after(cursor, &old)
        {
            return Ok(false);
        }
        self.secure_save(STREAM_CURSOR_KEY, cursor.as_bytes())?;
        Ok(true)
    }

    pub fn clear_stream_cursor(&self) -> Result<()> {
        self.secure_delete(STREAM_CURSOR_KEY)
    }

    // ── State kept as CFE (rule 6) ─────────────────────────────────────────────

    /// A state kept under `key` as a CFE envelope of `ty`; `None` when nothing is kept. A value an
    /// earlier build kept as JSON is read once and rewritten as CFE, until `LEGACY_JSON_UNTIL`.
    pub fn load_state<T: Serialize + DeserializeOwned>(
        &self,
        key: &str,
        ty: CfeMessageType,
    ) -> Result<Option<T>> {
        let Some(kept) = self.secure_load(key)? else {
            return Ok(None);
        };
        if looks_like_legacy_json(&kept) {
            let value: T = serde_json::from_slice(&kept)
                .with_context(|| format!("{key}: JSON from an earlier build does not read"))?;
            self.save_state(key, ty, &value)?;
            tracing::info!("{key}: JSON from an earlier build rewritten as CFE");
            return Ok(Some(value));
        }
        cfe::decode_as(&kept, ty)
            .map(Some)
            .map_err(|e| anyhow!("{key}: {e}"))
    }

    /// Keep `value` under `key` as a CFE envelope of `ty`.
    pub fn save_state<T: Serialize>(&self, key: &str, ty: CfeMessageType, value: &T) -> Result<()> {
        let bytes = cfe::encode(ty, value).map_err(|e| anyhow!("{key}: {e}"))?;
        self.secure_save(key, &bytes)
    }

    // ── Messages the server trimmed before we collected them (crate::mailbox_gap) ──

    /// The notice as kept. The rule and its format are the core's (`rule_state`): what does not
    /// read starts the notice empty. JSON from an earlier build is rewritten once.
    pub fn mailbox_gap(&self) -> crate::mailbox_gap::Notice {
        let kept = match self.secure_load(MAILBOX_GAP_KEY) {
            Ok(Some(kept)) => kept,
            Ok(None) => return Default::default(),
            Err(e) => {
                tracing::warn!("{MAILBOX_GAP_KEY} not read: {e:#}");
                return Default::default();
            }
        };
        if looks_like_legacy_json(&kept) {
            let notice: crate::mailbox_gap::Notice =
                serde_json::from_slice(&kept).unwrap_or_else(|e| {
                    tracing::warn!(
                        "{MAILBOX_GAP_KEY}: JSON from an earlier build does not read, dropped: {e}"
                    );
                    Default::default()
                });
            if let Err(e) = self.set_mailbox_gap(&notice) {
                tracing::warn!("{MAILBOX_GAP_KEY} not rewritten as CFE: {e:#}");
            }
            return notice;
        }
        rule_state::decode_mailbox_gap(&kept)
    }

    pub fn set_mailbox_gap(&self, notice: &crate::mailbox_gap::Notice) -> Result<()> {
        let bytes = rule_state::encode_mailbox_gap(notice)
            .map_err(|e| anyhow!("{MAILBOX_GAP_KEY}: {e}"))?;
        self.secure_save(MAILBOX_GAP_KEY, &bytes)
    }

    // ── Messages ──────────────────────────────────────────────────────────────

    // ── History transfer: the rows it reads and writes (crate::history) ──

    /// Everything a history export carries, as the store holds it.
    pub(crate) fn history_rows(&self) -> Result<HistoryRows> {
        let chats = self.store.chats()?;
        let peer_of: std::collections::HashMap<String, String> = chats
            .iter()
            .map(|c| (c.id.clone(), c.peer_id.clone()))
            .collect();
        let mut messages = Vec::new();
        let mut after: Option<(String, String)> = None;
        loop {
            let page = self
                .store
                .all_messages_after(after.as_ref().map(|(k, i)| (k.as_str(), i.as_str())), 500)?;
            let Some(last) = page.last() else { break };
            after = Some((last.order_key.clone(), last.id.clone()));
            for mut m in page {
                // This client never stored a profile share as a message: a 1 is its old mark
                // for an ordinary one (see `content_type`).
                if m.content_type == 1 {
                    m.content_type = 0;
                }
                let peer = peer_of.get(&m.chat_id).cloned();
                messages.push((m, peer));
            }
        }
        messages.sort_by(|a, b| {
            a.0.timestamp
                .cmp(&b.0.timestamp)
                .then_with(|| a.0.id.cmp(&b.0.id))
        });
        Ok(HistoryRows {
            contacts: self.store.every_contact(Some(&self.own_account))?,
            chats,
            messages,
            reactions: self.store.all_reactions()?,
            peer_devices: self.store.all_peer_devices()?,
            calls: self.store.calls(u32::MAX)?,
        })
    }

    /// The key this device sealed an imported file with (`MediaCache::keep_imported`).
    pub fn media_local_key(&self, media_id: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        self.secure_load(&format!("{PREF_MEDIA_LOCAL_KEY}{media_id}"))
            .ok()
            .flatten()
            .map(zeroize::Zeroizing::new)
    }

    pub fn set_media_local_key(&self, media_id: &str, key: &[u8]) -> Result<()> {
        self.secure_save(&format!("{PREF_MEDIA_LOCAL_KEY}{media_id}"), key)
    }

    /// The store, for the history importer's merges (`construct_core::history::project`).
    pub(crate) fn raw(&self) -> &Store {
        &self.store
    }

    /// A message a history transfer brought, into the chat with `peer`; the chat's line follows
    /// it when it is the newest. `false`: already held, left as it was.
    pub(crate) fn import_history_message(&self, mut m: Message, peer: &str) -> Result<bool> {
        let chat_id = self.chat_with(peer)?;
        m.chat_id = chat_id.clone();
        let search = match payload::Payload::decode(&m.body) {
            payload::Payload::Text(t) => Some(t.to_string()),
            _ => None,
        };
        let added = matches!(
            self.store.insert_message(&m, search.as_deref())?,
            construct_store::Insert::Inserted
        );
        let newer = self
            .store
            .chat(&chat_id)?
            .is_none_or(|c| c.last_message_time.is_none_or(|t| t <= m.timestamp));
        if added && newer {
            let line = preview(&view_message(m.clone(), peer, &[]));
            self.store
                .set_chat_preview(&chat_id, Some(&line), Some(m.timestamp))?;
        }
        Ok(added)
    }

    /// The chat with `peer`, made if there is none yet.
    pub(crate) fn chat_for(&self, peer: &str) -> Result<String> {
        self.chat_with(peer)
    }

    /// The chat with `peer`, made on first use. One chat per peer; its id is the peer's account.
    fn chat_with(&self, peer: &str) -> Result<String> {
        if let Some(chat) = self.store.chat_for_peer(peer)? {
            return Ok(chat.id);
        }
        // A chat names a contact row; a peer not in the contacts gets one that says so.
        self.store.insert_contact(&Contact {
            id: peer.to_string(),
            ..Default::default()
        })?;
        self.store.insert_chat(&Chat {
            id: peer.to_string(),
            peer_id: peer.to_string(),
            ..Default::default()
        })?;
        Ok(peer.to_string())
    }

    /// A message we sent, or one received. A message id already held is kept as it is, so a
    /// redelivery cannot clobber what was stored. `content` is the wire `MessageContent` of a
    /// message that is more than text, kept whole so what this client cannot show yet is not
    /// lost; plain text is stored as text.
    fn insert(&self, msg: &StoredMessage, sent_by_me: bool, content: Option<&[u8]>) -> Result<()> {
        let chat_id = self.chat_with(&msg.peer_id)?;
        let (from, to) = if sent_by_me {
            (self.own_account.clone(), msg.peer_id.clone())
        } else {
            (msg.peer_id.clone(), self.own_account.clone())
        };
        let body = match content {
            Some(content) => payload::encode(payload::kind::MESSAGE_CONTENT, content),
            None => payload::encode(payload::kind::TEXT, msg.text.as_bytes()),
        };
        let preview = preview(msg);
        self.store.insert_message(
            &Message {
                id: msg.id.clone(),
                chat_id: chat_id.clone(),
                from_user_id: from,
                to_user_id: to,
                is_sent_by_me: sent_by_me,
                timestamp: msg.timestamp_ms,
                order_key: payload::local_order_key(msg.timestamp_ms, &msg.id),
                body,
                content_type: content_type(msg),
                delivery_status: if sent_by_me {
                    delivery::SENDING
                } else {
                    delivery::DELIVERED
                },
                reply_to_message_id: msg.quote.as_ref().map(|q| q.message_id.clone()),
                reply_to_content: msg.quote.as_ref().map(|q| q.preview.clone()),
                ..Default::default()
            },
            Some(&msg.text),
        )?;
        self.store
            .set_chat_preview(&chat_id, Some(&preview), Some(msg.timestamp_ms))?;
        Ok(())
    }

    pub fn store_message(&self, msg: &StoredMessage) -> Result<()> {
        self.insert(msg, msg.direction == "sent", None)
    }

    /// Inbound path: a replay of an id already held changes nothing.
    pub fn store_inbound_message(&self, msg: &StoredMessage) -> Result<()> {
        self.insert(msg, false, None)
    }

    /// A message that is more than text, sent or received: `content` is its `MessageContent`.
    pub fn store_content(&self, msg: &StoredMessage, content: &[u8]) -> Result<()> {
        self.insert(msg, msg.direction == "sent", Some(content))
    }

    /// Our account, the author of what this device and its siblings send.
    pub fn own_account(&self) -> &str {
        &self.own_account
    }

    /// One message, as the screens read it.
    pub fn message(&self, id: &str) -> Result<Option<StoredMessage>> {
        let Some(row) = self.store.message(id)? else {
            return Ok(None);
        };
        let Some(chat) = self.store.chat(&row.chat_id)? else {
            return Ok(None);
        };
        let reactions = self.store.reactions(id)?;
        Ok(Some(view_message(row, &chat.peer_id, &reactions)))
    }

    /// The files message `id` carries, with what fetching and opening them takes.
    pub fn media_files(&self, id: &str) -> Result<Vec<crate::content::MediaFile>> {
        Ok(match self.store.message(id)? {
            Some(row) => match payload::Payload::decode(&row.body) {
                payload::Payload::MessageContent(bytes) => crate::content::media_files(bytes),
                _ => Vec::new(),
            },
            None => Vec::new(),
        })
    }

    /// The author of message `id`, when it is held.
    pub fn author_of(&self, id: &str) -> Result<Option<String>> {
        Ok(self.store.message(id)?.map(|m| m.from_user_id))
    }

    /// `author` replaced the text of `id`. False — nothing changed — when there is no such
    /// message, it is not theirs, or it is not text (a caption edit waits on attachments).
    pub fn edit(&self, id: &str, author: &str, text: &str, edited_at: i64) -> Result<bool> {
        let Some(row) = self.store.message(id)? else {
            return Ok(false);
        };
        if row.from_user_id != author
            || !matches!(
                payload::Payload::decode(&row.body),
                payload::Payload::Text(_)
            )
        {
            return Ok(false);
        }
        Ok(self.store.edit_message(
            id,
            &payload::encode(payload::kind::TEXT, text.as_bytes()),
            Some(text),
            edited_at,
        )?)
    }

    /// `reactor`'s reaction on `target`, set or taken back, as the core's `reactions` rule says:
    /// the later clock wins, a tie keeps what is there. Returns whether anything changed.
    pub fn react(
        &self,
        target: &str,
        reactor: &str,
        emoji: Option<&str>,
        clock: i64,
    ) -> Result<bool> {
        let held = self
            .store
            .reactions(target)?
            .into_iter()
            .find(|r| r.reactor_user_id == reactor);
        use construct_core::rule_state::chat::reactions;
        let held = held.map(|r| reactions::Row {
            emoji: r.emoji,
            timestamp_ms: r.timestamp_ms,
        });
        let incoming = match emoji {
            Some(emoji) => reactions::Incoming::Add {
                emoji: emoji.to_string(),
            },
            None => reactions::Incoming::Remove,
        };
        match reactions::apply(held.as_ref(), Some(&incoming), clock, target) {
            reactions::Decision::Set {
                emoji,
                timestamp_ms,
            } => self.store.upsert_reaction(&Reaction {
                target_message_id: target.to_string(),
                reactor_user_id: reactor.to_string(),
                emoji,
                timestamp_ms,
                received_at: Some(now_ms()),
            })?,
            reactions::Decision::Clear => self.store.delete_reaction(target, reactor)?,
            reactions::Decision::KeepExisting | reactions::Decision::DropInvalid => {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Delete message `id` here, with its reactions. Other devices and the peer keep theirs.
    pub fn delete_message(&self, id: &str) -> Result<()> {
        Ok(self.store.delete_message(id)?)
    }

    /// Hand every decrypted message part to the store's shared reassembly rule.
    pub fn accept_message_part(
        &self,
        sender: &str,
        part: &construct_core::orchestration::actions::MessagePart,
    ) -> Result<PartOutcome> {
        let now = now_ms();
        for lost in self.store.give_up_message_parts(now)? {
            tracing::warn!(sender = %lost.sender_id, message = %lost.message_id,
                held = lost.held, total = lost.total, "message parts expired");
        }
        Ok(self.store.accept_message_part(
            sender,
            construct_store::MessagePart {
                content_type: part.content_type,
                message_id: part.e2e_message_id.clone(),
                index: part.index,
                total: part.total,
                length: part.length,
                body: part.body.clone(),
            },
            now,
        )?)
    }

    /// Up to `limit` most recent messages with `peer`, oldest first.
    pub fn get_messages(&self, peer: &str, limit: usize) -> Result<Vec<StoredMessage>> {
        let Some(chat) = self.store.chat_for_peer(peer)? else {
            return Ok(Vec::new());
        };
        let rows =
            self.store
                .messages_before(&chat.id, None, limit.try_into().unwrap_or(u32::MAX))?;
        let mut messages = self.transcript_rows(&chat.id, peer, rows)?;
        messages.sort_by_key(|m| m.timestamp_ms);
        Ok(messages)
    }

    pub(crate) fn chat_summaries(&self) -> Result<Vec<ChatSummary>> {
        self.store
            .chats()?
            .into_iter()
            .map(|chat| self.summarize(chat))
            .collect()
    }

    pub(crate) fn chat_summary(&self, peer: &str) -> Result<Option<ChatSummary>> {
        self.store
            .chat_for_peer(peer)?
            .map(|chat| self.summarize(chat))
            .transpose()
    }

    fn summarize(&self, chat: Chat) -> Result<ChatSummary> {
        let last = self.store.messages_before(&chat.id, None, 1)?.pop();
        Ok(ChatSummary {
            timestamp_ms: last.as_ref().map(|message| message.timestamp),
            preview: last.map(|message| preview(&view_message(message, &chat.peer_id, &[]))),
            peer_id: chat.peer_id,
            unread: u32::try_from(chat.unread_count).unwrap_or_default(),
        })
    }

    pub(crate) fn read_chat(&self, peer: &str) -> Result<()> {
        if let Some(chat) = self.store.chat_for_peer(peer)? {
            self.store.set_unread(&chat.id, 0)?;
        }
        Ok(())
    }

    pub(crate) fn count_unread(&self, peer: &str) -> Result<()> {
        if let Some(chat) = self.store.chat_for_peer(peer)? {
            self.store.increment_unread(&chat.id)?;
        }
        Ok(())
    }

    pub(crate) fn search_chat(&self, peer: &str, query: &str) -> Result<Vec<String>> {
        let Some(chat) = self.store.chat_for_peer(peer)? else {
            return Ok(Vec::new());
        };
        Ok(self
            .store
            .search_chat(&chat.id, query, u32::MAX)?
            .into_iter()
            .map(|hit| hit.message_id)
            .collect())
    }

    pub(crate) fn transcript(
        &self,
        peer: &str,
        target: &crate::client::TranscriptTarget,
    ) -> Result<(Vec<StoredMessage>, Option<String>, bool)> {
        use crate::client::TranscriptTarget;
        const PAGE: u32 = 200;
        const CONTEXT: u32 = 20;
        let Some(chat) = self.store.chat_for_peer(peer)? else {
            return Ok((Vec::new(), None, false));
        };
        let place = match target {
            TranscriptTarget::Latest => None,
            TranscriptTarget::FirstUnread => self.store.first_unread(&chat.id)?,
            TranscriptTarget::Message(id) => self
                .store
                .message(id)?
                .filter(|message| message.chat_id == chat.id)
                .map(|message| construct_store::MessagePlace {
                    message_id: message.id,
                    order_key: message.order_key,
                }),
        };
        let (rows, has_newer) = if let Some(place) = &place {
            let at = (place.order_key.as_str(), place.message_id.as_str());
            let mut rows = self.store.messages_before(&chat.id, Some(at), CONTEXT)?;
            let mut onward = self.store.messages_from(&chat.id, at, PAGE + 1)?;
            let has_newer = onward.len() > PAGE as usize;
            onward.truncate(PAGE as usize);
            rows.extend(onward);
            (rows, has_newer)
        } else {
            (self.store.messages_before(&chat.id, None, PAGE)?, false)
        };
        Ok((
            self.transcript_rows(&chat.id, peer, rows)?,
            place.map(|place| place.message_id),
            has_newer,
        ))
    }

    fn transcript_rows(
        &self,
        chat_id: &str,
        peer: &str,
        rows: Vec<Message>,
    ) -> Result<Vec<StoredMessage>> {
        let reactions = self.store.reactions_in_chat(chat_id)?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let on_it: Vec<_> = reactions
                    .iter()
                    .filter(|r| r.target_message_id == row.id)
                    .cloned()
                    .collect();
                view_message(row, peer, &on_it)
            })
            .collect())
    }

    pub fn mark_delivered(&self, message_id: &str) -> Result<()> {
        self.store
            .set_delivery_status(message_id, delivery::DELIVERED)?;
        Ok(())
    }

    // ── Contacts ──────────────────────────────────────────────────────────────

    pub fn upsert_contact(&self, contact: &StoredContact) -> Result<()> {
        let existing = self.store.contact(&contact.user_id)?;
        // A name they shared stays: the username is a fallback, not a newer name (iOS
        // `applyServerUsername`).
        let display_name = match &existing {
            Some(c) if c.is_sharing_with_me => c.display_name.clone(),
            _ => contact.display_name.clone(),
        };
        self.store.upsert_contact(&Contact {
            id: contact.user_id.clone(),
            username: contact.display_name.clone(),
            display_name,
            is_contact: true,
            added_at: Some(now_ms()),
            ..existing.unwrap_or_default()
        })?;
        Ok(())
    }

    pub fn get_contacts(&self) -> Result<Vec<StoredContact>> {
        Ok(self
            .store
            .contacts()?
            .into_iter()
            .filter(|c| c.is_contact)
            .map(view_contact)
            .collect())
    }

    pub fn get_contact_by_id(&self, user_id: &str) -> Result<Option<StoredContact>> {
        Ok(self.store.contact(user_id)?.map(view_contact))
    }

    /// Insert or replace a call-log row.
    pub fn upsert_call(&self, record: &construct_store::CallRecord) -> Result<()> {
        Ok(self.store.upsert_call(record)?)
    }

    /// The call log, newest first, at most `limit` rows.
    pub fn calls(&self, limit: u32) -> Result<Vec<construct_store::CallRecord>> {
        Ok(self.store.calls(limit)?)
    }

    /// Remove one row; false when there was no such row.
    pub fn delete_call(&self, id: &str) -> Result<bool> {
        Ok(self.store.delete_call(id)?)
    }

    /// Clear the whole call log; how many rows it held.
    pub fn delete_all_calls(&self) -> Result<u32> {
        Ok(self.store.delete_all_calls()?)
    }

    /// Whether `id` is blocked here. Asked of every message that arrives. An unknown id, or a
    /// store that cannot be read, is not blocked: a block is the person's own suppression, not a
    /// boundary whose failed lookup should drop what is meant for them (iOS `BlockedContacts`).
    pub fn is_blocked(&self, id: &str) -> bool {
        match self.store.contact(id) {
            Ok(contact) => contact.is_some_and(|c| c.is_blocked),
            Err(e) => {
                tracing::warn!("block flag not read: {e}");
                false
            }
        }
    }

    /// Set the flag; `false` when there is no row for `id` to carry it.
    pub fn set_blocked(&self, id: &str, blocked: bool) -> Result<bool> {
        Ok(self.store.set_contact_blocked(id, blocked)?)
    }

    /// The core's wishes in the account's existing CFE record. Storage errors stop sync;
    /// malformed CFE follows the core's empty-state policy.
    ///
    /// # Errors
    /// Returns storage errors and errors reading or migrating earlier JSON.
    pub fn block_wishes(&self) -> Result<crate::block_sync::Wishes> {
        let Some(kept) = self.secure_load(BLOCK_WISHES_KEY)? else {
            return Ok(Default::default());
        };
        if looks_like_legacy_json(&kept) {
            // Earlier builds' JSON only, until LEGACY_JSON_UNTIL (2027-01-31).
            let wishes =
                serde_json::from_slice(&kept).context("earlier block wishes do not read")?;
            self.set_block_wishes(&wishes)?;
            return Ok(wishes);
        }
        Ok(rule_state::decode_block_wishes(&kept))
    }

    /// Persist the core's CFE, or delete an empty queue.
    ///
    /// # Errors
    /// Returns encoding or storage errors.
    pub fn set_block_wishes(&self, wishes: &crate::block_sync::Wishes) -> Result<()> {
        if wishes.is_empty() {
            return self.secure_delete(BLOCK_WISHES_KEY);
        }
        self.secure_save(BLOCK_WISHES_KEY, &rule_state::encode_block_wishes(wishes)?)
    }

    /// Delete a contact with its chat, messages and devices.
    pub fn delete_contact(&self, user_id: &str) -> Result<bool> {
        Ok(self.store.delete_contact(user_id)?)
    }

    // ── Processed deliveries (the core's ACK store) ───────────────────────────

    pub fn store_ack(&self, message_id: &str, timestamp_ms: i64) -> Result<()> {
        self.store.mark_processed(message_id, "", timestamp_ms)?;
        Ok(())
    }

    pub fn has_ack(&self, message_id: &str) -> Result<bool> {
        Ok(self.store.is_processed(message_id)?)
    }

    pub fn prune_acks(&self, cutoff_ms: i64) -> Result<()> {
        self.store.forget_processed_before(cutoff_ms)?;
        Ok(())
    }

    // ── Peer devices ──────────────────────────────────────────────────────────

    /// File `device_id` under `user_id`. The id must derive from `identity_key`; the caller
    /// checked it. A device already filed keeps its row: its id is its key's.
    pub fn upsert_peer_device(
        &self,
        user_id: &str,
        device_id: &str,
        identity_key: &[u8],
    ) -> Result<()> {
        self.store.record_peer_device(&PeerDevice {
            device_id: device_id.to_string(),
            account_id: user_id.to_string(),
            identity_key: identity_key.to_vec(),
            first_seen_at: now_ms(),
        })?;
        Ok(())
    }

    /// Every filed device: `(user_id, device_id, identity_key)`.
    pub fn peer_devices(&self) -> Result<Vec<(String, String, Vec<u8>)>> {
        Ok(self
            .store
            .all_peer_devices()?
            .into_iter()
            .map(|d| (d.account_id, d.device_id, d.identity_key))
            .collect())
    }

    /// Keep only `active` of `user_id`'s devices; returns the ids removed. An empty list removes
    /// nothing.
    pub fn retain_peer_devices(&self, user_id: &str, active: &[String]) -> Result<Vec<String>> {
        Ok(self.store.retain_peer_devices(user_id, active)?)
    }

    // ── Server message ids ────────────────────────────────────────────────────

    pub fn record_server_message_id(&self, server_id: &str, local_id: &str) -> Result<()> {
        self.store
            .record_server_message_id(server_id, local_id, now_ms())?;
        Ok(())
    }

    pub fn local_message_id(&self, server_id: &str) -> Result<Option<String>> {
        Ok(self.store.local_message_id(server_id)?)
    }
}

fn view_contact(c: Contact) -> StoredContact {
    use base64::Engine;
    StoredContact {
        identity_key_b64: c
            .known_identity_key
            .as_deref()
            .map(|k| base64::engine::general_purpose::STANDARD.encode(k))
            .unwrap_or_default(),
        // As iOS names a person: the name they shared, their username, or the one generated
        // from their id — never a blank or a raw id.
        display_name: crate::names::resolved(
            c.local_alias.as_deref(),
            &c.display_name,
            &c.username,
            &c.id,
        ),
        alias: c.local_alias,
        avatar: c.avatar,
        sharing: c.am_i_sharing_with,
        blocked: c.is_blocked,
        user_id: c.id,
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A stored row as the screens read it.
fn view_message(m: Message, peer: &str, reactions: &[Reaction]) -> StoredMessage {
    let mut media = Vec::new();
    let mut sticker = None;
    let (text, quote, attachment) = match payload::Payload::decode(&m.body) {
        payload::Payload::Text(text) => (text.to_string(), None, None),
        payload::Payload::MessageContent(bytes) => match crate::content::parse(bytes) {
            Some(crate::content::Content::Message {
                text,
                quote,
                attachment,
            }) => {
                media = crate::content::media_files(bytes)
                    .into_iter()
                    .map(|f| f.info)
                    .collect();
                sticker = crate::content::sticker(bytes);
                (text, quote, attachment)
            }
            _ => (String::new(), None, Some(Attachment::Other)),
        },
        payload::Payload::Legacy(bytes) => {
            (String::from_utf8_lossy(bytes).into_owned(), None, None)
        }
        payload::Payload::MediaAlbum(_) => (String::new(), None, Some(Attachment::Photo)),
        payload::Payload::Profile(_) => (String::new(), None, Some(Attachment::Contact)),
    };
    let quote = quote.or_else(|| {
        m.reply_to_message_id.clone().map(|message_id| Quote {
            message_id,
            preview: m.reply_to_content.clone().unwrap_or_default(),
        })
    });
    let mut reactions = reactions.to_vec();
    reactions.sort_by_key(|r| r.timestamp_ms);
    StoredMessage {
        text,
        direction: if m.is_sent_by_me { "sent" } else { "received" }.into(),
        delivery_status: if m.is_sent_by_me && m.delivery_status == delivery::DELIVERED {
            "delivered".into()
        } else {
            String::new()
        },
        edited: m.is_edited,
        quote,
        attachment,
        reactions: reactions
            .into_iter()
            .map(|r| StoredReaction {
                reactor_id: r.reactor_user_id,
                emoji: r.emoji,
            })
            .collect(),
        media,
        sticker,
        id: m.id,
        peer_id: peer.to_string(),
        timestamp_ms: m.timestamp,
    }
}

/// iOS `MessageContentType`: 0 a message, 2 one with a file. Until 2026-10-25 every row was
/// written 1, which iOS reads as a profile share — not transcript — so a history export (the
/// core's) would leave them out; [`LocalStore::history_rows`] reads 1 as 0.
fn content_type(msg: &StoredMessage) -> i16 {
    if msg.attachment.is_some() { 2 } else { 0 }
}

/// The chat list's line for a message: its text, or what it carries.
fn preview(msg: &StoredMessage) -> String {
    match (msg.attachment, msg.text.is_empty()) {
        (Some(_), true) => "📎".to_string(),
        (Some(_), false) => format!("📎 {}", msg.text),
        (None, _) => msg.text.clone(),
    }
}

/// Redis stream ids compare as `(ms, seq)`; anything else falls back to string order.
pub fn cursor_after(new: &str, old: &str) -> bool {
    match (parse_stream_cursor(new), parse_stream_cursor(old)) {
        (Some(new), Some(old)) => new > old,
        _ => new > old,
    }
}

fn parse_stream_cursor(s: &str) -> Option<(u64, u64)> {
    let (ms, seq) = s.split_once('-')?;
    Some((ms.parse().ok()?, seq.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(id: &str, text: &str, direction: &str, ts: i64) -> StoredMessage {
        StoredMessage {
            id: id.into(),
            peer_id: "alice".into(),
            text: text.into(),
            direction: direction.into(),
            timestamp_ms: ts,
            ..Default::default()
        }
    }

    /// The notice outlives a restart with the reports it was made of, and a closed one stays
    /// closed for the same report.
    #[test]
    fn chat_navigation_reaches_unread_and_search_matches_outside_the_latest_page() {
        use crate::client::TranscriptTarget;
        let store = LocalStore::open_in_memory().unwrap();
        for index in 0..230 {
            let text = if index == 10 {
                "orchard journal"
            } else {
                "another entry"
            };
            store
                .store_message(&message(
                    &format!("m{index}"),
                    text,
                    "received",
                    1000 + index,
                ))
                .unwrap();
            if index >= 15 {
                store.count_unread("alice").unwrap();
            }
        }
        let mut elsewhere = message("elsewhere", "orchard too", "received", 1001);
        elsewhere.peer_id = "bob".into();
        store.store_message(&elsewhere).unwrap();

        let summary = store.chat_summary("alice").unwrap().unwrap();
        assert_eq!(summary.preview.as_deref(), Some("another entry"));
        assert_eq!(summary.unread, 215);
        let matches = store.search_chat("alice", "orchard").unwrap();
        assert_eq!(matches, ["m10"]);
        assert!(
            !store
                .transcript("alice", &TranscriptTarget::Latest)
                .unwrap()
                .0
                .iter()
                .any(|message| message.id == "m10")
        );
        let (page, anchor, has_newer) = store
            .transcript("alice", &TranscriptTarget::Message(matches[0].clone()))
            .unwrap();
        assert_eq!(anchor.as_deref(), Some("m10"));
        assert!(page.iter().any(|message| message.id == "m10"));
        assert!(has_newer);
        assert!(
            store
                .transcript("alice", &TranscriptTarget::Message("elsewhere".into()))
                .unwrap()
                .1
                .is_none()
        );
        assert_eq!(
            store
                .transcript("alice", &TranscriptTarget::FirstUnread)
                .unwrap()
                .1
                .as_deref(),
            Some("m15")
        );
        store.read_chat("alice").unwrap();
        assert_eq!(store.chat_summary("alice").unwrap().unwrap().unread, 0);
        assert!(
            store
                .transcript("alice", &TranscriptTarget::FirstUnread)
                .unwrap()
                .1
                .is_none()
        );
    }

    #[test]
    fn the_mailbox_gap_notice_is_kept_with_the_account() {
        use crate::mailbox_gap::Report;
        let s = LocalStore::open_in_memory().unwrap();
        assert_eq!(s.mailbox_gap(), Default::default(), "nothing kept yet");
        let report = Report {
            after_cursor: "100-0".into(),
            resumes_at: String::new(),
        };
        let mut notice = s.mailbox_gap();
        assert!(notice.record(report.clone()));
        s.set_mailbox_gap(&notice).unwrap();
        assert!(s.mailbox_gap().interval().is_some(), "read back open");
        let mut notice = s.mailbox_gap();
        notice.close();
        s.set_mailbox_gap(&notice).unwrap();
        let mut kept = s.mailbox_gap();
        assert!(kept.interval().is_none());
        assert!(!kept.record(report), "closed survives the store");
        s.secure_save(MAILBOX_GAP_KEY, b"{not json").unwrap();
        assert_eq!(s.mailbox_gap(), Default::default(), "unreadable is dropped");
    }

    /// Persisted state is CFE of its own type (rule 6), not JSON.
    /// Mutation that reddens it: write `serde_json::to_vec` in `save_state` or `set_mailbox_gap`.
    #[test]
    fn state_is_kept_as_cfe_of_its_own_type() {
        use crate::mailbox_gap::Report;
        let s = LocalStore::open_in_memory().unwrap();
        let mut notice = crate::mailbox_gap::Notice::default();
        notice.record(Report {
            after_cursor: "100-0".into(),
            resumes_at: String::new(),
        });
        s.set_mailbox_gap(&notice).unwrap();
        let mut wishes = crate::block_sync::Wishes::default();
        wishes.record("bob", true, None);
        s.set_block_wishes(&wishes).unwrap();
        let kind = |key: &str| {
            cfe::decode(&s.secure_load(key).unwrap().unwrap())
                .unwrap()
                .msg_type
        };
        assert_eq!(kind(MAILBOX_GAP_KEY), CfeMessageType::MailboxGapNotice);
        assert_eq!(kind(BLOCK_WISHES_KEY), CfeMessageType::ClientBlockWishes);
    }

    /// What an earlier build kept as JSON reads, and is CFE from then on.
    /// Mutation that reddens it: drop the `looks_like_legacy_json` branch in `load_state`.
    #[test]
    fn json_from_an_earlier_build_is_read_and_rewritten_as_cfe() {
        let s = LocalStore::open_in_memory().unwrap();
        s.secure_save(
            MAILBOX_GAP_KEY,
            br#"{"open":[{"after_cursor":"100-0","resumes_at":""}],"closed":[]}"#,
        )
        .unwrap();
        s.secure_save(
            BLOCK_WISHES_KEY,
            br#"{"bob":{"blocked":true,"reason":null}}"#,
        )
        .unwrap();
        assert!(
            s.mailbox_gap().interval().is_some(),
            "the open report survives"
        );
        assert!(
            s.block_wishes().unwrap().get("bob").unwrap().blocked,
            "the wish survives"
        );
        for key in [MAILBOX_GAP_KEY, BLOCK_WISHES_KEY] {
            let kept = s.secure_load(key).unwrap().unwrap();
            assert!(cfe::decode(&kept).is_ok(), "{key} is CFE now");
        }
    }

    /// Rule 11: the JSON reading is temporary, and this fails on the day it should be gone.
    #[test]
    fn the_json_reading_has_an_end() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            now < LEGACY_JSON_UNTIL,
            "2027-01-31 has passed: remove the JSON reading in LocalStore::load_state and \
             mailbox_gap, the stickers' state.json and this test"
        );
    }

    /// The flag is the account's own: kept when the contact's name changes, off for anyone with no
    /// row, and gone with the contact.
    #[test]
    fn a_block_is_kept_through_an_update_and_goes_with_the_contact() {
        let s = LocalStore::open_in_memory().unwrap();
        let bob = |name: &str| StoredContact {
            user_id: "bob".into(),
            display_name: name.into(),
            ..Default::default()
        };
        assert!(!s.is_blocked("bob"), "nobody yet");
        assert!(!s.set_blocked("bob", true).unwrap(), "no row to carry it");
        s.upsert_contact(&bob("Bob")).unwrap();
        assert!(!s.is_blocked("bob"));
        assert!(s.set_blocked("bob", true).unwrap());
        s.upsert_contact(&bob("Bobby")).unwrap();
        assert!(s.is_blocked("bob"), "an update does not lift it");
        assert!(s.get_contact_by_id("bob").unwrap().unwrap().blocked);
        assert!(s.get_contacts().unwrap()[0].blocked);
        s.delete_contact("bob").unwrap();
        s.upsert_contact(&bob("Bob")).unwrap();
        assert!(
            !s.is_blocked("bob"),
            "a contact added again starts unblocked"
        );
    }

    #[test]
    fn the_wishes_for_the_server_are_kept_and_an_empty_set_is_removed() {
        let s = LocalStore::open_in_memory().unwrap();
        assert!(s.block_wishes().unwrap().is_empty());
        let mut wishes = crate::block_sync::Wishes::default();
        wishes.record("bob", true, Some("spam"));
        s.set_block_wishes(&wishes).unwrap();
        assert_eq!(s.block_wishes().unwrap(), wishes);
        s.set_block_wishes(&Default::default()).unwrap();
        assert_eq!(s.secure_load(BLOCK_WISHES_KEY).unwrap(), None);
        s.secure_save(BLOCK_WISHES_KEY, b"{not json").unwrap();
        assert!(
            s.block_wishes().is_err(),
            "unreadable earlier JSON is reported"
        );
        assert_eq!(
            s.secure_load(BLOCK_WISHES_KEY).unwrap().unwrap(),
            b"{not json"
        );
        s.secure_save(BLOCK_WISHES_KEY, b"broken CFE").unwrap();
        assert!(
            s.block_wishes().unwrap().is_empty(),
            "the core decides how malformed CFE starts"
        );
    }

    /// TODO 378/B4: the earlier HashMap is already CFE 0x69. Read it through the core and
    /// update it without changing its key or wrapping the CFE in a second envelope.
    #[test]
    fn earlier_block_wishes_remain_readable_when_the_core_updates_them() {
        #[derive(Serialize)]
        struct EarlierIntent<'a> {
            blocked: bool,
            reason: Option<&'a str>,
        }
        let earlier = std::collections::HashMap::from([
            (
                "bob".to_owned(),
                EarlierIntent {
                    blocked: false,
                    reason: None,
                },
            ),
            (
                "alice".to_owned(),
                EarlierIntent {
                    blocked: true,
                    reason: Some("spam"),
                },
            ),
        ]);
        let kept = cfe::encode(CfeMessageType::ClientBlockWishes, &earlier).unwrap();
        let store = LocalStore::open_in_memory().unwrap();
        store.secure_save("block_sync.pending.v1", &kept).unwrap();
        let wishes = store.block_wishes().unwrap();
        assert_eq!(wishes.len(), 2);
        assert!(!wishes.get("bob").unwrap().blocked);
        assert_eq!(wishes.get("alice").unwrap().reason.as_deref(), Some("spam"));
        crate::block_sync::record(&store, "carol", true, Some("new")).unwrap();
        let kept = store.secure_load("block_sync.pending.v1").unwrap().unwrap();
        assert_eq!(
            cfe::decode(&kept).unwrap().msg_type,
            CfeMessageType::ClientBlockWishes
        );
        let restored = rule_state::decode_block_wishes(&kept);
        assert_eq!(restored.len(), 3);
        assert_eq!(restored.get("bob"), wishes.get("bob"));
        assert_eq!(restored.get("alice"), wishes.get("alice"));
        assert_eq!(
            restored.get("carol").unwrap().reason.as_deref(),
            Some("new")
        );
    }

    #[test]
    fn an_expired_invite_is_forgotten_and_a_live_one_kept() {
        let s = LocalStore::open_in_memory().unwrap();
        s.record_issued_invite("old", "qr", 1_000, 300).unwrap();
        s.record_issued_invite("new", "qr", 500_000, 300).unwrap();
        // At 600 s the first (ended at 301 s) is gone; the second lasts to 800 s.
        let live = s.live_invites(600_000).unwrap();
        assert_eq!(
            live.iter().map(|i| i.jti.as_str()).collect::<Vec<_>>(),
            ["new"]
        );
        assert_eq!(
            s.store.issued_invites().unwrap().len(),
            1,
            "the expired row is deleted"
        );
        s.forget_invites(&["new".into()]).unwrap();
        assert!(s.live_invites(600_000).unwrap().is_empty());
    }

    #[test]
    fn a_conversation_reads_back_in_order_with_its_direction() {
        let s = LocalStore::open_in_memory().unwrap();
        s.store_message(&message("m2", "second", "sent", 2))
            .unwrap();
        s.store_inbound_message(&message("m1", "first", "received", 1))
            .unwrap();

        let msgs = s.get_messages("alice", 10).unwrap();
        assert_eq!(
            msgs.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert_eq!(msgs[0].direction, "received");
        assert_eq!(msgs[1].direction, "sent");
        assert_eq!(msgs[1].delivery_status, "");

        s.mark_delivered("m2").unwrap();
        assert_eq!(
            s.get_messages("alice", 10).unwrap()[1].delivery_status,
            "delivered"
        );
    }

    #[test]
    fn a_replayed_inbound_message_does_not_clobber_the_stored_one() {
        let s = LocalStore::open_in_memory().unwrap();
        s.store_inbound_message(&message("m1", "original", "received", 1))
            .unwrap();
        s.store_inbound_message(&message("m1", "replay", "received", 1))
            .unwrap();
        assert_eq!(s.get_messages("alice", 10).unwrap()[0].text, "original");
    }

    #[test]
    fn the_stream_cursor_only_moves_forward() {
        let s = LocalStore::open_in_memory().unwrap();
        assert!(s.save_stream_cursor("1000-1").unwrap());
        assert!(!s.save_stream_cursor("999-9").unwrap());
        assert!(s.save_stream_cursor("1000-2").unwrap());
        assert_eq!(s.load_stream_cursor().unwrap().as_deref(), Some("1000-2"));
    }

    #[test]
    fn an_empty_secure_save_deletes_the_key() {
        let s = LocalStore::open_in_memory().unwrap();
        s.secure_save("session_alice", b"state").unwrap();
        s.secure_save_or_delete("session_alice", b"").unwrap();
        assert_eq!(s.secure_load("session_alice").unwrap(), None);
    }

    #[test]
    fn deleting_a_contact_takes_messages_and_keeps_device_routing() {
        let s = LocalStore::open_in_memory().unwrap();
        s.upsert_contact(&StoredContact {
            user_id: "alice".into(),
            display_name: "Alice".into(),
            identity_key_b64: String::new(),
            ..Default::default()
        })
        .unwrap();
        s.store_inbound_message(&message("m1", "hi", "received", 1))
            .unwrap();
        s.upsert_peer_device("alice", "dev", &[1u8; 32]).unwrap();

        assert!(s.delete_contact("alice").unwrap());

        assert!(s.get_contacts().unwrap().is_empty());
        assert!(s.get_messages("alice", 10).unwrap().is_empty());
        assert_eq!(
            s.peer_devices().unwrap(),
            vec![("alice".into(), "dev".into(), vec![1u8; 32])]
        );
    }

    fn profile(
        name: &str,
        at: u64,
        avatar: crate::profile::ProfileAvatar,
    ) -> crate::profile::SharedProfile {
        crate::profile::SharedProfile {
            display_name: name.into(),
            edited_at_ms: at,
            avatar,
        }
    }

    fn avatar_ref(id: &str) -> crate::profile::AvatarRef {
        crate::profile::AvatarRef {
            media_id: id.into(),
            media_url: String::new(),
            media_key: vec![7; 32],
            mime_type: "image/jpeg".into(),
        }
    }

    fn held(s: &LocalStore, id: &str) {
        s.upsert_contact(&StoredContact {
            user_id: id.into(),
            display_name: "bob_k".into(),
            ..Default::default()
        })
        .unwrap();
    }

    #[test]
    fn a_shared_profile_names_a_held_person_and_only_when_newer() {
        use crate::profile::{AvatarAction, ProfileAvatar as Avatar};
        let s = LocalStore::open_in_memory().unwrap();
        let bob = "550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(
            s.apply_profile(bob, &profile("Bob", 5, Avatar::Unchanged), 1)
                .unwrap(),
            None,
            "sending to us makes no contact"
        );
        held(&s, bob);
        let name = |s: &LocalStore| s.get_contact_by_id(bob).unwrap().unwrap().display_name;
        assert_eq!(
            s.apply_profile(
                bob,
                &profile(
                    "Bob",
                    5,
                    Avatar::Set {
                        avatar: avatar_ref("a1")
                    }
                ),
                1
            )
            .unwrap(),
            Some(AvatarAction::Download {
                avatar: avatar_ref("a1")
            })
        );
        assert_eq!(name(&s), "Bob");
        assert_eq!(
            s.pending_avatar(bob).unwrap().unwrap().0,
            avatar_ref("a1").encode()
        );
        assert_eq!(
            s.apply_profile(bob, &profile("Old", 5, Avatar::Removed), 2)
                .unwrap(),
            None
        );
        assert_eq!(name(&s), "Bob", "the same version applies once");

        // Re-adding them keeps the name they shared.
        held(&s, bob);
        assert_eq!(name(&s), "Bob");

        // Their generated name is no name: the username shows again.
        s.apply_profile(bob, &profile("cool cobra", 6, Avatar::Unchanged), 3)
            .unwrap();
        assert_eq!(name(&s), "bob_k");
    }

    #[test]
    fn a_downloaded_avatar_counts_only_if_it_is_still_the_one_named() {
        use crate::profile::ProfileAvatar as Avatar;
        let s = LocalStore::open_in_memory().unwrap();
        held(&s, "bob");
        s.apply_profile(
            "bob",
            &profile(
                "Bob",
                1,
                Avatar::Set {
                    avatar: avatar_ref("a1"),
                },
            ),
            1,
        )
        .unwrap();
        s.apply_profile(
            "bob",
            &profile(
                "Bob",
                2,
                Avatar::Set {
                    avatar: avatar_ref("a2"),
                },
            ),
            1,
        )
        .unwrap();
        assert!(
            !s.complete_pending_avatar("bob", &avatar_ref("a1").encode(), b"old")
                .unwrap()
        );
        assert!(
            s.complete_pending_avatar("bob", &avatar_ref("a2").encode(), b"new")
                .unwrap()
        );
        let bob = s.get_contact_by_id("bob").unwrap().unwrap();
        assert_eq!(bob.avatar.as_deref(), Some(&b"new"[..]));
        s.apply_profile("bob", &profile("Bob", 3, Avatar::Removed), 1)
            .unwrap();
        assert_eq!(s.get_contact_by_id("bob").unwrap().unwrap().avatar, None);
    }

    #[test]
    fn our_profile_versions_only_move_forward() {
        let s = LocalStore::open_in_memory().unwrap();
        assert_eq!(s.stamped_own_profile(100).unwrap().edited_at_ms, 100);
        assert_eq!(
            s.stamped_own_profile(200).unwrap().edited_at_ms,
            100,
            "stamped once"
        );
        let p = s.edit_own_profile("Me".into(), None, 50).unwrap();
        assert_eq!(
            p.edited_at_ms, 101,
            "never older than the last, even with a clock behind"
        );
        s.set_own_username("me_k").unwrap();
        let p = s.own_profile().unwrap();
        assert_eq!(
            (p.display_name.as_str(), p.username.as_str(), p.edited_at_ms),
            ("Me", "me_k", 101)
        );
    }
}
