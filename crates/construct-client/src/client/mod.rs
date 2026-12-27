//! The client layer: account, session keys, the orchestrator, the message stream, storage and
//! contacts — everything this program is, apart from how it is shown.
//!
//! The client runs as its own task. A front end holds a [`ClientHandle`], sends it
//! [`ClientCommand`]s and reads [`ClientEvent`]s — it never calls into the client or waits on it,
//! so key derivation and opening the database do not freeze the screen, and a second front end
//! (`decisions/desktop-is-the-tui-client-with-a-second-shell.md`) talks to it the same way.

mod auth;
mod calls;
mod contacts;
mod identity;
mod inbound;
mod launch;
mod linking;
mod lock;
mod messages;
mod orchestrator;
#[cfg(test)]
mod privacy_pass_stand;
mod profile;
#[cfg(test)]
mod refused_token_stand;
mod settings;
mod stickers;
mod tokens;
mod transfer;
mod veil;

pub use crate::sealed_key::MIN_PASSPHRASE_LEN;
pub(crate) use auth::AuthMsg;
pub use contacts::{FindStarted, SearchResult};
pub use launch::LaunchPassphrase;
pub use lock::{AppLock, MIN_CODE_LEN};
pub use profile::AvatarChange;
pub use settings::{AccountSettings, InviteEntry, normalize_username};
pub use stickers::StickerPackView;
pub use veil::{VeilMode, VeilState, VeilStatus};

use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::{
    auth::RegistrationStep,
    bridge::{BridgeEvent, TokenRefreshMsg},
    config::{Session, SessionState, TransportConfig},
    grpc::GrpcClient,
    local_store::{ChatSummary, StoredContact, StoredMessage},
};

/// Where a transcript window opens.
#[derive(Debug)]
pub enum TranscriptTarget {
    Latest,
    FirstUnread,
    Message(String),
}

/// What a front end asks the client to do.
pub enum ClientCommand {
    /// Restore the plaintext session on disk (legacy / `--no-encrypt`).
    RestoreFromDisk,
    /// Open the encrypted session with this passphrase and sign in.
    Unlock(Zeroizing<Vec<u8>>),
    /// Register a new account and device.
    Register {
        username: String,
    },
    /// Link this device to an account with the code another device of it shows
    /// (`konstruct://link?…`, or its bare token).
    LinkDevice {
        token: String,
    },
    /// Become a new device of an existing account: show a code for the phone to scan
    /// ([`ClientEvent::LinkCode`]) and wait for its approval.
    LinkByQr,
    /// Stop waiting for the phone.
    CancelLink,
    /// Show a code a new device scans to become a device of this account (Flow A, what iOS
    /// "Link new device" shows); this device vouches for it once it links.
    OfferLink,
    /// Stop offering the code.
    CancelLinkOffer,
    /// Let a device that asked to join this account (its `link-to-me` code names it) become one
    /// of its devices — what the phone does when it scans the code.
    ApproveJoin {
        device_id: String,
        /// The `fp` of its code: the keys this device vouches for once the directory serves
        /// them. Without it the device is approved and left unvouched.
        fingerprint: Option<Vec<u8>>,
    },
    /// Protect the new session with this passphrase and start.
    SetPassphrase(Zeroizing<Vec<u8>>),
    SendText {
        contact_id: String,
        text: String,
    },
    /// Send a file: `name` as the person's system called it, `caption` under it.
    SendFile {
        contact_id: String,
        name: String,
        bytes: Vec<u8>,
        caption: String,
    },
    /// Send a voice note recorded here (AAC in MP4, as iOS and Android record one).
    SendVoice {
        contact_id: String,
        voice: crate::outgoing::Voice,
    },
    /// Send `text` to `contact_id` as an answer to their message or ours, `to`.
    Reply {
        contact_id: String,
        text: String,
        to: String,
    },
    /// Replace the text of a message we sent.
    EditMessage {
        message_id: String,
        text: String,
    },
    /// Our reaction on a message: `emoji`, or none when it is already ours there (a second tap
    /// takes it back, as on iOS).
    React {
        message_id: String,
        emoji: String,
    },
    /// Delete a message on this device only. The peer and our other devices keep it: no client
    /// sends a delete yet.
    DeleteMessage {
        message_id: String,
    },
    LoadHistory {
        peer_id: String,
        limit: usize,
    },
    LoadChatSummaries,
    SetVisibleChat(Option<String>),
    FindInChat {
        peer_id: String,
        query: String,
    },
    ReadTranscript {
        peer_id: String,
        target: TranscriptTarget,
        request: u32,
    },
    /// Fetch and open file `index` of a message ([`ClientEvent::Media`]).
    LoadMedia {
        message_id: String,
        index: usize,
    },
    /// A username, or an invite link to redeem.
    FindContact {
        query: String,
    },
    AddContact {
        user_id: String,
        username: String,
    },
    DeleteContact {
        peer_id: String,
    },
    SafetyNumber {
        contact_id: String,
    },
    ExportIdentityKey,
    /// Mint an invite for our QR code.
    MintInvite,
    /// Show the recovery phrase that waits for its copy ([`ClientEvent::RecoveryPhrase`]).
    RevealRecoveryPhrase,
    /// The copy is made: words of the phrase by position (from 0), as the person gives them
    /// back. Right — the phrase is erased from this device.
    ConfirmRecoveryCopy {
        answers: Vec<(usize, String)>,
    },
    /// The recovery phrase, typed on a device that did not make it, so it learns the address.
    EnterRecoveryPhrase(Zeroizing<String>),
    /// What the settings screen shows ([`ClientEvent::Settings`]).
    LoadSettings,
    ChangeUsername(String),
    SetDiscoverable(bool),
    SetDeliveryReceipts(bool),
    /// Sign out another device of this account; `None`: every other one. The primary device's
    /// only: the server refuses it from a linked device (vault decisions/
    /// access-renews-by-device-signature п. 5).
    RevokeDevices(Option<String>),
    /// Our name and picture, as a new version sent to everyone we share them with.
    SetProfile {
        /// `None`: the name stays.
        display_name: Option<String>,
        avatar: AvatarChange,
    },
    /// Our own name for a contact, kept on this device only; `None` removes it.
    SetAlias {
        contact_id: String,
        alias: Option<String>,
    },
    /// The name this device shows to the account's other devices.
    RenameDevice(String),
    /// Share our profile with a contact (it is sent to them now), or stop.
    ShareProfile {
        contact_id: String,
        on: bool,
    },
    /// Sign out here: the server is told, then this device is wiped. Other devices are signed
    /// out by the primary ([`ClientCommand::RevokeDevices`]).
    Logout,
    /// Delete the account on the server, then wipe this device. `local_only`: wipe only, for when
    /// the server refused or cannot be reached (iOS "delete locally only").
    DeleteAccount {
        local_only: bool,
    },
    /// Set, change or remove the app lock's code, or change its delay. Changing or removing a
    /// code takes the `current` one; `code: None` keeps the code and sets the delay.
    SetAppLock {
        current: Option<Zeroizing<String>>,
        code: Option<Zeroizing<String>>,
        remove: bool,
        delay_secs: u32,
    },
    /// Set, change (`new`) or remove (`new: None`) the passphrase asked for at each start. With
    /// one set, `current` must be it.
    SetLaunchPassphrase {
        current: Option<Zeroizing<Vec<u8>>>,
        new: Option<Zeroizing<Vec<u8>>>,
    },
    /// A code handed in at the lock screen.
    UnlockApp(Zeroizing<String>),
    /// Write this device's history to a file sealed to `device_id`, another device of the
    /// account, which imports it.
    ExportHistory {
        device_id: String,
        path: std::path::PathBuf,
    },
    /// Read a history file another device of the account wrote for this one.
    ImportHistory(std::path::PathBuf),
    /// Send this device's history to `device_id`, another device of the account on the same
    /// network, which takes it by itself while it runs.
    OfferHistoryNearby {
        device_id: String,
    },
    /// Stop a transfer over the local network, either way.
    CancelHistoryNearby,
    /// Burn invites this device handed out, by their `jti`, so nobody can redeem them.
    RevokeInvites(Vec<String>),
    /// Delete every fetched attachment.
    ClearMediaCache,
    /// How attachments are fetched and kept.
    SetMediaPrefs(crate::local_store::MediaPrefs),
    /// The sticker picker: [`ClientEvent::Stickers`].
    LoadStickers,
    /// A sticker's picture: [`ClientEvent::StickerImage`], once its pack is here.
    LoadSticker(crate::stickers::StickerRef),
    /// Send sticker `index` of pack `pack_id` (offered in the picker) to `contact_id`.
    SendSticker {
        contact_id: String,
        pack_id: String,
        index: u32,
    },
    /// The packs the server offers: [`ClientEvent::StickerCatalog`].
    LoadStickerCatalog,
    /// Fetch a pack and offer it in the picker.
    AddStickerPack(String),
    /// Stop offering a pack in the picker.
    RemoveStickerPack(String),
    /// VEIL off or on: [`ClientEvent::Veil`] follows.
    SetVeilMode(VeilMode),
    /// Take the front a `konstruct://veil-config` link names.
    ImportVeilLink(String),
    /// Where VEIL stands: [`ClientEvent::Veil`].
    LoadVeil,
    /// A voucher for another device: [`ClientEvent::VeilVoucher`].
    IssueVeilVoucher,
    /// The person closed the notice of trimmed messages: [`ClientEvent::MailboxGap`] with `None`.
    CloseMailboxGap,
    /// Block or unblock a contact. What arrives from a blocked contact is dropped after it is opened; the contact is sent
    /// as updated (`BridgeEvent::ContactUpdated`).
    SetBlocked {
        contact_id: String,
        blocked: bool,
    },
    /// Begin a 1:1 audio call to this contact: [`BridgeEvent::CallState`] follows.
    StartCall {
        contact_id: String,
    },
    /// The person answered the ringing incoming call.
    AcceptCall,
    /// The person declined the ringing incoming call.
    DeclineCall,
    /// The person (or the app) ended the held call.
    EndCall,
    /// The person closed the ended call's outcome.
    DismissCall,
    /// Read the call log; [`ClientEvent::CallHistory`] follows.
    LoadCallHistory,
    /// Remove one call-log row; the log follows.
    DeleteCall {
        id: String,
    },
    /// Clear the whole call log; the log follows.
    ClearCalls,
}

/// What the client tells a front end.
pub enum ClientEvent {
    /// Who we are, as far as a front end shows it. Sent whenever it changes.
    Account(AccountInfo),
    /// Signed in and running; these are the stored contacts.
    Started(Vec<StoredContact>),
    /// A new account — or a session from before the store — waits for
    /// [`ClientCommand::SetPassphrase`].
    NeedsPassphrase,
    /// The store waits for its launch passphrase: [`ClientCommand::Unlock`].
    NeedsUnlock,
    /// Signing in failed. `no_session`: there was nothing on disk to restore.
    AuthFailed {
        reason: String,
        no_session: bool,
    },
    /// Signed in, but the session could not be saved.
    SaveFailed(String),
    UnlockFailed(String),
    PassphraseFailed(String),
    RegistrationStep(RegistrationStep),
    /// Stream status, new messages, session readiness, errors from the engine.
    Bridge(BridgeEvent),
    SearchStarted(FindStarted),
    ContactSearchResult(Vec<SearchResult>),
    /// A search or an invite redemption failed.
    ContactSearchError(String),
    ContactAdded {
        user_id: String,
        username: String,
    },
    ContactRemoved {
        peer_id: String,
    },
    /// A message was handed to the engine to send.
    MessageQueued {
        contact_id: String,
        message_id: String,
        text: String,
        /// The message it answers.
        quote: Option<crate::local_store::Quote>,
    },
    History {
        peer_id: String,
        messages: Vec<StoredMessage>,
    },
    ChatSummaries(Vec<ChatSummary>),
    ChatMatches {
        peer_id: String,
        query: String,
        message_ids: Vec<String>,
    },
    Transcript {
        peer_id: String,
        request: u32,
        messages: Vec<StoredMessage>,
        anchor: Option<String>,
        first_unread: bool,
        has_newer: bool,
    },
    /// File `index` of a message, opened — or why not.
    Media {
        message_id: String,
        index: usize,
        result: Result<crate::media::OpenedMedia, String>,
    },
    /// The safety number with a contact, computed by the core.
    SafetyNumber {
        contact_id: String,
        number: String,
    },
    InviteMinted(Result<String, String>),
    /// What the phone scans to approve this device (`konstruct://link-to-me?…`).
    LinkCode(String),
    /// Linking stopped: refused, expired, or the server could not be reached.
    LinkFailed(String),
    /// A code for a new device to scan (`konstruct://link?token&fp&s`), valid until `expires_at`
    /// (Unix seconds). It carries a secret: shown, never sent anywhere.
    LinkOffer {
        code: Zeroizing<String>,
        expires_at: i64,
    },
    /// The offer ended: the device that linked with it, or why not.
    LinkOfferEnded(Result<String, String>),
    LoggedOut,
    /// A history file was written, and where; or why not.
    HistoryExported(Result<(crate::history::HistorySummary, std::path::PathBuf), String>),
    /// A history file was read into the store (a `Started` with the contacts follows); or why not.
    /// Also how history received over the local network lands.
    HistoryImported(Result<crate::history::HistorySummary, String>),
    /// Where a transfer over the local network stands.
    HistoryNearby(crate::history::NearbyStep),
    /// The sticker picker: the packs offered, and the stickers sent lately, newest first.
    Stickers {
        packs: Vec<StickerPackView>,
        recent: Vec<crate::stickers::StickerRef>,
    },
    /// A sticker's picture (a WebP); `None` when it cannot be had, and the emoji stands for it.
    StickerImage {
        sticker: crate::stickers::StickerRef,
        image: Option<Vec<u8>>,
    },
    /// The packs the server offers that the picker does not; or why they could not be read.
    StickerCatalog(Result<Vec<crate::stickers::CatalogPack>, String>),
    /// Where VEIL stands: its mode, the tunnel, how many fronts this device holds.
    Veil(VeilStatus),
    /// A voucher link and its end (Unix seconds); or why there is none.
    VeilVoucher(Result<(String, i64), String>),
    /// Whether the app lock is on, and its delay: after start and after each change.
    AppLock(AppLock),
    /// The code handed in matched, or why it did not.
    AppUnlocked(Result<(), String>),
    /// A change to the app lock was refused, and why.
    AppLockRefused(String),
    /// How the store stands with a launch passphrase: after start and after each change.
    LaunchPassphrase(LaunchPassphrase),
    /// A change to the launch passphrase was refused, and why.
    LaunchPassphraseRefused(String),
    /// The server did not delete the account; nothing was wiped. The reason, for the person.
    DeleteAccountFailed(String),
    /// Where the account's recovery key stands, for this device. Sent after each start and
    /// whenever it changes.
    Recovery(crate::recovery::RecoveryState),
    /// The phrase waiting for its copy, or why it cannot be shown.
    RecoveryPhrase(Result<Zeroizing<String>, String>),
    /// A recovery command failed: the copy check, or a typed phrase.
    RecoveryFailed(String),
    /// What the settings screen shows: sent on [`ClientCommand::LoadSettings`] and after each
    /// change it makes.
    Settings(AccountSettings),
    /// A one-line message for the user.
    Notice(String),
    /// Messages the server's queue removed before this device collected them, as one notice
    /// above the chat list until [`ClientCommand::CloseMailboxGap`]; `None` when there is none
    /// (`crate::mailbox_gap`). Sent after each start and whenever it changes.
    MailboxGap(Option<crate::mailbox_gap::Interval>),
    /// The call log, newest first. Sent on [`ClientCommand::LoadCallHistory`] and after each
    /// change to it.
    CallHistory(Vec<crate::calls::HistoryRow>),
}

/// The account as a front end shows it. No key material.
#[derive(Debug, Clone, Default)]
pub struct AccountInfo {
    pub server_url: String,
    pub transport_label: &'static str,
    pub pq_active: bool,
    pub user_id: String,
    pub device_id: String,
    /// A passphrase has unlocked or created the session key.
    pub has_session_key: bool,
}

/// The client's inbox: commands from the front end, and results from its own background work.
enum Inbox {
    Command(ClientCommand),
    Orchestrator(Box<ClientEvent>),
    Auth(AuthMsg),
    TokenRefresh(TokenRefreshMsg),
    /// MessageStream got gRPC 16 — refresh the bearer, do not wipe keys.
    StreamAuthRequired,
    /// A unary call got gRPC 16 for this token: renew it, and say whether another is in place.
    RenewToken(String, tokio::sync::oneshot::Sender<bool>),
    /// The device-key sign-in landed (`access_renewal::Renewal`).
    Reauth(AuthMsg),
    /// An invite was redeemed; the person is added like any other.
    InviteAccepted {
        user_id: String,
        username: String,
    },
    /// The recovery key's state after background work.
    Recovery(crate::recovery::RecoveryState),
    /// The server was told of a sign-out or a deletion (or could not be): wipe now.
    Wipe,
    /// The stream reported messages trimmed before we collected them.
    MailboxGap(crate::mailbox_gap::Report),
    /// The stream is connected: a block that could not be sent is sent again.
    SyncBlocks,
    /// A history import landed.
    HistoryImported {
        summary: crate::history::HistorySummary,
        contacts: Vec<String>,
    },
}

/// The front end's end of the client: send commands, nothing else.
#[derive(Clone)]
pub struct ClientHandle {
    inbox: mpsc::UnboundedSender<Inbox>,
}

impl ClientHandle {
    pub fn send(&self, command: ClientCommand) {
        let _ = self.inbox.send(Inbox::Command(command));
    }
}

/// Start the client task. Its events arrive on `events`.
pub fn spawn(cfg: ClientConfig, events: mpsc::UnboundedSender<ClientEvent>) -> ClientHandle {
    let (inbox_tx, inbox_rx) = mpsc::unbounded_channel();
    let client = Client::new(cfg, events, inbox_tx.clone());
    tokio::spawn(client.run(inbox_rx));
    ClientHandle { inbox: inbox_tx }
}

/// [`spawn`] with everything the client keeps in `dir`, not in the directory the terminal and the
/// desktop window share: another account on the same machine. The session files from before the
/// store belong to that shared directory, so such a client neither reads nor removes them, and it
/// does not wait on the local network for another device's history.
pub fn spawn_in(
    cfg: ClientConfig,
    dir: std::path::PathBuf,
    events: mpsc::UnboundedSender<ClientEvent>,
) -> ClientHandle {
    let (inbox_tx, inbox_rx) = mpsc::unbounded_channel();
    let mut client = Client::new(cfg, events, inbox_tx.clone());
    client.own_dir = Some(dir);
    tokio::spawn(client.run(inbox_rx));
    ClientHandle { inbox: inbox_tx }
}

/// [`spawn`], and the client's own channel: the stand changes the token it holds.
#[cfg(test)]
fn spawn_for_stand(
    cfg: ClientConfig,
    events: mpsc::UnboundedSender<ClientEvent>,
) -> (ClientHandle, GrpcClient) {
    let (inbox_tx, inbox_rx) = mpsc::unbounded_channel();
    let client = Client::new(cfg, events, inbox_tx.clone());
    let grpc = client.grpc.clone();
    tokio::spawn(client.run(inbox_rx));
    (ClientHandle { inbox: inbox_tx }, grpc)
}

/// What is on disk: an encrypted session, a plaintext one, or none. Read before the client is
/// asked for anything, to choose the first screen.
pub fn stored_session_state() -> SessionState {
    use crate::local_data::{KeyKeeping, default_dir, existing_in};
    match default_dir().and_then(|dir| existing_in(&dir)) {
        Some(KeyKeeping::Passphrase) => SessionState::Encrypted,
        Some(KeyKeeping::KeyStore | KeyKeeping::KeyFile) => SessionState::Plaintext,
        // Nothing in the store yet: a session file from before it, if any.
        None => crate::config::detect_session(),
    }
}

/// Configuration derived from the config file and CLI overrides.
pub struct ClientConfig {
    pub server_url: String,
    pub transport: TransportConfig,
    pub no_encrypt: bool,
    pub pq_active: bool,
}

pub(crate) struct Client {
    server_url: String,
    transport: TransportConfig,
    /// Skip at-rest encryption (headless / `--no-encrypt`).
    no_encrypt: bool,
    pq_active: bool,
    grpc: GrpcClient,
    /// A client that never holds a token: attachments are fetched on it, so the server does not
    /// learn which account fetched whose file.
    anonymous: GrpcClient,
    events: mpsc::UnboundedSender<ClientEvent>,
    /// Where background work started here reports back.
    inbox: mpsc::UnboundedSender<Inbox>,
    /// The data directory, locked while this client runs.
    data: Option<crate::local_data::DataDir>,
    /// Where that directory is, when it is not the shared one ([`spawn_in`]).
    own_dir: Option<std::path::PathBuf>,
    /// The account's store: its session, keys, sessions with peers, messages. Shared with the
    /// orchestrator task.
    store: Option<crate::local_store::LocalStore>,
    /// The store was opened (or made) with a passphrase.
    unlocked_by_passphrase: bool,
    /// The decrypted session in memory — re-saved on token refresh without a disk read.
    current_session: Option<Session>,
    /// A new session waiting for its passphrase before it is saved.
    pending_session: Option<Session>,
    user_id: String,
    device_id: String,
    access_token: String,
    /// Our identity public key, captured at orchestrator start; for safety numbers and export.
    our_identity_key: Option<Vec<u8>>,
    /// Our hybrid signature key: with the identity key, what a link code's `fp` pins.
    our_hybrid_key: Option<Vec<u8>>,
    offer_task: Option<tokio::task::AbortHandle>,
    lock_tries: lock::Tries,
    orch_handle: Option<crate::orchestrator_task::OrchestratorHandle>,
    stream_tx: Option<mpsc::Sender<crate::streaming::StreamCmd>>,
    /// The people the stream is subscribed for, in the order they were added.
    contact_ids: Vec<String>,
    visible_chat: Option<String>,
    orchestrator_events: Option<tokio::task::AbortHandle>,
    /// A link waiting for the phone's approval.
    link_task: Option<tokio::task::AbortHandle>,
    /// History being sent over the local network.
    nearby_task: Option<tokio::task::AbortHandle>,
    /// Waiting, while signed in, for history another device offers this one.
    history_listener: Option<tokio::task::AbortHandle>,
    /// Keeps the server's block list as the person's own blocks (`crate::block_sync`).
    block_sync: Option<(crate::block_sync::Worker, tokio::task::AbortHandle)>,
    /// Sticker packs being fetched, and those that recently could not be.
    sticker_fetches: stickers::Fetches,
    /// VEIL's tasks while an account is open.
    veil: Option<veil::VeilRuntime>,
    veil_status: Option<veil::Status>,
    /// A link's front before there is an account (VEIL armed).
    armed: Option<crate::veil::trust::Front>,
    /// The front pins a dial has disputed, for the life of the process.
    veil_disputes: crate::veil::trust::Disputes,
    /// The tunnel, made once and kept: its coordinator outlives a change of mode.
    veil_tunnel:
        std::sync::Arc<tokio::sync::Mutex<Option<std::sync::Arc<crate::veil::tunnel::Tunnel>>>>,
    /// This device's X25519 identity secret, to open the device descriptions sealed to it.
    identity_secret: Option<Zeroizing<Vec<u8>>>,
    /// The username a new account registered with, until there is a store to keep it in.
    pending_username: Option<String>,
    /// An approved link's key record and starting cursor, until there is a store to write them to.
    pending_link: Option<(Vec<u8>, Option<String>)>,
    /// One device-key sign-in at a time, at most one a minute per route (the core's rule).
    renewal: construct_core::rule_state::account::access_renewal::Renewal,
    /// Refused calls waiting for the running sign-in.
    renewal_waiters: Vec<tokio::sync::oneshot::Sender<bool>>,
}

impl Client {
    fn new(
        cfg: ClientConfig,
        events: mpsc::UnboundedSender<ClientEvent>,
        inbox: mpsc::UnboundedSender<Inbox>,
    ) -> Self {
        let grpc = GrpcClient::new(&cfg.server_url);
        let renew_to = inbox.clone();
        grpc.set_renewal(Some(std::sync::Arc::new(move |refused, answer| {
            // The client gone, the answer is dropped and the call keeps its refusal.
            let _ = renew_to.send(Inbox::RenewToken(refused, answer));
        })));
        Self {
            grpc,
            anonymous: GrpcClient::new_anonymous(&cfg.server_url),
            server_url: cfg.server_url,
            transport: cfg.transport,
            no_encrypt: cfg.no_encrypt,
            pq_active: cfg.pq_active,
            events,
            inbox,
            data: None,
            own_dir: None,
            store: None,
            unlocked_by_passphrase: false,
            current_session: None,
            pending_session: None,
            user_id: String::new(),
            device_id: String::new(),
            access_token: String::new(),
            our_identity_key: None,
            our_hybrid_key: None,
            offer_task: None,
            lock_tries: Default::default(),
            orch_handle: None,
            stream_tx: None,
            contact_ids: Vec::new(),
            visible_chat: None,
            orchestrator_events: None,
            link_task: None,
            nearby_task: None,
            history_listener: None,
            block_sync: None,
            sticker_fetches: Default::default(),
            veil: None,
            veil_status: None,
            armed: None,
            veil_disputes: Default::default(),
            veil_tunnel: Default::default(),
            pending_link: None,
            pending_username: None,
            identity_secret: None,
            renewal: Default::default(),
            renewal_waiters: Vec::new(),
        }
    }

    async fn run(mut self, mut inbox: mpsc::UnboundedReceiver<Inbox>) {
        self.emit(ClientEvent::Account(self.account_info()));
        while let Some(message) = inbox.recv().await {
            match message {
                Inbox::Command(command) => self.handle(command),
                Inbox::Orchestrator(event) if self.store.is_some() => {
                    self.on_orchestrator_event(*event)
                }
                Inbox::Orchestrator(_) => {}
                Inbox::Auth(msg) => self.apply_auth(msg),
                Inbox::TokenRefresh(msg) => self.apply_token_refresh(msg),
                Inbox::StreamAuthRequired => self.refresh_token_now(),
                Inbox::RenewToken(refused, answer) => self.renew_token(refused, answer),
                Inbox::Reauth(msg) => self.reauth_landed(msg),
                Inbox::InviteAccepted { user_id, username } => self.add_contact(user_id, username),
                Inbox::Recovery(state) => self.emit(ClientEvent::Recovery(state)),
                Inbox::Wipe => self.logout(),
                Inbox::MailboxGap(report) => self.mailbox_gap_reported(report),
                Inbox::SyncBlocks => self.sync_blocks(),
                Inbox::HistoryImported { summary, contacts } => {
                    self.history_imported(summary, contacts)
                }
            }
        }
    }

    fn handle(&mut self, command: ClientCommand) {
        match command {
            ClientCommand::RestoreFromDisk => self.restore_from_disk(),
            ClientCommand::Unlock(passphrase) => self.unlock(&passphrase),
            ClientCommand::Register { username } => self.register(username),
            ClientCommand::LinkDevice { token } => self.link_device(token),
            ClientCommand::LinkByQr => self.link_by_qr(),
            ClientCommand::CancelLink => self.cancel_link(),
            ClientCommand::OfferLink => self.offer_link(),
            ClientCommand::CancelLinkOffer => self.cancel_link_offer(),
            ClientCommand::ApproveJoin {
                device_id,
                fingerprint,
            } => self.approve_join(device_id, fingerprint),
            ClientCommand::SetPassphrase(passphrase) => self.set_passphrase(&passphrase),
            ClientCommand::SendText { contact_id, text } => self.send_text(contact_id, text, None),
            ClientCommand::SendFile {
                contact_id,
                name,
                bytes,
                caption,
            } => self.send_file(contact_id, name, bytes, caption),
            ClientCommand::SendVoice { contact_id, voice } => self.send_voice(contact_id, voice),
            ClientCommand::Reply {
                contact_id,
                text,
                to,
            } => self.reply(contact_id, text, to),
            ClientCommand::EditMessage { message_id, text } => self.edit_message(message_id, text),
            ClientCommand::React { message_id, emoji } => self.react(message_id, emoji),
            ClientCommand::DeleteMessage { message_id } => self.delete_message(message_id),
            ClientCommand::LoadHistory { peer_id, limit } => self.load_history(peer_id, limit),
            ClientCommand::LoadChatSummaries => self.load_chat_summaries(),
            ClientCommand::SetVisibleChat(peer) => self.set_visible_chat(peer),
            ClientCommand::FindInChat { peer_id, query } => self.find_in_chat(peer_id, query),
            ClientCommand::ReadTranscript {
                peer_id,
                target,
                request,
            } => self.read_transcript(peer_id, target, request),
            ClientCommand::LoadMedia { message_id, index } => self.load_media(message_id, index),
            ClientCommand::FindContact { query } => self.find_contact(&query),
            ClientCommand::AddContact { user_id, username } => self.add_contact(user_id, username),
            ClientCommand::DeleteContact { peer_id } => self.delete_contact(peer_id),
            ClientCommand::SafetyNumber { contact_id } => self.safety_number(contact_id),
            ClientCommand::ExportIdentityKey => self.export_identity_key(),
            ClientCommand::MintInvite => self.mint_invite(),
            ClientCommand::RevealRecoveryPhrase => self.reveal_recovery_phrase(),
            ClientCommand::ConfirmRecoveryCopy { answers } => self.confirm_recovery_copy(&answers),
            ClientCommand::EnterRecoveryPhrase(phrase) => self.enter_recovery_phrase(phrase),
            ClientCommand::LoadSettings => self.load_settings(),
            ClientCommand::ChangeUsername(name) => self.change_username(name),
            ClientCommand::SetDiscoverable(on) => self.set_discoverable(on),
            ClientCommand::SetDeliveryReceipts(on) => self.set_delivery_receipts(on),
            ClientCommand::RevokeDevices(device_id) => self.revoke_devices(device_id),
            ClientCommand::SetProfile {
                display_name,
                avatar,
            } => self.set_profile(display_name, avatar),
            ClientCommand::ShareProfile { contact_id, on } => self.share_profile(contact_id, on),
            ClientCommand::SetAlias { contact_id, alias } => self.set_alias(contact_id, alias),
            ClientCommand::RenameDevice(name) => self.rename_device(name),
            ClientCommand::Logout => self.sign_out(),
            ClientCommand::DeleteAccount { local_only } => self.delete_account(local_only),
            ClientCommand::ClearMediaCache => self.clear_media_cache(),
            ClientCommand::RevokeInvites(jtis) => self.revoke_invites(jtis),
            ClientCommand::ExportHistory { device_id, path } => {
                self.export_history(device_id, path)
            }
            ClientCommand::ImportHistory(path) => self.import_history(path),
            ClientCommand::OfferHistoryNearby { device_id } => self.offer_history_nearby(device_id),
            ClientCommand::CancelHistoryNearby => self.cancel_history_nearby(),
            ClientCommand::SetAppLock {
                current,
                code,
                remove,
                delay_secs,
            } => self.set_app_lock(current, code, remove, delay_secs),
            ClientCommand::SetLaunchPassphrase { current, new } => {
                self.set_launch_passphrase(current, new)
            }
            ClientCommand::UnlockApp(code) => self.unlock_app(code),
            ClientCommand::SetMediaPrefs(prefs) => self.set_media_prefs(prefs),
            ClientCommand::LoadStickers => self.load_stickers(),
            ClientCommand::LoadSticker(sticker) => self.load_sticker(sticker),
            ClientCommand::SendSticker {
                contact_id,
                pack_id,
                index,
            } => self.send_sticker(contact_id, pack_id, index),
            ClientCommand::LoadStickerCatalog => self.load_sticker_catalog(),
            ClientCommand::AddStickerPack(pack) => self.add_sticker_pack(pack),
            ClientCommand::RemoveStickerPack(pack) => self.remove_sticker_pack(pack),
            ClientCommand::SetVeilMode(mode) => self.set_veil_mode(mode),
            ClientCommand::ImportVeilLink(link) => self.import_veil_link(link),
            ClientCommand::LoadVeil => self.load_veil(),
            ClientCommand::IssueVeilVoucher => self.issue_veil_voucher(),
            ClientCommand::CloseMailboxGap => self.close_mailbox_gap(),
            ClientCommand::SetBlocked {
                contact_id,
                blocked,
            } => self.set_blocked(contact_id, blocked),
            ClientCommand::StartCall { contact_id } => self.start_call(contact_id),
            ClientCommand::AcceptCall => self.accept_call(),
            ClientCommand::DeclineCall => self.decline_call(),
            ClientCommand::EndCall => self.end_call(),
            ClientCommand::DismissCall => self.dismiss_call(),
            ClientCommand::LoadCallHistory => self.load_call_history(),
            ClientCommand::DeleteCall { id } => self.delete_call(id),
            ClientCommand::ClearCalls => self.clear_calls(),
        }
    }

    fn emit(&self, event: ClientEvent) {
        let _ = self.events.send(event);
    }

    fn account_info(&self) -> AccountInfo {
        AccountInfo {
            server_url: self.server_url.clone(),
            transport_label: transport_label(&self.transport),
            pq_active: self.pq_active,
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            has_session_key: self.unlocked_by_passphrase,
        }
    }
}

pub fn transport_label(t: &TransportConfig) -> &'static str {
    match t {
        TransportConfig::Direct => "direct",
        TransportConfig::Obfs4 { .. } => "obfs4",
        TransportConfig::Obfs4Tls { .. } => "obfs4+tls",
        TransportConfig::CdnFront { .. } => "cdn-front",
    }
}
