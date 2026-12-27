//! Actor-style task that owns the `Orchestrator` and dispatches `Action`s.
//!
//! # Pattern
//!
//! ```text
//! App / StreamWorker
//!   ──── IncomingEvent / command ──→ Task
//!                                      │  account → devices (peers), sealed inner opened here
//!                                      │  orchestrator.handle_event(event) → Vec<Action>
//!                                      │  dispatch each Action:
//!                                      │    storage ──→ SQLite
//!                                      │    gRPC    ──→ bundles, certificate (async)
//!                                      │    send    ──→ sealed sender worker (in order)
//!                                      │    timer   ──→ tokio::time (sub-task → self_tx)
//!                                      │    ui      ──→ internal_tx (BridgeEvent)
//!                                      └──────────────────────────────────────────
//! ```
//!
//! Two id spaces meet here. Screens and the server speak accounts; the core speaks devices. An
//! `OutgoingMessage` from the screens names an account and fans out to its devices; everything
//! the core says names a device and is mapped back through [`PeerDevices`] before it reaches the
//! screens.

use std::collections::{HashMap, HashSet, VecDeque};

use construct_core::orchestration::{
    OpenRefusal,
    actions::{Action, IncomingEvent},
    orchestrator::Orchestrator,
};
use prost::Message;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::bridge::BridgeEvent;
use crate::grpc::{GrpcClient, SenderCertificate};
use crate::local_store::LocalStore;
use crate::peers::PeerDevices;
use crate::proto::core::v1::{ContentType, Envelope, SealedInner, envelope::MessageIdType};
use crate::sealing::{self, Opened, SealedBody};
use crate::streaming::CursorTracker;

/// How long an account's device set is trusted before it is asked again.
const DEVICES_RECHECK: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Reuse only a successful directory read. Own-account reads may have no *other*
/// devices; remote empty sets retain the previous retry behavior. Completion stamps
/// for empty own sets are recorded only when active_devices explicitly names self alone.
fn reuse_device_directory(
    own_account: bool,
    has_devices: bool,
    missing_session: bool,
    checked: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> bool {
    (has_devices || own_account)
        && !missing_session
        && checked.is_some_and(|at| now.duration_since(at) < DEVICES_RECHECK)
}

/// How long a device being linked has to publish its keys before it is vouched for, and how
/// often the directory is asked (iOS `DeviceCertificateIssuer`).
const VOUCH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15 * 60);
const VOUCH_POLL: std::time::Duration = std::time::Duration::from_secs(5);

/// A certificate this close to its expiry is fetched again before it is used.
const CERTIFICATE_REFRESH_AHEAD_SECS: i64 = 5 * 60;

// ── Public handle ─────────────────────────────────────────────────────────────

/// Cheaply cloneable handle for sending events to the Orchestrator task.
#[derive(Clone)]
pub struct OrchestratorHandle {
    pub tx: mpsc::UnboundedSender<IncomingEvent>,
    cmd_tx: mpsc::UnboundedSender<OrchestratorCommand>,
}

/// One local linking operation. Drop invalidates again on success, failure, cancellation
/// or a lost response; while alive an old self-only snapshot cannot hide a new sibling.
#[must_use = "keep the guard alive until the linking operation ends"]
pub(crate) struct OwnDeviceChange {
    commands: mpsc::UnboundedSender<OrchestratorCommand>,
}

impl Drop for OwnDeviceChange {
    fn drop(&mut self) {
        let _ = self.commands.send(OrchestratorCommand::OwnDevicesChanged);
    }
}

impl OrchestratorHandle {
    /// Send an event to the orchestrator (fire-and-forget).
    pub fn send(&self, event: IncomingEvent) {
        let _ = self.tx.send(event);
    }

    pub(crate) async fn mint_invite(
        &self,
        user_id: String,
        server: String,
        address: Vec<u8>,
    ) -> Result<construct_core::invite::Invite, String> {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(OrchestratorCommand::MintInvite {
                user_id,
                server,
                address,
                reply,
            })
            .map_err(|_| "Client is unavailable".to_string())?;
        result
            .await
            .map_err(|_| "Client is unavailable".to_string())?
    }

    /// Drop session state for an account that the user removed locally.
    pub fn forget_contact(&self, contact_id: String) {
        let _ = self
            .cmd_tx
            .send(OrchestratorCommand::ForgetContact { contact_id });
    }

    /// The person blocked `contact_id` here: the key they hold of ours is retired.
    pub(crate) fn blocked(&self, contact_id: String) {
        let _ = self
            .cmd_tx
            .send(OrchestratorCommand::Blocked { contact_id });
    }

    /// Begin a 1:1 audio call to `contact_id`.
    pub fn start_call(&self, contact_id: String) {
        let _ = self.cmd_tx.send(OrchestratorCommand::StartCall {
            peer: contact_id,
            call_type: crate::proto::signaling::v1::CallType::Audio,
        });
    }

    /// The person answered the ringing incoming call.
    pub fn accept_call(&self) {
        let _ = self.cmd_tx.send(OrchestratorCommand::AcceptCall);
    }

    /// The person declined the ringing incoming call.
    pub fn decline_call(&self) {
        let _ = self.cmd_tx.send(OrchestratorCommand::DeclineCall);
    }

    /// The person (or the app) ended the held call.
    pub fn end_call(&self) {
        let _ = self.cmd_tx.send(OrchestratorCommand::EndCall);
    }

    /// The person closed the ended call's outcome.
    pub fn dismiss_call(&self) {
        let _ = self.cmd_tx.send(OrchestratorCommand::DismissCall);
    }

    /// Mark an account as locally known, so its deliveries enter the core.
    pub fn remember_contact(&self, contact_id: String) {
        let _ = self
            .cmd_tx
            .send(OrchestratorCommand::RememberContact { contact_id });
    }

    /// A delivery from the message stream, with its cursor.
    pub(crate) fn stream_envelope(&self, envelope: Box<Envelope>, stream_cursor: Option<String>) {
        let _ = self.cmd_tx.send(OrchestratorCommand::StreamEnvelope {
            envelope,
            stream_cursor,
        });
    }

    /// Cover the entire link attempt, including legacy links with no fingerprint and
    /// uncertain outcomes. This is RPC execution bookkeeping, not a new cache timeout.
    pub(crate) fn changing_own_devices(&self) -> OwnDeviceChange {
        let _ = self.cmd_tx.send(OrchestratorCommand::OwnDevicesChanging);
        OwnDeviceChange {
            commands: self.cmd_tx.clone(),
        }
    }

    /// Vouch for `device_id`, a device just linked to this account, once the directory serves
    /// the keys `evidence` names.
    pub(crate) fn vouch(&self, device_id: String, evidence: crate::device_certs::Evidence) {
        let _ = self.cmd_tx.send(OrchestratorCommand::Vouch {
            device_id,
            evidence,
        });
    }

    /// Send `content` to `peer` (see [`OrchestratorCommand::Send`]).
    pub(crate) fn send_content(
        &self,
        peer: String,
        message_id: String,
        content: crate::content::Content,
    ) {
        let payload = crate::content::encode(&content);
        let _ = self.cmd_tx.send(OrchestratorCommand::Send {
            peer,
            message_id,
            content,
            payload,
        });
    }

    /// Send a `MessageContent` made elsewhere — a file's — to `peer`. Not sent when it reads as
    /// no message.
    pub(crate) fn send_payload(&self, peer: String, message_id: String, payload: Vec<u8>) {
        let Some(content) = crate::content::parse(&payload) else {
            return tracing::warn!(%message_id, "not a message — not sent");
        };
        let _ = self.cmd_tx.send(OrchestratorCommand::Send {
            peer,
            message_id,
            content,
            payload,
        });
    }

    /// A sender of a history file for `peer`, keyed by this device.
    pub(crate) async fn history_file_sender(
        &self,
        user_id: [u8; 16],
        peer: construct_core::history::session::PeerKeys,
    ) -> Result<construct_core::history::session::Sender, String> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(OrchestratorCommand::History(HistoryJob::FileSender {
                user_id,
                peer,
                reply,
            }))
            .map_err(|_| "the session has stopped".to_string())?;
        answer
            .await
            .map_err(|_| "the session has stopped".to_string())?
            .map_err(|f| f.as_str().to_string())
    }

    /// A nearby history offer to `peer`, keyed by this device: its opening first, then the reply.
    pub(crate) async fn history_nearby_sender(
        &self,
        user_id: [u8; 16],
        peer: construct_core::history::session::PeerKeys,
    ) -> Result<construct_core::history::session::Sender, String> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(OrchestratorCommand::History(HistoryJob::NearbySender {
                user_id,
                peer,
                reply,
            }))
            .map_err(|_| "the session has stopped".to_string())?;
        answer
            .await
            .map_err(|_| "the session has stopped".to_string())?
            .map_err(|f| f.as_str().to_string())
    }

    /// Hand a waiting history receiver the sending device's keys.
    pub(crate) async fn history_accept(
        &self,
        receiver: Box<construct_core::history::session::Receiver>,
        known: construct_core::history::frames::KnownKeys,
        pin: construct_core::history::frames::Pin,
    ) -> Result<HistoryAccepted, String> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(OrchestratorCommand::History(HistoryJob::Accept {
                receiver,
                known,
                pin,
                reply,
            }))
            .map_err(|_| "the session has stopped".to_string())?;
        answer
            .await
            .map_err(|_| "the session has stopped".to_string())
    }

    /// Our profile to every device of `peer`.
    pub(crate) fn send_profile(&self, peer: String, payload: Vec<u8>) {
        let _ = self.cmd_tx.send(OrchestratorCommand::SendControl {
            peer,
            content_type: crate::knst::CONTENT_PROFILE,
            payload,
        });
    }

    /// Delegations of the server's hybrid keys, as `GetServerTrust` served them.
    pub(crate) fn server_delegations(&self, delegations: Vec<Vec<u8>>) {
        let _ = self
            .cmd_tx
            .send(OrchestratorCommand::ServerDelegations { delegations });
    }
}

/// A history receiver back from `accept`, and what it returned: a nearby reply to write, or for a
/// file nothing.
pub(crate) type HistoryAccepted = (
    Box<construct_core::history::session::Receiver>,
    Result<Option<Vec<u8>>, construct_core::history::HistoryFailure>,
);

#[derive(Debug, Clone)]
pub(crate) struct StreamMessageContext {
    /// The account the delivery came from: what `known_contacts` is checked against.
    pub contact_id: String,
    pub message_id: String,
    pub stream_cursor: Option<String>,
}

/// Work on a history transfer that needs this device's keys, which the orchestrator holds.
enum HistoryJob {
    /// A history file for another device of the account: the sender, keyed by this device.
    FileSender {
        user_id: [u8; 16],
        peer: construct_core::history::session::PeerKeys,
        reply: tokio::sync::oneshot::Sender<
            Result<
                construct_core::history::session::Sender,
                construct_core::history::HistoryFailure,
            >,
        >,
    },
    /// A nearby offer to another device of the account, keyed by this device.
    NearbySender {
        user_id: [u8; 16],
        peer: construct_core::history::session::PeerKeys,
        reply: tokio::sync::oneshot::Sender<
            Result<
                construct_core::history::session::Sender,
                construct_core::history::HistoryFailure,
            >,
        >,
    },
    /// The keys a history receiver waits for: verified and agreed with this device's keys.
    Accept {
        receiver: Box<construct_core::history::session::Receiver>,
        known: construct_core::history::frames::KnownKeys,
        pin: construct_core::history::frames::Pin,
        reply: tokio::sync::oneshot::Sender<HistoryAccepted>,
    },
}

impl std::fmt::Debug for HistoryJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::FileSender { .. } => "HistoryJob::FileSender",
            Self::NearbySender { .. } => "HistoryJob::NearbySender",
            Self::Accept { .. } => "HistoryJob::Accept",
        })
    }
}

#[derive(Debug)]
enum OrchestratorCommand {
    MintInvite {
        user_id: String,
        server: String,
        address: Vec<u8>,
        reply: tokio::sync::oneshot::Sender<Result<construct_core::invite::Invite, String>>,
    },
    History(HistoryJob),
    ForgetContact {
        contact_id: String,
    },
    /// The person blocked them, here: a new intake key, as when a contact is removed.
    Blocked {
        contact_id: String,
    },
    RememberContact {
        contact_id: String,
    },
    StreamEnvelope {
        envelope: Box<Envelope>,
        stream_cursor: Option<String>,
    },
    ServerDelegations {
        delegations: Vec<Vec<u8>>,
    },
    /// The batch of Privacy Pass tokens on its way came back from the issuer, or did not
    /// (`Task::settle_tokens`).
    TokensIssued,
    /// Send `content` to `peer` under `message_id`: kept here as ours, copied to our other
    /// devices, then sent to each of the peer's.
    Send {
        peer: String,
        message_id: String,
        content: crate::content::Content,
        /// `content` as it goes on the wire.
        payload: Vec<u8>,
    },
    /// A control frame to every device of `peer` (a profile, content type 29).
    SendControl {
        peer: String,
        content_type: u8,
        payload: Vec<u8>,
    },
    /// An own-account link is in flight; never trust an old empty snapshot meanwhile.
    OwnDevicesChanging,
    /// One link attempt ended (including failure/cancellation); invalidate again.
    OwnDevicesChanged,
    /// Vouch for a device being linked to this account once the directory serves its keys.
    Vouch {
        device_id: String,
        evidence: crate::device_certs::Evidence,
    },
    /// The directory serves the keys of a device being vouched for.
    VouchKeys {
        device_id: String,
        evidence: crate::device_certs::Evidence,
        keys: crate::device_certs::SubjectKeys,
    },
    /// After a rotation to `generation`: our card to `account`, at its moment in the sweep.
    CardSweep {
        account: String,
        generation: u32,
    },
    /// What became of the sealed envelope of `local_id` to `device`; `vouched` when it presented
    /// the recipient's intake tag instead of a token.
    SealedSettled {
        device: String,
        local_id: String,
        vouched: bool,
        outcome: SealedOutcome,
    },
    /// Begin a 1:1 call to `peer` (audio for now).
    StartCall {
        peer: String,
        call_type: crate::proto::signaling::v1::CallType,
    },
    /// The person answered the ringing incoming call.
    AcceptCall,
    /// The person declined the ringing incoming call.
    DeclineCall,
    /// The person (or the app) ended the held call.
    EndCall,
    /// The person closed the ended call's outcome.
    DismissCall,
    /// The call machine's next deadline passed (an unanswered call).
    CallDeadline,
    /// Send one `WebRtcSignal` on its paths: E2EE to its device (or every device of its peer
    /// when it names none), and the Signal stream.
    SendCallSignal(crate::calls::SignalToSend),
    /// The Signal stream opened (best-effort); held so it stays alive.
    SignalStreamOpened(crate::grpc::SignalStream),
    /// A message from the Signal stream: wakeup, presence, busy/offline.
    SignalStreamMessage(crate::proto::signaling::v1::SignalResponse),
    /// A presence signal (hangup/busy) to send on the stream, to every device of `peer`.
    SignalStreamPresence {
        peer: String,
        signal: crate::proto::signaling::v1::WebRtcSignal,
    },
}

/// Whether a sealed envelope that failed with `e` goes again, paying: a payment refusal, once.
fn sent_again_paying(e: &crate::grpc::GrpcError, retried: bool) -> bool {
    !retried && crate::tokens::refusal_label(e).is_some()
}

/// A Privacy Pass batch on its way: what finalizes it, and where the issuer's answer lands.
struct TokensInFlight {
    batch: crate::tokens::Batch,
    answer: tokio::sync::watch::Receiver<
        Option<std::sync::Arc<Result<crate::tokens::Answer, crate::tokens::rule::Outcome>>>,
    >,
}

#[derive(Debug)]
enum SealedOutcome {
    /// Accepted; the server calls it `server_id`, and says of the tag it carried `intake_verdict`.
    Sent {
        server_id: String,
        intake_verdict: i32,
    },
    Failed,
    /// Refused on Privacy Pass grounds (`privacy_pass:<label>`): what it presented — the tag, the
    /// unit, the token — was not honoured. Sent again once, paying (`rule::payment`).
    PaymentRefused(Box<SealedInner>),
}

/// What became of a publish of our intake tags.
enum Published {
    /// Taken, and marked for the key still ours.
    Stored,
    /// Refused: the account is at `current`, above the key published.
    Stale {
        current: u32,
    },
    Failed,
}

/// One send, queued for the worker that sends them in order.
enum Outbound {
    /// To another account: sealed, on the connection without a token.
    Sealed {
        inner: Box<SealedInner>,
        local_id: String,
        device: String,
        vouched: bool,
        /// Sent again after a payment refusal: a second refusal is an ordinary failure.
        retried: bool,
    },
    /// A copy to one of our own devices: identified, on the authenticated connection.
    OwnCopy { envelope: Box<Envelope> },
}

// ── Startup ───────────────────────────────────────────────────────────────────

/// What the task needs about this device.
pub struct LocalIdentity {
    /// Our account: copies between our devices name it as both sender and recipient.
    pub user_id: String,
    /// This device: the core's id for us (`derive_device_id(identity_key)`).
    pub device_id: String,
    /// X25519 identity secret, to open a certificate box (`sealing::open_sealed_inner`).
    pub identity_secret: Vec<u8>,
    /// Ed25519 signing secret, to bind the hybrid identity when prekeys are published.
    pub signing_secret: Vec<u8>,
    /// A saved prekey blob was missing: the server's one-time prekeys are replaced.
    pub replace_prekeys: bool,
}

/// Spawn the orchestrator task and return a handle to it.
///
/// * `orchestrator` — fully constructed (keys loaded, sessions restored), local id = our device
/// * `storage` — open SQLite storage
/// * `internal_tx` — channel back to the client (BridgeEvent)
/// * `grpc` — the authenticated client (bundles, certificate)
/// * `anonymous` — a client that never holds a token, for sealed sends
/// * `cursor` — stream watermark, advanced after inbound persist
/// * `known_contacts` — accounts whose deliveries may enter the core
/// * `media` — where attachments fetched on arrival are kept
#[allow(clippy::too_many_arguments)]
pub fn spawn_orchestrator_task(
    orchestrator: Orchestrator,
    storage: LocalStore,
    internal_tx: mpsc::UnboundedSender<crate::client::ClientEvent>,
    grpc: GrpcClient,
    anonymous: GrpcClient,
    cursor: CursorTracker,
    known_contacts: Vec<String>,
    identity: LocalIdentity,
    media: crate::media::MediaCache,
) -> OrchestratorHandle {
    let (tx, rx) = mpsc::unbounded_channel::<IncomingEvent>();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<OrchestratorCommand>();
    let handle = OrchestratorHandle {
        tx: tx.clone(),
        cmd_tx: cmd_tx.clone(),
    };

    let avatars = anonymous.clone();
    let sealed_tx = spawn_sender(anonymous, grpc.clone(), cmd_tx.clone(), internal_tx.clone());
    let mut task = Task::new(
        orchestrator,
        storage,
        internal_tx,
        grpc,
        sealed_tx,
        cursor,
        known_contacts,
        identity,
        tx,
        cmd_tx,
    );
    task.anonymous = Some(avatars);
    task.media = Some(media);
    tokio::spawn(async move { task.run(rx, cmd_rx).await });

    handle
}

/// Sends one at a time, in the order queued: two copies to one device must reach the server in
/// the order their ratchet wrote them.
fn spawn_sender(
    anonymous: GrpcClient,
    authenticated: GrpcClient,
    cmd_tx: mpsc::UnboundedSender<OrchestratorCommand>,
    internal_tx: mpsc::UnboundedSender<crate::client::ClientEvent>,
) -> mpsc::UnboundedSender<Outbound> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Outbound>();
    tokio::spawn(async move {
        while let Some(outbound) = rx.recv().await {
            match outbound {
                Outbound::Sealed {
                    inner,
                    local_id,
                    device,
                    vouched,
                    retried,
                } => {
                    let outcome = match crate::grpc::send_sealed_message(&anonymous, &inner).await {
                        Ok(crate::grpc::SealedSent {
                            message_id: server_id,
                            intake_verdict,
                        }) => {
                            tracing::info!(%local_id, %server_id, vouched, intake_verdict, "sealed message sent");
                            SealedOutcome::Sent {
                                server_id,
                                intake_verdict,
                            }
                        }
                        Err(e) if sent_again_paying(&e, retried) => {
                            tracing::info!(%local_id, vouched, error = %e, "payment refused — paying and sending again once");
                            SealedOutcome::PaymentRefused(inner)
                        }
                        Err(e) => {
                            tracing::warn!(%local_id, error = %e, "sealed send failed");
                            let _ = internal_tx.send(crate::client::ClientEvent::Bridge(
                                BridgeEvent::Error(format!("[SEND_FAILED] {e}")),
                            ));
                            SealedOutcome::Failed
                        }
                    };
                    let _ = cmd_tx.send(OrchestratorCommand::SealedSettled {
                        device,
                        local_id,
                        vouched,
                        outcome,
                    });
                }
                // Best effort, as on iOS: a copy that does not arrive costs a bubble on the other
                // device, not the message.
                Outbound::OwnCopy { envelope } => {
                    let id = direct_envelope_message_id(&envelope).to_owned();
                    match crate::grpc::send_own_device_copy(&authenticated, *envelope).await {
                        Ok(()) => tracing::info!(%id, "own-device copy sent"),
                        Err(e) => tracing::warn!(%id, error = %e, "own-device copy not sent"),
                    }
                }
            }
        }
    });
    tx
}

// ── The task ──────────────────────────────────────────────────────────────────

struct Task {
    opened: construct_core::orchestration::opened::Opened,
    orchestrator: Orchestrator,
    storage: LocalStore,
    internal_tx: mpsc::UnboundedSender<crate::client::ClientEvent>,
    grpc: GrpcClient,
    sealed_tx: mpsc::UnboundedSender<Outbound>,
    cursor: CursorTracker,
    /// Stream entries this device could not keep: unresolved, so the server delivers them again.
    held_entries: HashSet<String>,
    identity: LocalIdentity,
    self_tx: mpsc::UnboundedSender<IncomingEvent>,
    /// Commands back to this task, from its own sub-tasks.
    self_cmd: mpsc::UnboundedSender<OrchestratorCommand>,
    timers: HashMap<String, AbortHandle>,
    known_contacts: HashSet<String>,
    peers: PeerDevices,
    certificate: Option<SenderCertificate>,
    /// Certificates of first messages waiting on a receiving session, by device: filed in
    /// `peers` once the session opens from them, and the address a DECRYPTION_ERROR goes back
    /// to if it does not.
    pending_certificates: HashMap<String, (String, Vec<u8>)>,
    /// When each account's device set was last asked of the server.
    devices_checked: HashMap<String, tokio::time::Instant>,
    own_device_changes: usize,
    /// The client that never holds a token: avatars a profile names are fetched on it.
    anonymous: Option<GrpcClient>,
    /// Where attachments fetched on arrival go.
    media: Option<crate::media::MediaCache>,
    /// Privacy Pass tokens, one spent with each sealed message (`tokens`).
    wallet: crate::tokens::Wallet,
    issuance: crate::tokens::rule::Issuance,
    /// The batch on its way, and where its answer lands. Set and cleared with the rule's own
    /// in-flight mark (`start_batch`, `settle_tokens`).
    tokens_in_flight: Option<TokensInFlight>,
    /// A cold fill is running: each batch that adds tokens is followed by the next.
    cold_fill: bool,
    spend_units: crate::tokens::SpendUnits,
    /// Contacts whose intake key the server did not accept this epoch.
    intake_suspended: crate::intake::Suspended,
    /// Our card on its way to a contact's device: (message id, device), marked as handed over
    /// when the server takes it.
    cards_in_flight: HashSet<(String, String)>,
    /// The 1:1 call, if one is held (stage A: signaling only, no media).
    calls: crate::calls::Manager,
    /// The one timer of the call machine, at its next deadline (`CallDeadline` when it fires).
    call_deadline: Option<tokio::task::JoinHandle<()>>,
    /// The auxiliary Signal stream, when it opened: wakeup and presence (never SDP).
    signal_stream: Option<crate::grpc::SignalStream>,
}

impl Task {
    #[allow(clippy::too_many_arguments)]
    fn new(
        mut orchestrator: Orchestrator,
        storage: LocalStore,
        internal_tx: mpsc::UnboundedSender<crate::client::ClientEvent>,
        grpc: GrpcClient,
        sealed_tx: mpsc::UnboundedSender<Outbound>,
        cursor: CursorTracker,
        known_contacts: Vec<String>,
        identity: LocalIdentity,
        self_tx: mpsc::UnboundedSender<IncomingEvent>,
        self_cmd: mpsc::UnboundedSender<OrchestratorCommand>,
    ) -> Self {
        orchestrator.set_trusted_server_keys(crate::trust::pinned_certificate_keys());
        let peers = PeerDevices::load(&storage);
        let wallet = crate::tokens::wallet_from_kept(
            &storage
                .secure_load(crate::tokens::WALLET_KEY)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
        Self {
            opened: storage.opened_messages(),
            orchestrator,
            storage,
            internal_tx,
            grpc,
            sealed_tx,
            cursor,
            held_entries: HashSet::new(),
            identity,
            self_tx,
            self_cmd,
            timers: HashMap::new(),
            known_contacts: known_contacts.into_iter().collect(),
            peers,
            certificate: None,
            pending_certificates: HashMap::new(),
            devices_checked: HashMap::new(),
            own_device_changes: 0,
            anonymous: None,
            media: None,
            wallet,
            issuance: crate::tokens::rule::Issuance::default(),
            tokens_in_flight: None,
            cold_fill: false,
            spend_units: crate::tokens::SpendUnits::default(),
            intake_suspended: crate::intake::Suspended::default(),
            cards_in_flight: HashSet::new(),
            calls: crate::calls::Manager::new(),
            call_deadline: None,
            signal_stream: None,
        }
    }

    /// An app trigger (launch, maintenance): a cold wallet fills toward the bank at once, a low one
    /// asks for one batch at the usual pace, a banked one nothing (`rule::Issuance::bootstrap`).
    fn bootstrap_tokens(&mut self) {
        let balance = self.wallet.balance();
        match self.issuance.bootstrap(balance, now_ms()) {
            crate::tokens::rule::Bootstrap::Skip => {}
            crate::tokens::rule::Bootstrap::ColdStart { batches } => {
                tracing::info!(
                    wallet = balance,
                    batches,
                    "cold token wallet: filling toward the bank"
                );
                self.cold_fill = true;
                self.start_batch(balance, true);
            }
            crate::tokens::rule::Bootstrap::Bank => self.top_up_tokens(),
        }
    }

    /// After a spend, or when a send needs a token: a batch when the rule's gate says so.
    fn top_up_tokens(&mut self) {
        let balance = self.wallet.balance();
        if self.issuance.gate(balance, now_ms()) == crate::tokens::rule::Gate::Start {
            self.start_batch(balance, false);
        }
    }

    /// Ask the issuer for a batch sized for `balance`; its answer lands in `tokens_in_flight` and
    /// [`OrchestratorCommand::TokensIssued`] says so.
    fn start_batch(&mut self, balance: u32, cold: bool) {
        if cold {
            self.issuance.cold_batch();
        } else {
            self.issuance.started();
        }
        let batch = crate::tokens::Batch::new(crate::tokens::rule::Issuance::batch_size(balance));
        let points = batch.blinded_points();
        let (answer_tx, answer) = tokio::sync::watch::channel(None);
        let grpc = self.grpc.clone();
        let back = self.self_cmd.clone();
        tokio::spawn(async move {
            let result = crate::tokens::issue(&grpc, &points).await;
            let _ = answer_tx.send(Some(std::sync::Arc::new(result)));
            let _ = back.send(OrchestratorCommand::TokensIssued);
        });
        self.tokens_in_flight = Some(TokensInFlight { batch, answer });
    }

    /// The batch on its way, once its answer is in: finalized into the wallet, the rule told how it
    /// ended, and a cold fill continued while batches add tokens. Whoever sees the answer first —
    /// `TokensIssued`, or a send waiting for tokens — settles it; the other finds nothing.
    fn settle_tokens(&mut self) {
        let Some(result) = self
            .tokens_in_flight
            .as_ref()
            .and_then(|f| f.answer.borrow().clone())
        else {
            return;
        };
        let Some(TokensInFlight { batch, .. }) = self.tokens_in_flight.take() else {
            return;
        };
        let before = self.wallet.balance();
        let outcome = match result.as_ref() {
            Ok(answer) => match self.wallet.deposit_batch(&batch, answer) {
                Ok(n) => {
                    self.save_wallet();
                    crate::tokens::rule::Outcome::Issued(n)
                }
                Err(refused) => {
                    tracing::warn!(reason = %refused.0, "token batch refused");
                    crate::tokens::rule::Outcome::Rejected
                }
            },
            Err(outcome) => *outcome,
        };
        self.issuance.ended(outcome, now_ms());
        let after = self.wallet.balance();
        match outcome {
            crate::tokens::rule::Outcome::Issued(n) => {
                tracing::info!(issued = n, wallet = after, "tokens issued")
            }
            other => tracing::warn!(outcome = ?other, wallet = after, "tokens not issued"),
        }
        if self.cold_fill {
            if matches!(outcome, crate::tokens::rule::Outcome::Issued(_))
                && crate::tokens::rule::cold_fill_continues(before, after)
            {
                self.start_batch(after, true);
            } else {
                self.cold_fill = false;
            }
        }
    }

    /// A send needs a token and the wallet is empty: start a batch if none is on its way, and wait
    /// for it up to `rule::TOKEN_WAIT_MS`. Never while the issuer is backing off.
    async fn wait_for_tokens(&mut self) {
        match self.issuance.gate(0, now_ms()) {
            crate::tokens::rule::Gate::Start => self.start_batch(0, false),
            crate::tokens::rule::Gate::WaitForInFlight => {}
            _ => return,
        }
        let Some(mut answer) = self.tokens_in_flight.as_ref().map(|f| f.answer.clone()) else {
            return;
        };
        let wait = std::time::Duration::from_millis(crate::tokens::rule::TOKEN_WAIT_MS as u64);
        let _ = tokio::time::timeout(wait, answer.wait_for(Option::is_some)).await;
        self.settle_tokens();
    }

    fn save_wallet(&self) {
        match self.wallet.to_kept() {
            Ok(bytes) => {
                if let Err(e) = self.storage.secure_save(crate::tokens::WALLET_KEY, &bytes) {
                    tracing::warn!(error = %e, "token wallet not kept");
                }
            }
            Err(e) => tracing::warn!(error = ?e, "token wallet not encoded"),
        }
    }

    /// The server's key tokens are sealed to, fetched with the certificate when not held.
    async fn token_key(&mut self) -> Option<Vec<u8>> {
        let held = self.certificate.as_ref().map(|c| c.token_key.clone());
        match held {
            Some(key) if !key.is_empty() => Some(key),
            Some(_) => None,
            None => {
                let _ = self.certificate().await;
                self.certificate
                    .as_ref()
                    .map(|c| c.token_key.clone())
                    .filter(|k| !k.is_empty())
            }
        }
    }

    /// Pay for `inner`, envelope of message `message_id` to `account` (`rule::payment`): nothing
    /// when it presents the recipient's tag (`vouched`) or another envelope of the message already
    /// paid; otherwise a token sealed to the server. Without one (an empty wallet after the wait, no
    /// server key) it goes as it is — the certificate seal still hides who sent it. A token whose
    /// seal fails stays in the wallet.
    async fn pay(
        &mut self,
        inner: &mut SealedInner,
        account: &str,
        message_id: &str,
        vouched: bool,
        after_refusal: bool,
    ) {
        let now = now_ms();
        let (spend_id, unit_paid) = self.spend_units.unit(account, message_id, now);
        match crate::tokens::rule::payment(vouched, unit_paid, after_refusal) {
            // The tag alone, as before units: the spend id goes with what pays.
            crate::tokens::rule::Payment::Credential => return,
            crate::tokens::rule::Payment::Covered => {
                inner.token_spend_id = spend_id.into();
                return;
            }
            crate::tokens::rule::Payment::Token => inner.token_spend_id = spend_id.into(),
        }
        let Some(key) = self.token_key().await else {
            tracing::info!(
                wallet = self.wallet.balance(),
                "sealed send without a token: no server key to seal it to"
            );
            self.top_up_tokens();
            return;
        };
        if self.wallet.balance() == 0 {
            self.wait_for_tokens().await;
        }
        match self.wallet.spend(&key) {
            Ok(Some(spent)) => {
                inner.token_nonce = spent.nonce.into();
                inner.token_bytes = spent.sealed_token.into();
                self.spend_units.paid(account, message_id, now);
                self.save_wallet();
                tracing::debug!(wallet = self.wallet.balance(), "sealed send with a token");
            }
            Ok(None) => tracing::info!("sealed send without a token: the wallet is empty"),
            Err(e) => tracing::warn!(error = %e, "token not sealed; kept in the wallet"),
        }
        self.top_up_tokens();
    }

    /// The files a message just placed brought, fetched now as the settings allow: the server's
    /// copy lasts a week from upload (decisions/media-fetch-on-arrival.md).
    fn fetch_on_arrival(&self, event: Option<&BridgeEvent>, payload: &[u8]) {
        if !matches!(
            event,
            Some(BridgeEvent::NewMessage { .. } | BridgeEvent::OwnMessage { .. })
        ) {
            return;
        }
        let (Some(cache), Some(anonymous)) = (self.media.clone(), self.anonymous.clone()) else {
            return;
        };
        let files = crate::content::media_files(payload);
        let prefs = self.storage.media_prefs();
        if files.is_empty() || prefs.auto_download == crate::media::AutoDownload::Never {
            return;
        }
        tokio::spawn(async move {
            crate::media::prefetch(&cache, &anonymous, files, prefs.auto_download).await;
            cache.evict(prefs.quota, prefs.keep_days);
        });
    }

    async fn run(
        &mut self,
        mut rx: mpsc::UnboundedReceiver<IncomingEvent>,
        mut cmd_rx: mpsc::UnboundedReceiver<OrchestratorCommand>,
    ) {
        // Before anything is sent: a peer can open a session only to prekeys the server holds.
        if let Err(e) = self.publish_prekeys().await {
            tracing::error!(error = %e, "prekey publish failed");
            self.ui_error(format!("[PREKEYS] {e}"));
        }
        // Tokens before the first message, not with it: a cold wallet fills at launch.
        self.bootstrap_tokens();
        // The auxiliary Signal stream: best-effort, kept for the life of the task. Wakeup and
        // presence ride it; SDP never does (call-signaling-e2ee-primary).
        {
            let grpc = self.grpc.clone();
            let back = self.self_cmd.clone();
            let back_for_messages = back.clone();
            tokio::spawn(async move {
                match crate::grpc::open_signal_stream(&grpc, move |response| {
                    let _ =
                        back_for_messages.send(OrchestratorCommand::SignalStreamMessage(response));
                })
                .await
                {
                    Ok(stream) => {
                        let _ = back.send(OrchestratorCommand::SignalStreamOpened(stream));
                    }
                    Err(e) => tracing::warn!(error = %e, "Signal stream could not open"),
                }
            });
        }
        // The first tick is now: rotation and top-up are checked at launch too.
        let mut maintenance = tokio::time::interval(crate::prekeys::MAINTENANCE_INTERVAL);
        maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick is now: the tag window is checked at launch, then hourly — a process
        // that runs for weeks keeps it full (the RPC goes once a day).
        let mut intake_recheck = tokio::time::interval(crate::intake::RECHECK);
        intake_recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = intake_recheck.tick() => self.publish_intake().await,
                _ = maintenance.tick() => {
                    // A wallet below the bank, or past an issuer back-off, asks again.
                    self.bootstrap_tokens();
                    if let Err(e) = crate::prekeys::maintain(
                        &mut self.orchestrator,
                        &self.storage,
                        &self.grpc,
                        &self.identity.device_id,
                    )
                    .await
                    {
                        tracing::warn!(error = %e, "prekey maintenance failed");
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    self.handle_command(cmd).await;
                }
                maybe_event = rx.recv() => {
                    let Some(event) = maybe_event else { break };
                    // Every connection of the stream: our tag window, if today's is not out.
                    if matches!(event, IncomingEvent::NetworkReconnected) {
                        self.publish_intake().await;
                    }
                    for event in self.prepare_outgoing(event).await {
                        self.process(event).await;
                    }
                }
            }
        }
    }

    async fn publish_prekeys(&mut self) -> Result<(), String> {
        let Some(publish) = crate::prekeys::prepare_publish(
            &mut self.orchestrator,
            &self.storage,
            &self.identity.device_id,
            &self.identity.signing_secret,
            self.identity.replace_prekeys,
        )?
        else {
            return Ok(());
        };
        let (upload, kyber_spk_id, rotating) = publish.into_parts();
        let result =
            crate::grpc::upload_prekeys_full(&self.grpc, &self.identity.device_id, upload).await;
        crate::prekeys::finish_publish(
            &mut self.orchestrator,
            &self.storage,
            &self.identity.device_id,
            kyber_spk_id,
            rotating,
            result,
        )
    }

    /// Hand `event` to the core and carry out everything it answers, including the events those
    /// answers produce in turn (a receipt for a message just decrypted, a session just opened).
    async fn process(&mut self, event: IncomingEvent) {
        let mut queue = VecDeque::from([event]);
        while let Some(event) = queue.pop_front() {
            let id = match &event {
                IncomingEvent::MessageReceived { message_id, .. } => Some(message_id.clone()),
                _ => None,
            };
            let actions = match self.opened.handle_event(&mut self.orchestrator, event) {
                Ok(actions) => actions,
                Err(error) => {
                    if let Some(id) = id {
                        self.held_entries.insert(id);
                    }
                    self.storage_error(error).await;
                    return;
                }
            };
            let mut follow_ups = Vec::new();
            for action in actions {
                self.dispatch(action, &mut follow_ups).await;
            }
            queue.extend(follow_ups);
        }
    }

    // ── Commands ──────────────────────────────────────────────────────────────

    async fn handle_command(&mut self, command: OrchestratorCommand) {
        match command {
            OrchestratorCommand::MintInvite {
                user_id,
                server,
                address,
                reply,
            } => {
                let now = now_ms() / 1000;
                let result = self
                    .orchestrator
                    .mint_invite(
                        &user_id,
                        &server,
                        &address,
                        construct_core::invite::InviteUse::Qr { username: None },
                        now,
                    )
                    .map_err(|error| error.to_string());
                let _ = reply.send(result);
            }
            OrchestratorCommand::History(HistoryJob::FileSender {
                user_id,
                peer,
                reply,
            }) => {
                let _ = reply.send(construct_core::history::session::Sender::file(
                    &self.orchestrator,
                    user_id,
                    &peer,
                ));
            }
            OrchestratorCommand::History(HistoryJob::NearbySender {
                user_id,
                peer,
                reply,
            }) => {
                // The Flow B pin, when there was one, was the directory's keys being checked
                // against the code; the reply is checked against those keys.
                let _ = reply.send(construct_core::history::session::Sender::nearby(
                    &self.orchestrator,
                    user_id,
                    &peer,
                    false,
                    None,
                ));
            }
            OrchestratorCommand::History(HistoryJob::Accept {
                mut receiver,
                known,
                pin,
                reply,
            }) => {
                let result = receiver.accept(&self.orchestrator, &known, &pin);
                let _ = reply.send((receiver, result));
            }
            // The person removed them, here: their copy of our key is revoked by replacing it.
            OrchestratorCommand::ForgetContact { contact_id } => {
                self.forget_contact(&contact_id);
                self.rotate_intake(&contact_id).await;
            }
            // Their session stays, so unblocking resumes where it was and the ratchet moves on
            // while they write; only the key that let them reach us is replaced.
            OrchestratorCommand::Blocked { contact_id } => self.rotate_intake(&contact_id).await,
            OrchestratorCommand::CardSweep {
                account,
                generation,
            } => self.card_sweep(&account, generation).await,
            OrchestratorCommand::RememberContact { contact_id } => {
                tracing::debug!(%contact_id, "remembered contact for stream routing");
                self.known_contacts.insert(contact_id);
            }
            OrchestratorCommand::StreamEnvelope {
                envelope,
                stream_cursor,
            } => self.handle_envelope(&envelope, stream_cursor).await,
            OrchestratorCommand::ServerDelegations { delegations } => {
                let offered = delegations.len();
                let admitted = self.orchestrator.admit_server_delegations(delegations);
                tracing::info!(
                    offered,
                    admitted,
                    "server key delegations handed to the core"
                );
            }
            OrchestratorCommand::Send {
                peer,
                message_id,
                content,
                payload,
            } => self.send_content(peer, message_id, content, payload).await,
            OrchestratorCommand::SendControl {
                peer,
                content_type,
                payload,
            } => self.send_control(peer, content_type, payload).await,
            OrchestratorCommand::OwnDevicesChanging => {
                self.own_device_changes += 1;
                self.devices_checked.remove(&self.identity.user_id);
            }
            OrchestratorCommand::OwnDevicesChanged => {
                self.own_device_changes = self
                    .own_device_changes
                    .checked_sub(1)
                    .expect("own-device changes are paired by the operation guard");
                self.devices_checked.remove(&self.identity.user_id);
            }
            OrchestratorCommand::Vouch {
                device_id,
                evidence,
            } => {
                self.devices_checked.remove(&self.identity.user_id);
                self.await_subject_keys(device_id, evidence);
            }
            OrchestratorCommand::VouchKeys {
                device_id,
                evidence,
                keys,
            } => {
                self.devices_checked.remove(&self.identity.user_id);
                self.vouch(device_id, &evidence, &keys);
            }
            OrchestratorCommand::TokensIssued => self.settle_tokens(),
            OrchestratorCommand::SealedSettled {
                device,
                local_id,
                vouched,
                outcome,
            } => {
                self.sealed_settled(device, local_id, vouched, outcome)
                    .await
            }
            OrchestratorCommand::StartCall { peer, call_type } => {
                self.start_call(peer, call_type).await;
            }
            OrchestratorCommand::AcceptCall => {
                self.fetch_turn().await;
                let signals = self
                    .calls
                    .accept(&self.identity.device_id, &self.identity.user_id);
                self.send_call_signals(signals).await;
                self.emit_call_state();
            }
            OrchestratorCommand::DeclineCall => {
                let signals = self.calls.decline(&self.identity.device_id);
                self.send_call_signals(signals).await;
                self.emit_call_state();
            }
            OrchestratorCommand::EndCall => {
                let signals = self.calls.end(&self.identity.device_id);
                self.send_call_signals(signals).await;
                self.emit_call_state();
            }
            OrchestratorCommand::CallDeadline => {
                let signals = self.calls.tick(now_ms(), &self.identity.device_id);
                self.send_call_signals(signals).await;
                self.emit_call_state();
            }
            OrchestratorCommand::DismissCall => {
                self.calls.dismiss();
                self.emit_call_state();
            }
            OrchestratorCommand::SendCallSignal(to_send) => {
                self.send_call_signal(to_send).await;
            }
            OrchestratorCommand::SignalStreamOpened(stream) => {
                tracing::info!("Signal stream open");
                self.signal_stream = Some(stream);
            }
            OrchestratorCommand::SignalStreamMessage(response) => {
                self.handle_signal_response(response).await;
            }
            OrchestratorCommand::SignalStreamPresence { peer, signal } => {
                if let Some(stream) = &self.signal_stream
                    && let Err(e) = stream.send_routed(signal, peer).await
                {
                    tracing::warn!(error = %e, "Signal stream presence not sent");
                }
            }
        }
    }

    /// A message from the Signal stream: wakeup, presence, busy/offline. SDP never arrives here.
    async fn handle_signal_response(
        &mut self,
        response: crate::proto::signaling::v1::SignalResponse,
    ) {
        use crate::proto::signaling::v1::signal_response::Response as R;
        match response.response {
            Some(R::Signal(signal)) => {
                let sender_device = signal.sender_device_id.clone();
                let mut signals =
                    self.calls
                        .on_signal(&signal, &sender_device, &self.identity.device_id);
                // The server relayed this one, so it has heard: nothing goes back on the stream.
                for to_send in &mut signals {
                    to_send.route.stream = false;
                }
                signals.retain(|to_send| to_send.route.e2ee);
                self.send_call_signals(signals).await;
                self.emit_call_state();
            }
            Some(R::IncomingCall(notification)) => {
                // Wakeup only: the offer itself arrives E2EE and creates the call. The server
                // sent this so a ringing UI can appear before the offer lands.
                tracing::info!(
                    call_id = %notification.call_id,
                    caller = %notification.caller_id,
                    call_type = notification.call_type,
                    "incoming call notification"
                );
            }
            Some(R::Error(error)) => {
                tracing::warn!(code = error.code, message = %error.message, "Signal stream error");
            }
            Some(R::Pong(_)) => {}
            None => {}
        }
    }

    /// TURN credentials for the active call, best-effort: media (stage B) needs them for
    /// relay-only ICE, and the server may refuse a late ask. The result is logged until then.
    async fn fetch_turn(&self) {
        let Some(call_id) = self.calls.active().map(|c| c.call_id.clone()) else {
            return;
        };
        match crate::grpc::get_turn_credentials(&self.grpc, &call_id).await {
            Ok(creds) => {
                tracing::debug!(urls = ?creds.urls, expires_at = creds.expires_at, "TURN credentials fetched")
            }
            Err(e) => tracing::warn!(error = %e, "GetTurnCredentials failed"),
        }
    }

    /// Begin an outgoing call: build the offer, register it with the server (best-effort — the
    /// offer still goes E2EE), and send the offer to every device of `peer` with a session.
    async fn start_call(&mut self, peer: String, call_type: crate::proto::signaling::v1::CallType) {
        if self.calls.is_busy() {
            self.ui_error("[BUSY] a call is already in progress".to_string());
            return;
        }
        let call_id = uuid::Uuid::new_v4().to_string();
        let Some(offer) = self.calls.begin_outgoing(
            call_id.clone(),
            peer.clone(),
            call_type,
            &self.identity.device_id,
            &self.identity.user_id,
        ) else {
            self.ui_error("[BUSY] a call is already in progress".to_string());
            return;
        };
        // Wake the callee if the server can; the offer itself never goes through this RPC.
        // caller_name is empty, as iOS sends it: the callee names the caller by their contacts.
        if let Err(e) = crate::grpc::initiate_call(&self.grpc, &call_id, &peer, call_type, "").await
        {
            tracing::warn!(error = %e, "InitiateCall failed — the call proceeds on the E2EE path");
        }
        self.send_call_signal(offer).await;
        self.fetch_turn().await;
        self.emit_call_state();
    }

    /// Send one `WebRtcSignal` E2EE through the core: framed, then encrypted on each device's
    /// ratchet. `to_device` names one device; `None` fans out to every device with a session.
    async fn send_call_signal(&mut self, to_send: crate::calls::SignalToSend) {
        if to_send.route.e2ee {
            self.send_call_signal_e2ee(to_send.peer.clone(), &to_send.signal, to_send.to_device)
                .await;
        }
        if to_send.route.stream {
            self.presence_on_stream(to_send.peer, to_send.signal);
        }
    }

    /// The E2EE half of [`Self::send_call_signal`]: framed, then encrypted on each device's ratchet.
    async fn send_call_signal_e2ee(
        &mut self,
        peer: String,
        signal: &crate::proto::signaling::v1::WebRtcSignal,
        to_device: Option<String>,
    ) {
        let message_id = uuid::Uuid::new_v4().to_string();
        let framed = crate::knst::frame_whole(
            &signal.encode_to_vec(),
            crate::knst::CONTENT_CALL_SIGNAL,
            &message_id,
        );
        let fan_out = to_device.is_none();
        let devices: Vec<String> = match to_device {
            Some(device) => vec![device],
            None => match self.recipient_devices(&peer).await {
                Ok((devices, _)) if !devices.is_empty() => devices,
                Ok((_, refused)) => {
                    self.ui_error(post_quantum_refusal_notice(&peer, &refused).unwrap_or_else(
                        || format!("[NO_CALL_DEVICES] {peer} has no device to call"),
                    ));
                    return;
                }
                Err(e) => {
                    self.ui_error(format!("[CALL_SEND_FAILED] {e}"));
                    return;
                }
            },
        };
        if fan_out {
            self.calls.note_offered(&devices);
        }
        for device in devices {
            let event = IncomingEvent::OutgoingCallSignal {
                contact_id: device,
                message_id: message_id.clone(),
                proto_bytes: framed.clone(),
            };
            // Through the event channel, not `process` here: sending a signal can decrypt one
            // (a ringing answer) and dispatch would recurse into this method.
            let _ = self.self_tx.send(event);
        }
    }

    /// A presence signal on the Signal stream, to every device of `peer`. The E2EE send is the
    /// primary path; this is the auxiliary one (`call-signaling-e2ee-primary`).
    fn presence_on_stream(&self, peer: String, signal: crate::proto::signaling::v1::WebRtcSignal) {
        let _ = self
            .self_cmd
            .send(OrchestratorCommand::SignalStreamPresence { peer, signal });
    }

    /// Send each signal E2EE to its device. A hangup that goes to several devices (ours, before
    /// anyone answered) reaches the stream once: the stream names the call, not a device.
    async fn send_call_signals(&mut self, signals: Vec<crate::calls::SignalToSend>) {
        let mut presence = None;
        for to_send in signals {
            if presence.is_none() && to_send.route.stream {
                presence = Some((to_send.peer.clone(), to_send.signal.clone()));
            }
            if to_send.route.e2ee {
                self.send_call_signal_e2ee(to_send.peer, &to_send.signal, to_send.to_device)
                    .await;
            }
        }
        if let Some((peer, signal)) = presence {
            self.presence_on_stream(peer, signal);
        }
    }

    /// A call signal decrypted by the core: parse the `WebRtcSignal` and route it into the call.
    /// Synchronous, and answers enqueue as commands: `dispatch` runs inside `process`, which a
    /// signal send can re-enter (`refresh_devices` → `open_session` → `process`), so awaiting a
    /// send here would recurse.
    fn call_signal_decrypted(&mut self, contact_id: String, proto_bytes: Vec<u8>) {
        let signal = match crate::proto::signaling::v1::WebRtcSignal::decode(proto_bytes.as_slice())
        {
            Ok(signal) => signal,
            Err(e) => {
                tracing::warn!(error = %e, "call signal does not parse");
                return;
            }
        };
        let sender_device = contact_id;
        let account = self.account_of(&sender_device);
        use crate::proto::signaling::v1::web_rtc_signal::Signal as S;
        if let Some(S::Offer(offer)) = &signal.signal
            && self
                .calls
                .active()
                .is_none_or(|c| c.call_id != signal.call_id)
        {
            let call_type = crate::proto::signaling::v1::CallType::try_from(offer.call_type)
                .unwrap_or(crate::proto::signaling::v1::CallType::Audio);
            match self.calls.on_offer(
                signal.call_id.clone(),
                account.clone(),
                sender_device.clone(),
                call_type,
                &self.identity.user_id,
            ) {
                crate::calls::OfferDisposition::Ring => {}
                crate::calls::OfferDisposition::Busy => {
                    // A call is already held: answer busy.
                    self.enqueue_call_signal(crate::calls::refuse_busy(
                        account,
                        sender_device,
                        &signal.call_id,
                        &self.identity.device_id,
                    ));
                    return;
                }
                crate::calls::OfferDisposition::KeepOurs => {
                    tracing::info!("glare: keeping our outgoing call, ignoring their offer");
                    return;
                }
                crate::calls::OfferDisposition::HeldCall => return,
            }
            // Ring back on the E2EE path (stream presence is the follow-up step).
            self.enqueue_call_signal(crate::calls::ring_back(
                account,
                sender_device,
                &signal.call_id,
                &self.identity.device_id,
            ));
        } else {
            for to_send in self
                .calls
                .on_signal(&signal, &sender_device, &self.identity.device_id)
            {
                self.enqueue_call_signal(to_send);
            }
        }
        self.emit_call_state();
    }

    /// Hand a signal to send back into the command loop, off the dispatch stack.
    fn enqueue_call_signal(&self, to_send: crate::calls::SignalToSend) {
        let _ = self
            .self_cmd
            .send(OrchestratorCommand::SendCallSignal(to_send));
    }

    /// Push the call's current snapshot to the front end, or `None` when it ended. Every change
    /// to the call passes here, so the machine's timer is re-armed here too.
    fn emit_call_state(&mut self) {
        self.arm_call_deadline();
        self.record_call_history();
        let _ = self
            .internal_tx
            .send(crate::client::ClientEvent::Bridge(BridgeEvent::CallState {
                call: self.calls.state(),
            }));
    }

    /// One timer at the call machine's next deadline; it sends `CallDeadline` when it fires.
    fn arm_call_deadline(&mut self) {
        if let Some(previous) = self.call_deadline.take() {
            previous.abort();
        }
        let Some(at) = self.calls.next_deadline() else {
            return;
        };
        let wait = std::time::Duration::from_millis(u64::try_from(at - now_ms()).unwrap_or(0));
        let tx = self.self_cmd.clone();
        self.call_deadline = Some(tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            let _ = tx.send(OrchestratorCommand::CallDeadline);
        }));
    }

    /// Write the ended call's row once, as iOS `CallHistoryService.record` does. The name comes
    /// from our contacts; a call taken on another device writes nothing.
    fn record_call_history(&mut self) {
        let now = now_ms();
        let Some(record) = self.calls.take_history_record(now) else {
            return;
        };
        let peer_name = self
            .storage
            .get_contact_by_id(&record.peer_user_id)
            .ok()
            .flatten()
            .map(|c| c.display_name)
            .unwrap_or_default();
        let stored = construct_store::CallRecord {
            id: record.id,
            peer_user_id: record.peer_user_id,
            peer_name,
            direction: record.direction,
            status: record.status,
            started_at: Some(record.started_at_ms),
            ended_at: Some(now),
            duration_seconds: record.duration_seconds,
        };
        if let Err(e) = self.storage.upsert_call(&stored) {
            tracing::warn!(error = %e, "call history row not written");
        }
    }

    /// Wait, off the task, for the directory to serve the keys of `device_id`: a device being
    /// linked publishes its hybrid key and binding only with its first prekey upload, after the
    /// link. Pending work lives in memory; a client closed meanwhile leaves the device
    /// unvouched, and its peers see the alarm — the safe side.
    fn await_subject_keys(&self, device_id: String, evidence: crate::device_certs::Evidence) {
        let grpc = self.grpc.clone();
        let account = self.identity.user_id.clone();
        let commands = self.self_cmd.clone();
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + VOUCH_DEADLINE;
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(VOUCH_POLL).await;
                let listed = match crate::grpc::get_pre_key_bundles(
                    &grpc,
                    &account,
                    vec![device_id.clone()],
                    false,
                )
                .await
                {
                    Ok(listed) => listed,
                    Err(e) => {
                        tracing::debug!(device = %device_id, error = %e, "device keys unavailable");
                        continue;
                    }
                };
                let keys = listed
                    .bundles
                    .iter()
                    .find(|b| b.device_id == device_id)
                    .and_then(crate::device_certs::SubjectKeys::of);
                if let Some(keys) = keys {
                    let _ = commands.send(OrchestratorCommand::VouchKeys {
                        device_id,
                        evidence,
                        keys,
                    });
                    return;
                }
            }
            tracing::info!(device = %device_id, "keys not published in time: not vouched");
        });
    }

    /// Ask the core for a certificate over the keys the directory serves, and publish it. The
    /// core signs only the keys the link code named; other keys are the substitution the
    /// certificate exists to catch, reported and never retried.
    fn vouch(
        &self,
        device_id: String,
        evidence: &crate::device_certs::Evidence,
        keys: &crate::device_certs::SubjectKeys,
    ) {
        use construct_core::crypto::device_certificate::CertError;
        let certificate = match self
            .orchestrator
            .issue_device_certificate(&keys.view(), &evidence.view())
        {
            Ok(certificate) => certificate,
            Err(CertError::EvidenceMismatch) => {
                tracing::error!(device = %device_id, "directory keys differ from the link code: refused");
                return self.ui_error(format!(
                    "[DEVICE_CERT] The server's keys for device {} differ from its code: not vouched",
                    &device_id[..8.min(device_id.len())]
                ));
            }
            Err(e) => {
                return tracing::error!(device = %device_id, error = ?e, "certificate not issued");
            }
        };
        let grpc = self.grpc.clone();
        tokio::spawn(async move {
            for _ in 0..5 {
                match crate::grpc::publish_device_certificate(
                    &grpc,
                    &device_id,
                    certificate.clone(),
                )
                .await
                {
                    Ok(()) => return tracing::info!(device = %device_id, "device vouched for"),
                    Err(e) => {
                        tracing::warn!(device = %device_id, error = %e, "certificate not published")
                    }
                }
                tokio::time::sleep(VOUCH_POLL).await;
            }
        });
    }

    fn forget_contact(&mut self, contact_id: &str) {
        for device in self.peers.devices_of(contact_id) {
            self.orchestrator.forget_contact_state(&device);
            for key in [format!("session_{device}"), format!("archive_{device}")] {
                if let Err(e) = self.storage.secure_delete(&key) {
                    tracing::warn!(%key, error = %e, "forget_contact: failed to delete session key");
                }
            }
            self.peers.forget(&device);
        }
        self.known_contacts.remove(contact_id);
        self.save_orchestrator_state();
        tracing::info!(%contact_id, "forgot contact session material");
    }

    fn save_orchestrator_state(&self) {
        match self.orchestrator.export_orchestrator_state_cfe() {
            Ok(state) => {
                if let Err(e) = self
                    .storage
                    .secure_save_or_delete("construct.orchestrator_state", &state)
                {
                    tracing::warn!(error = %e, "failed to persist orchestrator state");
                }
            }
            Err(e) => tracing::warn!(error = %e, "failed to export orchestrator state"),
        }
    }

    // ── Receiving ─────────────────────────────────────────────────────────────

    /// Open a delivery and route it: who wrote it is read from the sealed inner — the pair its
    /// envelope matched, or the certificate it carries — never from the outer envelope.
    async fn handle_envelope(&mut self, envelope: &Envelope, stream_cursor: Option<String>) {
        let message_id = direct_envelope_message_id(envelope).to_owned();
        let Some(sealed) = envelope.sealed_sender.as_ref() else {
            // Only an account's own devices send unsealed: a copy of a message sent elsewhere.
            if envelope.content_type == ContentType::SenderSync as i32 {
                self.handle_own_copy(envelope).await;
            } else {
                tracing::warn!(%message_id, content_type = envelope.content_type, "unsealed delivery dropped");
            }
            self.resolve_entry(envelope, stream_cursor.as_deref());
            return;
        };
        let opened = sealing::open_sealed_inner(
            &self.orchestrator,
            &self.identity.device_id,
            &self.identity.identity_secret,
            &sealed.sealed_inner,
        );
        let facts = |account: &str| construct_core::orchestration::EnvelopeFacts {
            account_id: account.to_owned(),
            sent_at: envelope.timestamp,
            order_key: stream_cursor.clone().unwrap_or_default(),
            own_copy: false,
        };
        let routed = match opened {
            Ok(Opened::OtherDevice) => {
                tracing::debug!(%message_id, "delivery for another device of this account");
                None
            }
            Err(e) => {
                tracing::warn!(%message_id, "sealed delivery dropped: {e}");
                None
            }
            Ok(Opened::Envelope {
                device,
                session_id,
                body,
                decryption_error,
            }) => {
                let account = self.account_of(&device);
                Some(if decryption_error {
                    (
                        IncomingEvent::DecryptionErrorReceived {
                            contact_id: device.clone(),
                            payload: body,
                            opened: true,
                        },
                        account,
                        device,
                    )
                } else {
                    (
                        IncomingEvent::MessageReceived {
                            message_id: message_id.clone(),
                            from: device.clone(),
                            envelope: facts(&account),
                            data: body,
                            sender_certificate: None,
                            envelope_session: Some(session_id),
                        },
                        account,
                        device,
                    )
                })
            }
            Ok(Opened::Certified {
                certificate,
                wire_payload,
                content_type,
            }) => {
                let device = certificate.device_id.clone();
                let account = certificate.user_id.clone();
                self.pending_certificates.insert(
                    device.clone(),
                    (account.clone(), certificate.identity_key.clone()),
                );
                Some(if content_type == ContentType::DecryptionError as u8 {
                    (
                        IncomingEvent::DecryptionErrorReceived {
                            contact_id: device.clone(),
                            payload: wire_payload,
                            opened: false,
                        },
                        account,
                        device,
                    )
                } else {
                    (
                        IncomingEvent::MessageReceived {
                            message_id: message_id.clone(),
                            from: device.clone(),
                            envelope: facts(&account),
                            data: wire_payload,
                            sender_certificate: Some(certificate),
                            envelope_session: None,
                        },
                        account,
                        device,
                    )
                })
            }
        };
        let Some((event, account, device)) = routed else {
            self.resolve_entry(envelope, stream_cursor.as_deref());
            return;
        };
        // What the payload is — its number, whether it parses, whether it opens a state — is the
        // core's to read. A payload it cannot parse comes back `MalformedDropped`.
        tracing::info!(%message_id, %device, %account, "sealed delivery opened");
        self.handle_stream_message(
            event,
            StreamMessageContext {
                contact_id: account,
                message_id,
                stream_cursor,
            },
        )
        .await;
    }

    async fn handle_stream_message(&mut self, event: IncomingEvent, context: StreamMessageContext) {
        // A delivery from an account with no contact row is taken in: a device linked to an
        // account starts with no contacts at all. Its writer becomes a contact once a message
        // from it decrypts (`adopt_writer`).
        if !self.known_contacts.contains(&context.contact_id) {
            tracing::info!(
                contact_id = %context.contact_id,
                message_id = %context.message_id,
                "delivery from an account that is not a contact"
            );
        }

        // No message is dropped here for arriving before a session we opened ourselves: a peer
        // that wrote first while we opened to it is two sides opening at once, which the core
        // converges (sessions renew by sending), and a redelivery of one already read is the
        // core's `Duplicate` (todo/284).
        // Tracked by the relay on arrival. Resolved once this pass is done — handled, applied,
        // given up, refused — as iOS `routeIncomingMessage` does, unless it could not be kept
        // here (delivered again) or the core still holds a message of that device behind a
        // session (`OpenReceiving` waiting for a server key, our own open in flight): that one is
        // resolved when the core hands it out. Holding on any queued message of the device is
        // wider than needed; what it costs is a stall until the next connection, never a loss.
        let entry = if context.message_id.is_empty() {
            context.stream_cursor.clone()
        } else {
            Some(context.message_id.clone())
        };
        let device = match &event {
            IncomingEvent::MessageReceived { from, .. } => Some(from.clone()),
            _ => None,
        };
        self.process(event).await;
        let held = entry
            .as_ref()
            .is_some_and(|entry| self.held_entries.remove(entry));
        let queued = device.is_some_and(|d| self.orchestrator.pending_message_count(&d) > 0);
        if let Some(entry) = entry
            && !held
            && !queued
        {
            self.cursor.resolve(&entry);
        }
    }

    /// A delivery dropped before it reached the core: nothing to keep, its entry is resolved.
    fn resolve_entry(&self, envelope: &Envelope, stream_cursor: Option<&str>) {
        if let Some(entry) = crate::streaming::stream_entry_id(envelope, stream_cursor) {
            self.cursor.resolve(&entry);
        }
    }

    // ── Sending ───────────────────────────────────────────────────────────────

    /// An `OutgoingMessage` from the screens names an account: fan it out, one event per device
    /// of the account, each with a session ready. Every other event passes as it is.
    async fn prepare_outgoing(&mut self, event: IncomingEvent) -> Vec<IncomingEvent> {
        let IncomingEvent::OutgoingMessage {
            contact_id,
            message_id,
            plaintext,
            content_type,
        } = event
        else {
            return vec![event];
        };
        let devices = match self.recipient_devices(&contact_id).await {
            Ok((devices, _)) if !devices.is_empty() => devices,
            Ok((_, refused)) => {
                self.ui_error(
                    post_quantum_refusal_notice(&contact_id, &refused).unwrap_or_else(|| {
                        format!("[NO_DEVICES] {contact_id} has no device to send to")
                    }),
                );
                return Vec::new();
            }
            Err(e) => {
                tracing::error!(%contact_id, error = %e, "session init before send failed");
                self.ui_error(format!("[SESSION_INIT_FAILED] {e}"));
                return Vec::new();
            }
        };
        let plaintext = if crate::knst::is_frame(&plaintext) || plaintext.first() == Some(&0) {
            plaintext
        } else {
            // Text from the screens: kept in the transcript, copied to our other devices.
            let text = String::from_utf8_lossy(&plaintext).into_owned();
            self.keep_sent(&contact_id, &message_id, &text);
            let content = crate::content::encode(&crate::content::Content::Message {
                text: text.clone(),
                quote: None,
                attachment: None,
            });
            self.send_own_copies(&contact_id, &message_id, &content)
                .await;
            crate::knst::encode_text(&text, &message_id)
        };
        devices
            .into_iter()
            .map(|device| IncomingEvent::OutgoingMessage {
                contact_id: device,
                message_id: message_id.clone(),
                plaintext: plaintext.clone(),
                content_type,
            })
            .collect()
    }

    /// The devices of `account` a message goes to, each with a session (see `refresh_devices`),
    /// and the devices the core refused to open one with on the way.
    async fn recipient_devices(
        &mut self,
        account: &str,
    ) -> Result<(Vec<String>, Vec<(String, OpenRefusal)>), String> {
        let refused = self.refresh_devices(account).await?;
        let devices = self
            .peers
            .devices_of(account)
            .into_iter()
            .filter(|d| *d != self.identity.device_id && self.orchestrator.has_active_session(d))
            .collect();
        Ok((devices, refused))
    }

    /// Bring `account`'s device set up to date and give each device a session.
    ///
    /// The set is asked of the server when nothing is known, when a known device has no session,
    /// or every `DEVICES_RECHECK` — a device the account gained since (a desktop linked to the
    /// phone) is otherwise never written to. That ask spends no one-time prekeys; only devices
    /// that need a session are asked again for a bundle that does. Returns the devices the core
    /// refused to open a session with, each with its refusal.
    async fn refresh_devices(
        &mut self,
        account: &str,
    ) -> Result<Vec<(String, OpenRefusal)>, String> {
        let known = self.peers.devices_of(account);
        let missing = known.iter().any(|d| {
            *d != self.identity.device_id && !self.orchestrator.has_session_for_sending(d)
        });
        if !(account == self.identity.user_id && self.own_device_changes != 0)
            && reuse_device_directory(
                account == self.identity.user_id,
                !known.is_empty(),
                missing,
                self.devices_checked.get(account).copied(),
                tokio::time::Instant::now(),
            )
        {
            return Ok(Vec::new());
        }
        let listed = crate::grpc::get_pre_key_bundles(&self.grpc, account, Vec::new(), false)
            .await
            .map_err(|e| format!("GetPreKeyBundles: {e}"))?;
        // An empty active_devices means unknown on older servers, not "only self".
        // An active sibling without published/valid keys must keep prompting a read.
        let self_only = account == self.identity.user_id
            && listed.active_devices.as_slice() == [self.identity.device_id.as_str()];
        let listed_ids: Vec<String> = listed.bundles.iter().map(|b| b.device_id.clone()).collect();
        // Judged against the devices trusted before this answer is recorded below. Not our own
        // account, and not one seen for the first time (nothing to vouch from).
        if account != self.identity.user_id && !known.is_empty() {
            let alarm =
                crate::device_certs::vet(&self.orchestrator, account, &known, &listed.bundles);
            if !alarm.is_empty() {
                tracing::error!(%account, devices = ?alarm, "UNVOUCHED devices");
                let _ = self.internal_tx.send(crate::client::ClientEvent::Bridge(
                    BridgeEvent::UnvouchedDevices {
                        peer_id: account.to_string(),
                        device_ids: alarm,
                    },
                ));
            }
        }
        for bundle in &listed.bundles {
            if bundle.device_id != self.identity.device_id {
                self.peers.record(
                    &self.storage,
                    account,
                    &bundle.device_id,
                    &bundle.bundle.x3dh.identity_public,
                );
            }
        }
        let dropped =
            self.peers
                .reconcile(&self.storage, account, &listed.active_devices, &listed_ids);
        if !dropped.is_empty() {
            tracing::info!(%account, ?dropped, "devices no longer active");
        }
        let devices = self.peers.devices_of(account);
        if self_only || !devices.is_empty() {
            self.devices_checked
                .insert(account.to_string(), tokio::time::Instant::now());
        } else {
            self.devices_checked.remove(account);
        }
        let need: Vec<String> = devices
            .into_iter()
            .filter(|d| {
                *d != self.identity.device_id && !self.orchestrator.has_session_for_sending(d)
            })
            .collect();
        if need.is_empty() {
            return Ok(Vec::new());
        }
        let fetched = crate::grpc::get_pre_key_bundles(&self.grpc, account, need, true)
            .await
            .map_err(|e| format!("GetPreKeyBundles: {e}"))?;
        let mut refused = Vec::new();
        for bundle in fetched.bundles {
            let device = bundle.device_id.clone();
            if let Err(refusal) = self.open_session(bundle).await {
                tracing::warn!(%account, %device, error = %refusal, "device left out of the send");
                refused.push((device, refusal));
            }
        }
        Ok(refused)
    }

    /// Open an INITIATOR session with a fetched bundle's device.
    async fn open_session(
        &mut self,
        fetched: crate::grpc::FetchedPreKeyBundle,
    ) -> Result<(), OpenRefusal> {
        let device = fetched.device_id;
        self.orchestrator.reopen_session_with_bundle(
            &device,
            fetched.bundle.x3dh,
            fetched.bundle.kyber,
            false,
        )?;
        self.process(IncomingEvent::SessionInitCompleted {
            contact_id: device.clone(),
            session_data: vec![],
        })
        .await;
        if self.orchestrator.has_active_session(&device) {
            Ok(())
        } else {
            Err(OpenRefusal::Other("no session after init".into()))
        }
    }

    /// The account and X25519 identity key of `device`: filed, or named by a certificate that
    /// is waiting on a receiving session.
    fn address_of(&self, device: &str) -> Option<(String, Vec<u8>)> {
        if let (Some(account), Some(key)) = (
            self.peers.account_of(device),
            self.peers.identity_of(device),
        ) {
            return Some((account.to_string(), key.to_vec()));
        }
        self.pending_certificates.get(device).cloned()
    }

    /// The account `device` belongs to, or the device itself when it is not filed (logged: the
    /// screens will not find it).
    fn account_of(&self, device: &str) -> String {
        match self.address_of(device) {
            Some((account, _)) => account,
            None => {
                tracing::warn!(%device, "device belongs to no known account");
                device.to_string()
            }
        }
    }

    /// The sender certificate, fetched again when missing or close to expiry.
    async fn certificate(&mut self) -> Result<Vec<u8>, String> {
        let now = now_ms_u64() as i64 / 1000;
        if let Some(cert) = &self.certificate
            && cert.expires_at - CERTIFICATE_REFRESH_AHEAD_SECS > now
        {
            return Ok(cert.bytes.clone());
        }
        let cert = crate::grpc::get_sender_certificate(&self.grpc)
            .await
            .map_err(|e| format!("GetSenderCertificate: {e}"))?;
        let bytes = cert.bytes.clone();
        self.certificate = Some(cert);
        Ok(bytes)
    }

    /// Seal a wire payload the core wrote for `device` and queue it for the server.
    async fn send_sealed(
        &mut self,
        device: &str,
        payload: Vec<u8>,
        local_id: String,
        decryption_error: Option<bool>,
    ) -> Result<(), String> {
        let (account, identity_key) = self
            .address_of(device)
            .ok_or("the device belongs to no known account")?;
        let (body, content_type) = match decryption_error {
            // The core sealed it along the pair already.
            Some(true) => (
                SealedBody::SessionEnvelope(payload),
                ContentType::Unspecified,
            ),
            Some(false) => {
                let certificate = self.certificate().await?;
                (
                    sealing::certificate_box(&identity_key, &payload, &certificate)?,
                    ContentType::DecryptionError,
                )
            }
            None => {
                let body = match self.orchestrator.seal_envelope(device, &payload) {
                    Some(envelope) => SealedBody::SessionEnvelope(envelope),
                    None => {
                        let certificate = self.certificate().await?;
                        sealing::seal_with_certificate(
                            &self.orchestrator,
                            device,
                            &identity_key,
                            &payload,
                            &certificate,
                        )?
                    }
                };
                (body, ContentType::Unspecified)
            }
        };
        let mut inner = sealing::sealed_inner(&account, device, body, content_type);
        // An envelope the recipient vouched for owes nothing; every other one pays.
        let vouched = self.present_tag(&mut inner, &account).await;
        self.pay(&mut inner, &account, &local_id, vouched, false)
            .await;
        self.sealed_tx
            .send(Outbound::Sealed {
                inner: Box::new(inner),
                local_id,
                device: device.to_string(),
                vouched,
                retried: false,
            })
            .map_err(|_| "sealed sender worker stopped".to_string())
    }

    /// Attach `account`'s intake tag for today, sealed to the server, when we hold their key and
    /// the server has not refused it today. Whether it was attached; without it the envelope pays,
    /// as every envelope did before cards.
    async fn present_tag(&mut self, inner: &mut SealedInner, account: &str) -> bool {
        let epoch = crate::intake::epoch_now();
        if self.intake_suspended.is_suspended(account, epoch) {
            return false;
        }
        let Some(key) = crate::intake::Store(&self.storage).peer(account) else {
            return false;
        };
        let Some(server_key) = self.token_key().await else {
            return false;
        };
        match crate::intake::sealed_tag(&key, account, epoch, server_key) {
            Some(sealed) => {
                inner.intake_tag_sealed = sealed.into();
                true
            }
            None => {
                tracing::warn!("intake tag not derived or sealed — the envelope pays");
                false
            }
        }
    }

    /// The sender worker's word on one sealed envelope.
    async fn sealed_settled(
        &mut self,
        device: String,
        local_id: String,
        vouched: bool,
        outcome: SealedOutcome,
    ) {
        let card = self
            .cards_in_flight
            .remove(&(local_id.clone(), device.clone()));
        let account = self.address_of(&device).map(|(account, _)| account);
        match outcome {
            SealedOutcome::Sent {
                server_id,
                intake_verdict,
            } => {
                if let Err(e) = self.storage.record_server_message_id(&server_id, &local_id) {
                    tracing::warn!(%server_id, error = %e, "failed to record server message id");
                }
                if card {
                    crate::intake::Store(&self.storage).mark_sent(std::slice::from_ref(&device));
                }
                if vouched
                    && crate::intake::suspends(intake_verdict)
                    && let Some(account) = account
                {
                    tracing::info!(
                        "intake tag not accepted — paying tokens to this contact until the epoch rolls"
                    );
                    self.intake_suspended
                        .suspend(&account, crate::intake::epoch_now());
                }
            }
            SealedOutcome::Failed => {}
            // Once (`retried`): what it presented was not honoured, so it goes again paying — a
            // tag rests for the day, pacing and back-off are stale (`rule::Issuance::force`), and
            // the token is fresh. Never as an identified send.
            SealedOutcome::PaymentRefused(mut inner) => {
                let Some(account) = account else { return };
                if vouched {
                    self.intake_suspended
                        .suspend(&account, crate::intake::epoch_now());
                    inner.intake_tag_sealed = Default::default();
                }
                inner.token_nonce = Default::default();
                inner.token_bytes = Default::default();
                self.issuance.force();
                self.pay(&mut inner, &account, &local_id, false, true).await;
                if card {
                    self.cards_in_flight
                        .insert((local_id.clone(), device.clone()));
                }
                let _ = self.sealed_tx.send(Outbound::Sealed {
                    inner,
                    local_id,
                    device,
                    vouched: false,
                    retried: true,
                });
            }
        }
    }

    /// A delivery receipt (ct 14) for `message_id` back to the device that wrote it. Queued as
    /// a follow-up so it is written on the session the message just arrived on.
    /// None when the person turned receipts off: then no sender learns that this device got
    /// their message (iOS `DeliveryReceiptPreference`).
    fn delivery_receipt(&self, device: &str, message_id: &str) -> Option<IncomingEvent> {
        use crate::proto::signaling::v1::{
            DeliveryReceipt, DirectReceipt, ReceiptStatus, delivery_receipt::ReceiptType,
        };
        if !self.storage.sends_delivery_receipts() {
            return None;
        }
        let account = self.address_of(device)?.0;
        let receipt = DeliveryReceipt {
            receipt_type: Some(ReceiptType::Direct(DirectReceipt {
                message_ids: vec![message_id.to_string()],
                status: ReceiptStatus::Delivered as i32,
                timestamp: now_ms(),
                sender_device_id: self.identity.device_id.clone(),
                recipient_user_id: account,
            })),
        };
        let receipt_id = uuid::Uuid::new_v4().to_string();
        Some(IncomingEvent::OutgoingMessage {
            contact_id: device.to_string(),
            plaintext: crate::knst::frame_whole(
                &receipt.encode_to_vec(),
                crate::knst::CONTENT_DELIVERY_RECEIPT,
                &receipt_id,
            ),
            message_id: receipt_id,
            content_type: 0,
        })
    }

    /// A profile `account` shared: applied if newer and they are held, then shown; an avatar it
    /// names is fetched aside.
    fn profile_received(&mut self, account: &str, body: &[u8]) -> anyhow::Result<()> {
        let Some(profile) = crate::profile::SharedProfile::read(body) else {
            tracing::warn!("profile does not parse");
            return Ok(());
        };
        match self.storage.apply_profile(account, &profile, now_ms())? {
            Some(action) => {
                self.contact_updated(account);
                if matches!(action, crate::profile::AvatarAction::Download { .. }) {
                    self.fetch_avatar(account.to_string());
                }
            }
            None => tracing::info!("profile not newer, or from no one held — ignored"),
        }
        Ok(())
    }

    fn contact_updated(&self, account: &str) {
        contact_updated(&self.storage, &self.internal_tx, account);
    }

    fn fetch_avatar(&self, account: String) {
        let Some(anonymous) = self.anonymous.clone() else {
            return;
        };
        let storage = self.storage.clone();
        let events = self.internal_tx.clone();
        tokio::spawn(async move {
            if crate::profile::fetch_pending_avatar(&storage, &anonymous, &account).await {
                contact_updated(&storage, &events, &account);
            }
        });
    }

    /// A control frame (`content_type`) to every device of `peer`: not kept, not copied to our
    /// other devices.
    async fn send_control(&mut self, peer: String, content_type: u8, payload: Vec<u8>) {
        let message_id = uuid::Uuid::new_v4().to_string();
        let event = IncomingEvent::OutgoingMessage {
            contact_id: peer,
            plaintext: crate::knst::frame_whole(&payload, content_type, &message_id),
            message_id,
            content_type: 0,
        };
        for event in self.prepare_outgoing(event).await {
            self.process(event).await;
        }
    }

    /// A delivery receipt arrived: the ids it names are the server's for messages we sent.
    fn receipt_received(&self, body: &[u8]) -> anyhow::Result<()> {
        use crate::proto::signaling::v1::{DeliveryReceipt, delivery_receipt::ReceiptType};
        let receipt = match DeliveryReceipt::decode(body) {
            Ok(receipt) => receipt,
            Err(e) => {
                tracing::warn!(error = %e, "delivery receipt does not parse");
                return Ok(());
            }
        };
        let Some(ReceiptType::Direct(direct)) = receipt.receipt_type else {
            return Ok(());
        };
        for server_id in direct.message_ids {
            let local_id = match self.storage.local_message_id(&server_id)? {
                Some(local_id) => local_id,
                None => {
                    tracing::debug!(%server_id, "receipt for a message this device did not send");
                    continue;
                }
            };
            self.storage.mark_delivered(&local_id)?;
            let _ = self.internal_tx.send(crate::client::ClientEvent::Bridge(
                BridgeEvent::MessageDelivered {
                    message_id: local_id,
                },
            ));
        }
        Ok(())
    }

    /// Save `device`'s session and the envelope book beside it, after the core changed it
    /// outside the event loop (a sibling's copy, opened or written directly).
    fn persist_session(&self, device: &str) {
        match self.orchestrator.export_session_cfe(device) {
            Ok(bytes) => {
                if let Err(e) = self
                    .storage
                    .secure_save(&format!("session_{device}"), &bytes)
                {
                    tracing::error!(%device, error = %e, "session save failed");
                }
            }
            Err(e) => tracing::error!(%device, error = %e, "session export failed"),
        }
        self.save_orchestrator_state();
    }

    /// The writer of a message that decrypted becomes a contact, so its chat shows.
    fn adopt_writer(&mut self, account: &str) {
        if self.known_contacts.contains(account)
            || account == self.identity.user_id
            || uuid::Uuid::parse_str(account).is_err()
        {
            return;
        }
        let username = format!("{}…", &account[..8]);
        if let Err(e) = self
            .storage
            .upsert_contact(&crate::local_store::StoredContact {
                user_id: account.to_string(),
                display_name: username.clone(),
                identity_key_b64: String::new(),
                ..Default::default()
            })
        {
            tracing::warn!(%account, error = %e, "new contact not saved");
        }
        self.known_contacts.insert(account.to_string());
        let _ = self
            .internal_tx
            .send(crate::client::ClientEvent::ContactAdded {
                user_id: account.to_string(),
                username,
            });
    }

    /// A message we send, in the transcript from the moment it is handed over.
    fn keep_sent(&self, peer: &str, message_id: &str, text: &str) {
        if let Err(e) = self
            .storage
            .store_message(&crate::local_store::StoredMessage {
                id: message_id.to_string(),
                peer_id: peer.to_string(),
                text: text.to_string(),
                direction: "sent".into(),
                timestamp_ms: now_ms(),
                delivery_status: String::new(),
                ..Default::default()
            })
        {
            tracing::warn!(%message_id, error = %e, "sent message not kept");
        }
    }

    /// Our other devices, each with a session (see `refresh_devices`).
    async fn own_siblings(&mut self) -> Vec<String> {
        let me = self.identity.user_id.clone();
        if let Err(e) = self.refresh_devices(&me).await {
            tracing::warn!(error = %e, "own device set unavailable");
        }
        self.peers
            .devices_of(&me)
            .into_iter()
            .filter(|d| *d != self.identity.device_id && self.orchestrator.has_active_session(d))
            .collect()
    }

    /// A copy of a text we sent to `partner`, for each of our other devices (SENDER_SYNC).
    /// Send what the screens wrote. It is placed here first, as a copy from another of our
    /// devices would be — an edit only of our own message, a reaction by its clock — and not
    /// sent when that changes nothing (an edit of a message that is not ours).
    async fn send_content(
        &mut self,
        peer: String,
        message_id: String,
        content: crate::content::Content,
        payload: Vec<u8>,
    ) {
        // Text the screens learned of from `MessageQueued`; a file they learn of here, once kept.
        let is_message = matches!(
            content,
            crate::content::Content::Message {
                attachment: None,
                ..
            }
        );
        let placed = place_inbound(
            &self.storage,
            Sender::OwnDevice { partner: &peer },
            &message_id,
            content,
            &payload,
            now_ms(),
        );
        match placed {
            // The screens learned of a message from `MessageQueued`.
            Ok(Some(event)) if !is_message => {
                let _ = self
                    .internal_tx
                    .send(crate::client::ClientEvent::Bridge(event));
            }
            Ok(None) if !is_message => {
                return tracing::info!(%message_id, "changes nothing here — not sent");
            }
            Ok(_) => {}
            Err(()) => return self.ui_error(format!("[NOT_KEPT] {message_id}")),
        }
        self.send_own_copies(&peer, &message_id, &payload).await;
        let framed =
            crate::knst::frame_whole(&payload, crate::knst::CONTENT_E2EE_SIGNAL, &message_id);
        let event = IncomingEvent::OutgoingMessage {
            contact_id: peer,
            message_id,
            plaintext: framed,
            content_type: 0,
        };
        let account = match &event {
            IncomingEvent::OutgoingMessage { contact_id, .. } => contact_id.clone(),
            _ => unreachable!(),
        };
        for event in self.prepare_outgoing(event).await {
            self.process(event).await;
        }
        // We wrote to them: our card to their devices that lack it.
        for event in self.card_for(&account) {
            self.process(event).await;
        }
    }

    /// Copies of what we sent to `partner` (`content`, its `MessageContent`) for our other devices.
    async fn send_own_copies(&mut self, partner: &str, message_id: &str, content: &[u8]) {
        let siblings = self.own_siblings().await;
        if siblings.is_empty() {
            return;
        }
        let Some(plaintext) = crate::own_copy::copy(partner, message_id, content) else {
            return;
        };
        self.send_to_siblings(&siblings, message_id, &plaintext)
            .await;
    }

    /// `plaintext` (a whole KNST frame) to each of `siblings`, our devices with a session, as an
    /// own-device copy under `message_id`. The devices it was written for.
    async fn send_to_siblings(
        &mut self,
        siblings: &[String],
        message_id: &str,
        plaintext: &[u8],
    ) -> Vec<String> {
        let mut written = Vec::new();
        let certificate = match self.certificate().await {
            Ok(cert) => cert,
            Err(e) => {
                tracing::warn!(error = %e, "own-device copies not sent");
                return written;
            }
        };
        let Ok(certificate) =
            crate::proto::core::v1::SenderCertificate::decode(certificate.as_slice())
        else {
            tracing::warn!("own sender certificate does not parse");
            return written;
        };
        for device in siblings {
            let Some(identity_key) = self.peers.identity_of(device).map(<[u8]>::to_vec) else {
                continue;
            };
            let wire = match self.orchestrator.encrypt_bytes_for(device, plaintext) {
                Ok(wire) => wire,
                Err(e) => {
                    tracing::warn!(%device, error = %e, "own-device copy not written");
                    continue;
                }
            };
            self.persist_session(device);
            let tag = match construct_core::crypto::device_copy_tag::device_copy_tag(
                message_id,
                device,
                &self.identity.identity_secret,
                &identity_key,
            ) {
                Ok(tag) => tag,
                Err(e) => {
                    tracing::warn!(%device, error = %e, "own-device copy tag failed");
                    continue;
                }
            };
            let copy = crate::proto::core::v1::OwnDeviceCopy {
                sender_certificate: Some(certificate.clone()),
                wire_payload: wire.into(),
            };
            let envelope = own_copy_envelope(
                &self.identity.user_id,
                device,
                crate::own_copy::copy_id(message_id, &tag),
                copy.encode_to_vec(),
            );
            let _ = self.sealed_tx.send(Outbound::OwnCopy {
                envelope: Box::new(envelope),
            });
            written.push(device.clone());
        }
        written
    }

    // ── The account's intake key (`intake`) ───────────────────────────────────

    /// Publish the tags of our account's key for the week from today, once a day; then hand the
    /// key to our devices that do not have it. A publish that does not land costs our contacts
    /// tokens, not delivery: they pay, as before.
    async fn publish_intake(&mut self) {
        let epoch = crate::intake::epoch_now();
        // Asked without the network: the key this device holds names what is due.
        let store = crate::intake::Store(&self.storage);
        if let crate::intake::Held::Key(held) = store.own()
            && !crate::intake::should_publish(
                store.published().as_ref(),
                &crate::intake::marker(&held, &self.identity.user_id, epoch),
            )
        {
            return;
        }
        let Some(own) = self.own_intake_key().await else {
            return;
        };
        match self.publish_key(&own, epoch).await {
            Published::Stored => self.offer_own_intake_key(&own).await,
            Published::Stale { current } => tracing::info!(
                generation = own.generation,
                current,
                "intake publish refused: the account moved on, its key is due from our devices"
            ),
            Published::Failed => {}
        }
    }

    /// Publish the window of `own` from `epoch`; marked only when it lands and `own` is still our
    /// key — a failed publish is tried again at the next connection.
    async fn publish_key(
        &mut self,
        own: &construct_core::intake::IntakeKeyState,
        epoch: u64,
    ) -> Published {
        let tags = crate::intake::window(own, &self.identity.user_id, epoch);
        match crate::grpc::publish_intake_tags(&self.grpc, &tags, own.generation).await {
            Ok((_, current)) if current > own.generation => Published::Stale { current },
            Ok((accepted, _)) => {
                if !crate::intake::Store(&self.storage).mark_published(
                    own,
                    &self.identity.user_id,
                    epoch,
                ) {
                    tracing::info!("intake tags published for a key since replaced — not marked");
                    return Published::Failed;
                }
                tracing::info!(
                    accepted,
                    generation = own.generation,
                    epoch,
                    "intake tags published"
                );
                Published::Stored
            }
            Err(e) => {
                tracing::info!(error = %e, "intake tags not published");
                Published::Failed
            }
        }
    }

    /// A new key for the account, because the person removed `removed` here — rotation is
    /// revocation, there is no per-contact deny on the server. In order: adopt (forgetting who had
    /// the old key and that it was published), publish, our devices in one SENDER_SYNC, then each
    /// remaining contact at its own moment within the hour. The sweep only when the publish was
    /// stored: a card names only a key the server holds. A failed publish leaves the new key to
    /// the next ordinary one, and contacts to the lazy card after it.
    async fn rotate_intake(&mut self, removed: &str) {
        let server = match crate::grpc::get_intake_state(&self.grpc).await {
            Ok((generation, _)) => Some(generation),
            Err(e) => {
                tracing::info!(error = %e, "intake state unavailable — rotating above our own");
                None
            }
        };
        let Some(mut key) = self.rotated_key(server) else {
            return;
        };
        let epoch = crate::intake::epoch_now();
        let mut published = self.publish_key(&key, epoch).await;
        // A sibling rotated in the same minute: once above it — an address, not a retry budget.
        if let Published::Stale { current } = published {
            // Once, and only above what was minted (the core's rule).
            let Some(again) = construct_core::rule_state::sending::intake::re_mint_above(
                key.generation,
                current,
                false,
            )
            .and_then(|above| self.adopt_minted(above)) else {
                return;
            };
            key = again;
            published = self.publish_key(&key, epoch).await;
        }
        if !matches!(published, Published::Stored) {
            return tracing::info!(
                generation = key.generation,
                "rotated intake key not published yet — contacts get it lazily after it is"
            );
        }
        self.offer_own_intake_key(&key).await;
        let schedule = self.card_schedule(removed);
        tracing::info!(
            generation = key.generation,
            contacts = schedule.len(),
            "intake key rotated — cards spread over the hour"
        );
        for (account, delay_ms) in schedule {
            let delay = std::time::Duration::from_millis(delay_ms);
            let back = self.self_cmd.clone();
            let generation = key.generation;
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = back.send(OrchestratorCommand::CardSweep {
                    account,
                    generation,
                });
            });
        }
    }

    /// Who is scheduled a card after a rotation, and when: every contact but the one dropped, the
    /// blocked and ourselves, each at its own moment within the hour (the core's schedule, drawn
    /// from 32 random bytes). Blocking is asked again at each send (`may_get_our_card`); this is
    /// only who is scheduled.
    fn card_schedule(&self, removed: &str) -> Vec<(String, u64)> {
        let contacts: Vec<String> = self.known_contacts.iter().cloned().collect();
        let blocked: Vec<String> = contacts
            .iter()
            .filter(|a| self.storage.is_blocked(a))
            .cloned()
            .collect();
        let seed: [u8; 32] = rand::random();
        construct_core::rule_state::sending::intake::card_schedule(
            &contacts,
            removed,
            &blocked,
            &self.identity.user_id,
            &seed,
        )
    }

    /// Whether `account` is given our card: not us, and not someone the person blocked — a card
    /// is a key of ours, and a block retires the one they hold.
    fn may_get_our_card(&self, account: &str) -> bool {
        account != self.identity.user_id && !self.storage.is_blocked(account)
    }

    /// The rotation's new key, above ours and the server's `server` (None: not asked), made ours.
    fn rotated_key(
        &mut self,
        server: Option<u32>,
    ) -> Option<construct_core::intake::IntakeKeyState> {
        let held = match crate::intake::Store(&self.storage).own() {
            crate::intake::Held::Key(key) => Some(key),
            crate::intake::Held::Absent => None,
            // Never made over a key we cannot see.
            crate::intake::Held::Unreadable => {
                tracing::warn!("intake key unreadable — not rotated");
                return None;
            }
        };
        self.adopt_minted(crate::intake::rotation_floor(held.as_ref(), server))
    }

    /// A new key above `above`, made ours.
    fn adopt_minted(&mut self, above: u32) -> Option<construct_core::intake::IntakeKeyState> {
        let key = match construct_core::intake::intake_mint(above) {
            Ok(key) => key,
            Err(e) => {
                tracing::error!(error = ?e, "intake key not made");
                return None;
            }
        };
        crate::intake::Store(&self.storage).adopt(&key).then(|| {
            tracing::info!(generation = key.generation, "intake key rotated");
            key
        })
    }

    /// A contact's moment in a rotation's sweep. Nothing when a later rotation replaced the key
    /// (its own sweep covers them) or they are no longer a contact; `card_for` skips devices that
    /// already got it with a message meanwhile.
    async fn card_sweep(&mut self, account: &str, generation: u32) {
        let current = matches!(
            crate::intake::Store(&self.storage).own(),
            crate::intake::Held::Key(key) if key.generation == generation
        );
        if !current || !self.known_contacts.contains(account) {
            return;
        }
        for event in self.card_for(account) {
            self.process(event).await;
        }
    }

    /// Our account's key, settled with the server when this device holds none of a generation:
    /// promoted, made, or none while it is due from one of our devices.
    async fn own_intake_key(&mut self) -> Option<construct_core::intake::IntakeKeyState> {
        use crate::intake::{Held, Next};
        let store = crate::intake::Store(&self.storage);
        let held = match store.own() {
            // It may be there: nothing is made over a key we cannot see.
            Held::Unreadable => return None,
            Held::Key(key) if key.generation > 0 => return Some(key),
            Held::Key(key) => Some(key),
            Held::Absent => None,
        };
        let (generation, live) = match crate::grpc::get_intake_state(&self.grpc).await {
            Ok(state) => state,
            Err(e) => {
                tracing::info!(error = %e, "intake state unavailable — asked at the next publish");
                return None;
            }
        };
        let store = crate::intake::Store(&self.storage);
        match crate::intake::next(held.as_ref(), generation, live) {
            Next::Use(key) => Some(key),
            Next::Promote(key) => {
                tracing::info!("intake key: this device's key becomes generation 1");
                store.adopt(&key).then_some(key)
            }
            Next::Mint { above } => {
                let key = construct_core::intake::intake_mint(above).ok()?;
                tracing::info!(generation = key.generation, "intake key made");
                store.adopt(&key).then_some(key)
            }
            Next::Wait => {
                tracing::info!(
                    generation,
                    "intake key of the account is due from our own devices — not publishing"
                );
                None
            }
        }
    }

    /// Our key, as a contact card in SENDER_SYNC, to our devices not handed it since it changed.
    async fn offer_own_intake_key(&mut self, own: &construct_core::intake::IntakeKeyState) {
        let store = crate::intake::Store(&self.storage);
        let sent = store.sent_to();
        let owed: Vec<String> = self
            .own_siblings()
            .await
            .into_iter()
            .filter(|d| !sent.contains(d))
            .collect();
        if owed.is_empty() {
            return;
        }
        let id = uuid::Uuid::new_v4().to_string();
        let frame = crate::knst::frame_whole(
            &crate::intake::own_card(own),
            crate::knst::CONTENT_CONTACT_CARD,
            &id,
        );
        let written = self.send_to_siblings(&owed, &id, &frame).await;
        if !written.is_empty() {
            crate::intake::Store(&self.storage).mark_sent(&written);
            tracing::info!(
                devices = written.len(),
                generation = own.generation,
                "intake key handed to our devices"
            );
        }
    }

    /// Our card for each device of `account` we hold a session with and have not handed our
    /// current key, once (iOS `sendContactCard`): when we first hear from it and when we first
    /// write to it. Never swept across the contact list — each card is a sealed envelope, for
    /// contacts the person may never write to again. Nothing while our key is not settled and
    /// published.
    fn card_for(&mut self, account: &str) -> Vec<IncomingEvent> {
        // Asked at each send, not when it was scheduled: a rotation's cards are spread over an
        // hour, and someone blocked within it gets nothing.
        if !self.may_get_our_card(account) {
            return Vec::new();
        }
        let store = crate::intake::Store(&self.storage);
        // A card names only a key the server holds: one before its publish lands would be refused
        // (NOT_ACCEPTED) and rested for the day. It goes with the first message after.
        let Some(own) = store.card_key(&self.identity.user_id, crate::intake::epoch_now()) else {
            return Vec::new();
        };
        let sent = store.sent_to();
        let owed: Vec<String> = self
            .peers
            .devices_of(account)
            .into_iter()
            .filter(|d| {
                *d != self.identity.device_id
                    && self.orchestrator.has_active_session(d)
                    && !sent.contains(d)
                    && !self.cards_in_flight.iter().any(|(_, sent_to)| sent_to == d)
            })
            .collect();
        if owed.is_empty() {
            return Vec::new();
        }
        let id = uuid::Uuid::new_v4().to_string();
        let frame = crate::knst::frame_whole(
            &crate::intake::own_card(&own),
            crate::knst::CONTENT_CONTACT_CARD,
            &id,
        );
        tracing::info!(
            devices = owed.len(),
            generation = own.generation,
            "our card to a contact"
        );
        owed.into_iter()
            .map(|device| {
                self.cards_in_flight.insert((id.clone(), device.clone()));
                IncomingEvent::OutgoingMessage {
                    contact_id: device,
                    message_id: id.clone(),
                    plaintext: frame.clone(),
                    content_type: 0,
                }
            })
            .collect()
    }

    /// A contact's card: the key their account accepts, filed by account — the tag is derived
    /// over their account id. Our own account's card comes only inside SENDER_SYNC from one of
    /// our devices (`handle_own_copy`); one arriving here under our id is filed nowhere.
    fn card_received(&mut self, account: &str, body: &[u8]) -> anyhow::Result<()> {
        if account == self.identity.user_id {
            tracing::warn!("our own card outside SENDER_SYNC — dropped");
            return Ok(());
        }
        let Some(key) = crate::intake::card_key(body) else {
            tracing::warn!("contact card without a key");
            return Ok(());
        };
        if crate::intake::Store(&self.storage).offer_peer(account, &key)? {
            self.intake_suspended.lift(account);
            tracing::info!(generation = key.generation, "contact's intake key kept");
        }
        Ok(())
    }

    /// One of our devices handed us the account's key: kept when its generation is newer
    /// (`intake_offer`), then published.
    async fn own_intake_key_offered(&mut self, offered: construct_core::intake::IntakeKeyState) {
        use construct_core::intake::{IntakeOffer, intake_offer};
        let store = crate::intake::Store(&self.storage);
        let held = match store.own() {
            crate::intake::Held::Key(key) => Some(key),
            crate::intake::Held::Absent => None,
            // Adopting would overwrite a key we cannot see; the sibling sends again.
            crate::intake::Held::Unreadable => return,
        };
        match intake_offer(held.as_ref(), &offered) {
            Ok(IntakeOffer::Adopt) => {
                if store.adopt(&offered) {
                    tracing::info!(
                        generation = offered.generation,
                        "intake key taken from our own device"
                    );
                    self.publish_intake().await;
                }
            }
            Ok(IntakeOffer::Keep) => {}
            Err(e) => tracing::warn!(error = ?e, "our device sent a malformed intake key"),
        }
    }

    /// A copy of a message we sent from another device: open it, place it in its conversation.
    async fn handle_own_copy(&mut self, envelope: &Envelope) {
        let message_id = direct_envelope_message_id(envelope).to_owned();
        let me = self.identity.user_id.clone();
        if envelope.sender.as_ref().map(|u| u.user_id.as_str()) != Some(me.as_str()) {
            return tracing::warn!(%message_id, "copy from another account dropped");
        }
        let copy = match crate::proto::core::v1::OwnDeviceCopy::decode(
            envelope.encrypted_payload.as_ref(),
        ) {
            Ok(copy) => copy,
            Err(e) => return tracing::warn!(%message_id, error = %e, "copy does not parse"),
        };
        let Some(cert) = copy.sender_certificate else {
            return tracing::warn!(%message_id, "copy carries no sender certificate");
        };
        let certificate = match crate::sealing::certificate_from_proto(&cert.encode_to_vec()) {
            Ok(certificate) => certificate,
            Err(e) => return tracing::warn!(%message_id, error = %e, "copy certificate unreadable"),
        };
        if certificate.user_id != me || certificate.device_id == self.identity.device_id {
            return tracing::warn!(%message_id, "copy certificate names another account");
        }
        let sibling = certificate.device_id.clone();
        // Addressed to another of our devices: its tag says so.
        let (base_id, tag) = crate::own_copy::split_copy_id(&message_id);
        if let Some(tag) = tag
            && !construct_core::crypto::device_copy_tag::device_copy_tag_matches(
                tag,
                base_id,
                &self.identity.device_id,
                &self.identity.identity_secret,
                &certificate.identity_key,
            )
        {
            return tracing::debug!(%message_id, "copy for another device of this account");
        }
        let plaintext = match self
            .orchestrator
            .decrypt_bytes_for(&sibling, &copy.wire_payload)
        {
            Ok(plaintext) => plaintext,
            Err(_) => match self
                .orchestrator
                .receiving_from_certificate(&certificate, &copy.wire_payload)
            {
                Ok((device, plaintext)) => {
                    self.peers
                        .record(&self.storage, &me, &device, &certificate.identity_key);
                    crate::prekeys::save_after_responder_init(
                        &mut self.orchestrator,
                        &self.storage,
                    );
                    plaintext
                }
                Err(e) => return tracing::warn!(%message_id, %sibling, "copy does not open: {e}"),
            },
        };
        self.persist_session(&sibling);
        match crate::own_copy::read(&plaintext) {
            crate::own_copy::Copy::Content {
                partner,
                content,
                payload,
            } => {
                let from = Sender::OwnDevice { partner: &partner };
                match place_inbound(&self.storage, from, base_id, content, &payload, now_ms()) {
                    Ok(event) => {
                        tracing::info!(%message_id, %partner, "copy from another device placed");
                        self.fetch_on_arrival(event.as_ref(), &payload);
                        if let Some(event) = event {
                            let _ = self
                                .internal_tx
                                .send(crate::client::ClientEvent::Bridge(event));
                        }
                    }
                    Err(()) => tracing::warn!(%message_id, "copied message not kept"),
                }
                self.adopt_writer(&partner);
            }
            crate::own_copy::Copy::IntakeKey(offered) => {
                self.own_intake_key_offered(offered).await;
            }
            crate::own_copy::Copy::ReadMarkers => {
                tracing::debug!(%message_id, "read markers from another device — not applied yet");
            }
            crate::own_copy::Copy::Unsupported(why) => {
                tracing::warn!(%message_id, "copy not shown: {why}");
            }
        }
    }

    fn ui_error(&self, message: String) {
        let _ = self
            .internal_tx
            .send(crate::client::ClientEvent::Bridge(BridgeEvent::Error(
                message,
            )));
    }

    // ── Action dispatch ───────────────────────────────────────────────────────

    // A write can fail after decryption. Keep the actor here until the core's pending
    // transaction commits, so a later command cannot export or use the advanced session.
    async fn storage_error(&mut self, error: String) {
        self.ui_error(format!("[LOCAL_STORE] {error}"));
        while self.opened.settle().is_err() {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    fn finish_opened(&mut self, id: &str) -> bool {
        if let Err(e) = self.opened.handled(id) {
            self.held_entries.insert(id.to_owned());
            self.ui_error(format!("[LOCAL_STORE] {e}"));
            return false;
        }
        self.held_entries.remove(id);
        self.cursor.resolve(id);
        true
    }

    async fn dispatch(&mut self, action: Action, follow_ups: &mut Vec<IncomingEvent>) {
        match action {
            // ── Crypto (platform must handle synchronously) ────────────────────
            Action::OpenReceiving { contact_id } => {
                let mut opened = self.orchestrator.open_receiving(&contact_id);
                while let Err(error) = self
                    .opened
                    .keep_receiving(&mut self.orchestrator, &mut opened)
                {
                    self.storage_error(error).await;
                }
                if opened.awaiting_server_key {
                    tracing::warn!(%contact_id, "trusted server key is required to open receiving session");
                }
                if let Some(device) = &opened.opened_device {
                    crate::prekeys::save_after_responder_init(
                        &mut self.orchestrator,
                        &self.storage,
                    );
                    match self.pending_certificates.remove(device) {
                        Some((account, key)) => {
                            self.peers.record(&self.storage, &account, device, &key);
                        }
                        None => tracing::warn!(%device, "session opened with no certificate held"),
                    }
                } else if let Some(error) = &opened.last_error {
                    self.ui_error(format!("[SESSION_OPEN] {error}"));
                }
                // Given up by the core — proven unopenable, or dropped with the queue: nothing
                // will read them, so their entries stop holding the cursor (iOS `releaseCoreQueued`).
                for id in &opened.tried_message_ids {
                    self.cursor.resolve(id);
                }
                for action in opened.actions {
                    Box::pin(self.dispatch(action, follow_ups)).await;
                }
            }
            Action::OpenSession { contact_id } => {
                let tx = self.self_tx.clone();
                let grpc = self.grpc.clone();
                let account = self.address_of(&contact_id).map(|(account, _)| account);
                tokio::spawn(async move {
                    let bundle = match account {
                        Some(account) => crate::grpc::get_pre_key_bundles(
                            &grpc,
                            &account,
                            vec![contact_id.clone()],
                            true,
                        )
                        .await
                        .ok()
                        .and_then(|f| f.bundles.into_iter().find(|b| b.device_id == contact_id)),
                        None => None,
                    };
                    let _ = tx.send(match bundle {
                        Some(fetched) => IncomingEvent::SessionBundleFetched {
                            contact_id,
                            bundle: Box::new(Ok(fetched.bundle)),
                        },
                        None => IncomingEvent::SessionBundleUnavailable { contact_id },
                    });
                });
            }

            // ── Decrypted message ready ─────────────────────────────────────────
            Action::MessageDecrypted {
                contact_id,
                message_id,
                envelope,
                part,
            } => {
                let account = if envelope.account_id.is_empty() {
                    self.account_of(&contact_id)
                } else {
                    envelope.account_id.clone()
                };
                // Decrypt-but-suppress (iOS `SECURITY[block_drop]`): the ratchet has already
                // advanced, so unblocking resumes the session cleanly. No chat, no notice, no
                // receipt — a receipt would tell the blocked person it arrived — and the
                // delivery is passed like a duplicate so the queue drains.
                if self.storage.is_blocked(&account) {
                    tracing::info!(
                        message_id = %message_id,
                        "SECURITY[block_drop]: message from a blocked contact suppressed"
                    );
                    self.finish_opened(&message_id);
                    return;
                }
                // This attempt decides: one not kept before may be kept now.
                self.held_entries.remove(&message_id);
                self.adopt_writer(&account);
                tracing::info!(device = %contact_id, %account, message_id = %message_id,
                    part_index = part.index, part_total = part.total, "MessageDecrypted");
                let inbound = match self.storage.accept_message_part(&account, &part) {
                    Ok(construct_store::PartOutcome::Complete(body)) => {
                        if part.content_type == crate::knst::CONTENT_SENDER_SYNC {
                            tracing::warn!(%message_id, "own-device copy arrived from a peer");
                            crate::knst::Inbound::Silent
                        } else {
                            crate::knst::decode_assembled(part.e2e_message_id, &body)
                        }
                    }
                    Ok(
                        construct_store::PartOutcome::Waiting
                        | construct_store::PartOutcome::Refused,
                    ) => crate::knst::Inbound::Silent,
                    Err(e) => {
                        tracing::warn!(%message_id, error = %e, "message part not held");
                        self.held_entries.insert(message_id.clone());
                        crate::knst::Inbound::Silent
                    }
                };
                if let crate::knst::Inbound::Content {
                    id,
                    content,
                    payload,
                } = inbound
                {
                    let id = id.unwrap_or_else(|| message_id.clone());
                    // Not kept: the cursor stays, so the server delivers it again.
                    let from = Sender::Peer(&account);
                    let placed =
                        place_inbound(&self.storage, from, &id, content, &payload, now_ms());
                    if placed.is_err() {
                        self.held_entries.insert(message_id.clone());
                    }
                    if let Ok(event) = placed {
                        // We heard from them: our card to their devices that lack it.
                        follow_ups.extend(self.card_for(&account));
                        self.fetch_on_arrival(event.as_ref(), &payload);
                        if let Some(event) = event {
                            let _ = self
                                .internal_tx
                                .send(crate::client::ClientEvent::Bridge(event));
                        }
                    }
                }
                // Kept, applied or silent: its entry is done — this pass's, or one the core held
                // behind a session and handed out now. One not kept stays for the server to repeat.
                if !self.held_entries.contains(&message_id)
                    && self.finish_opened(&message_id)
                    && let Some(receipt) = self.delivery_receipt(&contact_id, &message_id)
                {
                    follow_ups.push(receipt);
                }
            }

            Action::CallSignalDecrypted {
                contact_id,
                message_id,
                proto_bytes,
                ..
            } => {
                self.call_signal_decrypted(contact_id, proto_bytes);
                self.finish_opened(&message_id);
            }

            Action::ControlFrameDecrypted {
                contact_id,
                message_id,
                envelope,
                control,
                body,
            } => {
                let account = if envelope.account_id.is_empty() {
                    self.account_of(&contact_id)
                } else {
                    envelope.account_id.clone()
                };
                if self.storage.is_blocked(&account) {
                    self.finish_opened(&message_id);
                    tracing::info!(
                        ?control,
                        "SECURITY[block_drop]: control frame from a blocked contact suppressed"
                    );
                    return;
                }
                use construct_core::knst::ControlType;
                let applied = match control {
                    ControlType::DeliveryReceipt => self.receipt_received(&body),
                    ControlType::Profile => self.profile_received(&account, &body),
                    ControlType::ContactCard => self.card_received(&account, &body),
                    _ => Ok(()),
                };
                if let Err(error) = applied {
                    self.held_entries.insert(message_id.clone());
                    self.ui_error(format!("[LOCAL_STORE] {error}"));
                    return;
                }
                self.finish_opened(&message_id);
            }

            Action::UnsupportedMessage {
                contact_id,
                message_id,
                e2e_message_id,
                envelope,
                content_type,
            } => {
                let account = if envelope.account_id.is_empty() {
                    self.account_of(&contact_id)
                } else {
                    envelope.account_id.clone()
                };
                if self.storage.is_blocked(&account) {
                    self.finish_opened(&message_id);
                    return;
                }
                self.held_entries.remove(&message_id);
                match self.storage.message(&e2e_message_id) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        let content = crate::content::Content::Message {
                            text: "Message from a newer version — update the app".into(),
                            quote: None,
                            attachment: None,
                        };
                        match place_inbound(
                            &self.storage,
                            Sender::Peer(&account),
                            &e2e_message_id,
                            content,
                            &[],
                            now_ms(),
                        ) {
                            Ok(Some(event)) => {
                                self.adopt_writer(&account);
                                let _ = self
                                    .internal_tx
                                    .send(crate::client::ClientEvent::Bridge(event));
                            }
                            Ok(None) => {}
                            Err(()) => {
                                self.held_entries.insert(message_id.clone());
                            }
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%message_id, %error, "unsupported message not kept");
                        self.held_entries.insert(message_id.clone());
                    }
                }
                tracing::debug!(%message_id, content_type, "unsupported message");
                if !self.held_entries.contains(&message_id)
                    && self.finish_opened(&message_id)
                    && let Some(receipt) = self.delivery_receipt(&contact_id, &message_id)
                {
                    follow_ups.push(receipt);
                }
            }

            // The entry holds the cursor while the core keeps it (`handle_stream_message`).
            Action::MessageQueuedPendingInit { .. } => {}

            // ── Persistence ─────────────────────────────────────────────────────
            Action::SaveToSecureStore { slot, data } => {
                let key = secure_store_key(&slot);
                if let Err(error) = self.storage.secure_save_or_delete(&key, data.as_ref()) {
                    tracing::error!(%key, %error, "secure store save failed");
                }
                // A session's envelope keys live in the orchestrator state (the envelope book),
                // not in the session record; a session restored without them is refused
                // (SESSION_PREDATES_ENVELOPE). The core does not ask for this save itself.
                if matches!(
                    slot,
                    construct_core::orchestration::actions::SecureStoreSlot::Session { .. }
                ) {
                    self.save_orchestrator_state();
                }
            }
            Action::DuplicateDropped {
                message_id,
                recorded,
            } => {
                if !recorded {
                    tracing::warn!(%message_id, "message key spent without a stored message");
                }
                self.cursor.resolve(&message_id);
            }
            Action::MalformedDropped { message_id } => self.cursor.resolve(&message_id),
            Action::KeepOpened { .. }
            | Action::MarkProcessed { .. }
            | Action::ForgetProcessed { .. } => {
                unreachable!("stored events consume persistence actions before dispatch")
            }

            Action::MarkMessageDelivered { message_id } => {
                let _ = self.storage.mark_delivered(&message_id);
            }

            // ── Network ─────────────────────────────────────────────────────────
            Action::SendEncryptedMessage {
                to,
                payload,
                message_id,
                ..
            } => {
                if let Err(e) = self
                    .send_sealed(&to, payload, message_id.clone(), None)
                    .await
                {
                    tracing::warn!(device = %to, %message_id, error = %e, "send held");
                    self.ui_error(format!("[SEND_HELD] {e}"));
                }
            }

            Action::SendDecryptionError {
                contact_id,
                message_id,
                payload,
                enveloped,
            } => {
                let local_id = uuid::Uuid::new_v4().to_string();
                if let Err(e) = self
                    .send_sealed(&contact_id, payload, local_id, Some(enveloped))
                    .await
                {
                    tracing::warn!(device = %contact_id, %message_id, error = %e, "decryption error held");
                }
            }
            Action::SessionRetired { .. } => {}
            Action::ResendMessage {
                contact_id,
                message_id,
            } => {
                tracing::warn!(%contact_id, %message_id, "resend requires outgoing message lookup");
            }

            // ── UI notifications ─────────────────────────────────────────────────
            // A notification hint beside a `MessageDecrypted` the screens already got; its preview
            // is the raw plaintext (KNST frame), so shown as a message it made a second bubble.
            Action::NotifyNewMessage { chat_id, .. } => {
                tracing::debug!(device = %chat_id, "new message notification hint");
            }

            Action::NotifySessionCreated { contact_id } => {
                tracing::info!(device = %contact_id, "Session created");
                let contact_id = self.account_of(&contact_id);
                let _ = self.internal_tx.send(crate::client::ClientEvent::Bridge(
                    BridgeEvent::SessionReady { contact_id },
                ));
            }

            Action::NotifyError { code, message } => {
                tracing::warn!(%code, %message, "NotifyError from orchestrator");
                self.ui_error(format!("[{code}] {message}"));
            }

            // Answers to `SessionNeeded`, which this client does not send yet: a first send opens
            // through `open_session` (construct-docs todo 305; Desktop adopts the event after Android).
            Action::OpenInFlight { contact_id }
            | Action::SessionHeld { contact_id }
            | Action::SessionOpenedAtRisk { contact_id } => {
                tracing::warn!(device = %contact_id, "answer to a SessionNeeded this client never sent");
            }

            // ── Timers ──────────────────────────────────────────────────────────
            Action::ScheduleTimer { timer_id, delay_ms } => {
                let tx = self.self_tx.clone();
                let tid = timer_id.clone();
                let handle = tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    let _ = tx.send(IncomingEvent::TimerFired { timer_id: tid });
                });
                if let Some(previous) = self.timers.insert(timer_id, handle.abort_handle()) {
                    previous.abort();
                }
            }
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn secure_store_key(slot: &construct_core::orchestration::actions::SecureStoreSlot) -> String {
    use construct_core::orchestration::actions::SecureStoreSlot;
    match slot {
        SecureStoreSlot::Session { contact_id } => format!("session_{contact_id}"),
        SecureStoreSlot::OrchestratorState => "construct.orchestrator_state".into(),
    }
}

/// The envelope of a copy to one of our devices. Identified on purpose — sender and recipient are
/// both us, which the relay knows from the authenticated channel — and it names no conversation.
fn own_copy_envelope(
    account: &str,
    device: &str,
    message_id: String,
    payload: Vec<u8>,
) -> Envelope {
    use crate::proto::core::v1::{DeviceId, UserId};
    let me = UserId {
        user_id: account.to_string(),
        domain: None,
        display_name: None,
    };
    Envelope {
        sender: Some(me.clone()),
        recipient: Some(me),
        recipient_device: Some(DeviceId {
            user: None,
            device_id: device.to_string(),
            ..Default::default()
        }),
        content_type: ContentType::SenderSync as i32,
        message_id_type: Some(MessageIdType::MessageId(message_id)),
        encrypted_payload: payload.into(),
        ..Default::default()
    }
}

fn direct_envelope_message_id(envelope: &Envelope) -> &str {
    match &envelope.message_id_type {
        Some(MessageIdType::MessageId(id)) => id,
        Some(MessageIdType::GroupMessageId(_)) | None => "",
    }
}

/// Apply what `account` sent under message id `id`: a message goes into the transcript, an edit
/// or a reaction changes the message it names. Returns what the screens are told, if anything;
/// `Err` when it could not be kept.
///
/// An edit counts only from the author of its target (iOS `MessageRouter`); a reaction is the
/// reactor's newest by its own clock, and may come before the message it is on. A delete is
/// read and not applied — no client sends one (decision in TODO 218, 2026-10-24).
fn place_inbound(
    storage: &LocalStore,
    from: Sender<'_>,
    id: &str,
    content: crate::content::Content,
    payload: &[u8],
    now_ms: i64,
) -> Result<Option<BridgeEvent>, ()> {
    use crate::content::Content;
    let (chat, author) = match from {
        Sender::Peer(account) => (account, account),
        Sender::OwnDevice { partner } => (partner, storage.own_account()),
    };
    let author = author.to_string();
    match content {
        Content::Message {
            text,
            quote,
            attachment,
        } => {
            let own = matches!(from, Sender::OwnDevice { .. });
            let message = crate::local_store::StoredMessage {
                id: id.to_string(),
                peer_id: chat.to_string(),
                text,
                direction: if own { "sent" } else { "received" }.into(),
                timestamp_ms: now_ms,
                quote,
                attachment,
                media: crate::content::media_files(payload)
                    .into_iter()
                    .map(|f| f.info)
                    .collect(),
                sticker: crate::content::sticker(payload),
                ..Default::default()
            };
            let stored = if attachment.is_some() && !payload.is_empty() {
                storage.store_content(&message, payload)
            } else {
                storage.store_message(&message)
            };
            if let Err(e) = stored {
                tracing::warn!(%id, error = %e, "message not kept");
                return Err(());
            }
            Ok(Some(if own {
                BridgeEvent::OwnMessage { message }
            } else {
                BridgeEvent::NewMessage { message }
            }))
        }
        Content::Edit { target, text } => match storage.edit(&target, &author, &text, now_ms) {
            Ok(true) => Ok(changed(storage, &target)),
            Ok(false) => {
                tracing::info!(%target, "edit of a message not held or not theirs — dropped");
                Ok(None)
            }
            Err(e) => {
                tracing::warn!(%target, error = %e, "edit not applied");
                Err(())
            }
        },
        Content::Reaction {
            target,
            emoji,
            timestamp_ms,
        } => {
            // 0 is a peer from before the field: the time received stands in (the core's rule).
            let clock = construct_core::rule_state::chat::reactions::normalize_timestamp(
                timestamp_ms,
                now_ms,
            );
            match storage.react(&target, &author, emoji.as_deref(), clock) {
                Ok(true) => Ok(changed(storage, &target)),
                Ok(false) => Ok(None),
                Err(e) => {
                    tracing::warn!(%target, error = %e, "reaction not applied");
                    Err(())
                }
            }
        }
        Content::Delete => {
            tracing::info!(%id, "delete from the peer — not applied");
            Ok(None)
        }
    }
}

/// Who sent what is being placed.
#[derive(Clone, Copy)]
enum Sender<'a> {
    /// The account on the other side of the chat.
    Peer(&'a str),
    /// Another device of ours, in the chat with `partner`.
    OwnDevice { partner: &'a str },
}

/// The message `id` as it now is, for the screens; nothing when it is not held (a reaction that
/// came first).
fn changed(storage: &LocalStore, id: &str) -> Option<BridgeEvent> {
    let message = storage.message(id).ok()??;
    Some(BridgeEvent::MessageChanged { message })
}

/// What the screens are told when no device of `account` can be written to and the core refused
/// a session because the bundle carries no post-quantum keys this device can trust — usually a
/// peer on a build from before PQXDH v2. Read from the refusal's type, as iOS does
/// (`SessionError.peerNotPostQuantum`); `None` when no refusal was that one, and the caller says
/// there is no device.
fn post_quantum_refusal_notice(account: &str, refused: &[(String, OpenRefusal)]) -> Option<String> {
    refused.iter().find_map(|(_, refusal)| match refusal {
        OpenRefusal::PqRequired { reason, .. } => Some(format!(
            "[PEER_NOT_POST_QUANTUM] {account}: their app has no post-quantum keys this device \
             can trust ({reason:?}) — ask them to update the app"
        )),
        OpenRefusal::Other(_) => None,
    })
}

fn now_ms() -> i64 {
    i64::try_from(now_ms_u64()).unwrap_or(i64::MAX)
}

fn now_ms_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

/// Tell the screens that `account` changed, as the store now holds them.
fn contact_updated(
    storage: &LocalStore,
    events: &mpsc::UnboundedSender<crate::client::ClientEvent>,
    account: &str,
) {
    if let Ok(Some(contact)) = storage.get_contact_by_id(account) {
        let _ = events.send(crate::client::ClientEvent::Bridge(
            BridgeEvent::ContactUpdated { contact },
        ));
    }
}

#[cfg(test)]
mod directory_tests;

#[cfg(test)]
mod tests {
    use super::*;

    // ── What a payload does once decrypted ─────────────────────────────────────

    fn text_from(storage: &LocalStore, peer: &str, id: &str, text: &str) {
        let content = crate::content::Content::Message {
            text: text.into(),
            quote: None,
            attachment: None,
        };
        place_inbound(storage, Sender::Peer(peer), id, content, &[], 1).unwrap();
    }

    /// A sticker, from a peer or sent from here, reaches the screens with its reference — when
    /// it arrives, and read back from the store.
    #[test]
    fn a_sticker_is_kept_with_its_reference() {
        let storage = LocalStore::open_in_memory().unwrap();
        let sticker = crate::stickers::StickerRef {
            pack_id: "ab".repeat(32),
            index: 5,
            emoji: "🐱".into(),
        };
        let payload = crate::content::encode_sticker(&sticker).unwrap();
        for (from, id) in [
            (Sender::Peer("bob"), "s1"),
            (Sender::OwnDevice { partner: "bob" }, "s2"),
        ] {
            let content = crate::content::parse(&payload).unwrap();
            let event = place_inbound(&storage, from, id, content, &payload, 1).unwrap();
            let (Some(BridgeEvent::NewMessage { message })
            | Some(BridgeEvent::OwnMessage { message })) = event
            else {
                panic!("a sticker is a message");
            };
            assert_eq!(message.sticker.as_ref(), Some(&sticker));
        }
        let kept = storage.get_messages("bob", 10).unwrap();
        assert!(kept.iter().all(|m| m.sticker.as_ref() == Some(&sticker)));
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn a_message_from_ios_is_kept_under_the_id_its_header_carries() {
        let storage = LocalStore::open_in_memory().unwrap();
        let id = "6ae5e1ff-cd35-484d-a9ca-f2dc3fdb78ac";
        let framed = crate::knst::encode_text("hi", id);
        let crate::knst::Inbound::Content {
            id: Some(header_id),
            content,
            payload,
        } = crate::knst::decode_assembled(
            id.into(),
            construct_core::knst::Frame::parse(&framed).unwrap().body,
        )
        else {
            panic!("a text frame is content");
        };
        place_inbound(
            &storage,
            Sender::Peer("bob"),
            &header_id,
            content,
            &payload,
            1,
        )
        .unwrap();
        assert!(storage.message(id).unwrap().is_some());
    }

    #[test]
    fn a_photo_arrives_with_its_file_and_keeps_the_key_to_fetch_it() {
        let storage = LocalStore::open_in_memory().unwrap();
        let file = crate::outgoing::Outgoing {
            kind: crate::content::Attachment::Photo,
            mime: "image/png".into(),
            filename: Some("p.png".into()),
            bytes: b"pixels".to_vec(),
            width: 3,
            height: 2,
        };
        let sealed = construct_core::media::seal_media(&file.bytes).unwrap();
        let uploaded = crate::grpc::Uploaded {
            media_id: "m-9".into(),
            download_url: String::new(),
        };
        let payload = crate::outgoing::content(&file, &uploaded, &sealed, "", None);
        let content = crate::content::parse(&payload).unwrap();
        let Some(BridgeEvent::NewMessage { message }) =
            place_inbound(&storage, Sender::Peer("bob"), "p1", content, &payload, 1).unwrap()
        else {
            panic!("a photo is a new message");
        };
        assert_eq!(message.media.len(), 1, "the screens are told of its file");
        assert_eq!((message.media[0].width, message.media[0].height), (3, 2));
        let held = storage.media_files("p1").unwrap();
        assert_eq!(held[0].media_id, "m-9");
        assert_eq!(held[0].key.as_slice(), sealed.key.as_slice());
    }

    #[test]
    fn only_the_author_edits_a_message() {
        let storage = LocalStore::open_in_memory().unwrap();
        text_from(&storage, "bob", "m1", "helo");
        let edit = |text: &str| crate::content::Content::Edit {
            target: "m1".into(),
            text: text.into(),
        };

        // Someone else's edit, and ours of bob's message, change nothing.
        assert!(
            place_inbound(&storage, Sender::Peer("carol"), "e1", edit("x"), &[], 2)
                .unwrap()
                .is_none()
        );
        let own = Sender::OwnDevice { partner: "bob" };
        assert!(
            place_inbound(&storage, own, "e2", edit("y"), &[], 2)
                .unwrap()
                .is_none()
        );
        assert_eq!(storage.message("m1").unwrap().unwrap().text, "helo");

        let Some(BridgeEvent::MessageChanged { message }) =
            place_inbound(&storage, Sender::Peer("bob"), "e3", edit("hello"), &[], 3).unwrap()
        else {
            panic!("the author's edit changes the message");
        };
        assert_eq!((message.text.as_str(), message.edited), ("hello", true));
    }

    #[test]
    fn a_reaction_is_the_newest_by_the_reactors_clock() {
        let storage = LocalStore::open_in_memory().unwrap();
        text_from(&storage, "bob", "m1", "hi");
        let react = |emoji: Option<&str>, timestamp_ms| crate::content::Content::Reaction {
            target: "m1".into(),
            emoji: emoji.map(Into::into),
            timestamp_ms,
        };
        let emojis = || -> Vec<String> {
            let m = storage.message("m1").unwrap().unwrap();
            m.reactions.into_iter().map(|r| r.emoji).collect()
        };

        place_inbound(
            &storage,
            Sender::Peer("bob"),
            "r1",
            react(Some("👍"), 10),
            &[],
            0,
        )
        .unwrap();
        // Older, and a tie, are ignored; a redelivery changes nothing.
        place_inbound(
            &storage,
            Sender::Peer("bob"),
            "r2",
            react(Some("😂"), 5),
            &[],
            0,
        )
        .unwrap();
        place_inbound(&storage, Sender::Peer("bob"), "r3", react(None, 10), &[], 0).unwrap();
        assert_eq!(emojis(), ["👍"]);

        // Our own, copied from another device, is ours — beside bob's.
        let own = Sender::OwnDevice { partner: "bob" };
        place_inbound(&storage, own, "r4", react(Some("❤️"), 11), &[], 0).unwrap();
        assert_eq!(emojis(), ["👍", "❤️"]);

        place_inbound(&storage, Sender::Peer("bob"), "r5", react(None, 12), &[], 0).unwrap();
        assert_eq!(emojis(), ["❤️"]);
    }

    /// A peer from before the clock field sends 0; the time received stands in, so an earlier
    /// timed reaction does not replace it. Mutation: keep 0 — the 400 one wins.
    #[test]
    fn a_reaction_without_a_clock_is_ordered_by_the_time_received() {
        let storage = LocalStore::open_in_memory().unwrap();
        text_from(&storage, "bob", "m1", "hi");
        let react = |emoji: &str, timestamp_ms| crate::content::Content::Reaction {
            target: "m1".into(),
            emoji: Some(emoji.into()),
            timestamp_ms,
        };
        place_inbound(
            &storage,
            Sender::Peer("bob"),
            "r1",
            react("👍", 0),
            &[],
            500,
        )
        .unwrap();
        place_inbound(
            &storage,
            Sender::Peer("bob"),
            "r2",
            react("😂", 400),
            &[],
            600,
        )
        .unwrap();
        let m = storage.message("m1").unwrap().unwrap();
        let emojis: Vec<String> = m.reactions.into_iter().map(|r| r.emoji).collect();
        assert_eq!(emojis, ["👍"]);
    }

    #[test]
    fn a_split_message_is_placed_once_every_frame_is_in() {
        let storage = LocalStore::open_in_memory().unwrap();
        let id = "6ae5e1ff-cd35-484d-a9ca-f2dc3fdb78ac";
        let long = "x".repeat(9000);
        let payload = {
            use prost::Message;
            crate::proto::messaging::v1::MessageContent {
                content: Some(crate::proto::messaging::v1::message_content::Content::Text(
                    crate::proto::messaging::v1::TextMessage {
                        text: long.clone(),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }
            .encode_to_vec()
        };
        let frames = construct_core::knst::encode_chunks(
            &payload,
            crate::knst::CONTENT_E2EE_SIGNAL,
            &construct_core::knst::message_id_bytes(id).unwrap(),
        )
        .unwrap();
        assert!(
            frames.len() > 2,
            "the test needs a message in several frames"
        );

        // Out of order and with a redelivered frame, as the stream may hand them over.
        let mut order: Vec<usize> = (0..frames.len()).rev().collect();
        order.insert(1, frames.len() - 1);
        let mut whole = None;
        for (n, i) in order.iter().enumerate() {
            let frame = construct_core::knst::Frame::parse(&frames[*i]).unwrap();
            let part = construct_core::orchestration::actions::MessagePart::from(frame);
            let held = storage.accept_message_part("bob", &part).unwrap();
            match held {
                construct_store::PartOutcome::Complete(body) => {
                    assert_eq!(n, order.len() - 1);
                    whole = Some(body);
                }
                construct_store::PartOutcome::Waiting => assert_ne!(n, order.len() - 1),
                construct_store::PartOutcome::Refused => panic!("frame refused"),
            }
        }
        let crate::knst::Inbound::Content { content, .. } =
            crate::knst::decode_assembled(id.into(), &whole.unwrap())
        else {
            panic!("the joined frames are content");
        };
        assert!(matches!(content, crate::content::Content::Message { text, .. } if text == long));
    }
    use construct_core::crypto::keys::ClassicKeys;

    #[test]
    fn a_post_quantum_refusal_is_named_to_the_screens() {
        use construct_core::orchestration::PqxdhRefusal;
        let refused = vec![
            (
                "dev-a".to_string(),
                OpenRefusal::Other("PEER_SPK_STALE".into()),
            ),
            (
                "dev-b".to_string(),
                OpenRefusal::PqRequired {
                    reason: PqxdhRefusal::NoKyberPrekey,
                    contact_id: "dev-b".into(),
                },
            ),
        ];
        let notice = post_quantum_refusal_notice("bob", &refused).expect("a PQ refusal is named");
        assert!(
            notice.starts_with("[PEER_NOT_POST_QUANTUM] bob"),
            "{notice}"
        );
        assert!(notice.contains("NoKyberPrekey"), "{notice}");
    }

    #[test]
    fn any_other_refusal_leaves_the_no_device_notice() {
        let refused = vec![(
            "dev-a".to_string(),
            OpenRefusal::Other("no session after init".into()),
        )];
        assert_eq!(post_quantum_refusal_notice("bob", &refused), None);
        assert_eq!(post_quantum_refusal_notice("bob", &[]), None);
    }

    #[test]
    fn the_writer_of_a_message_becomes_a_contact_once() {
        let (internal_tx, mut internal_rx) = mpsc::unbounded_channel();
        let mut task = test_task();
        task.internal_tx = internal_tx;
        let writer = "ed3c4cb1-5ee7-4a6f-9862-62a5a8b8560f";

        task.adopt_writer(writer);
        task.adopt_writer(writer);
        task.adopt_writer(OWN_ACCOUNT); // ourselves
        task.adopt_writer("bob-device"); // not an account id

        assert!(matches!(
            internal_rx.try_recv(),
            Ok(crate::client::ClientEvent::ContactAdded { ref user_id, .. }) if user_id == writer
        ));
        assert!(
            internal_rx.try_recv().is_err(),
            "one ContactAdded, for the writer only"
        );
        assert_eq!(task.storage.get_contacts().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_unsealed_delivery_is_dropped_and_passed() {
        let mut task = test_task();
        task.known_contacts.insert("bob".into());
        let envelope = Envelope {
            encrypted_payload: b"plain".to_vec().into(),
            message_id_type: Some(MessageIdType::MessageId("m1".into())),
            ..Default::default()
        };

        // Tracked on arrival, as the relay does.
        task.cursor.track("m1", Some("5000-0"));
        task.handle_envelope(&envelope, Some("5000-0".into())).await;

        assert_eq!(
            task.storage.load_stream_cursor().unwrap().as_deref(),
            Some("5000-0")
        );
    }

    #[test]
    fn a_receipt_names_the_server_id_and_marks_our_message_delivered() {
        let task = test_task();
        task.storage
            .store_message(&crate::local_store::StoredMessage {
                id: "local-1".into(),
                peer_id: "bob".into(),
                text: "hi".into(),
                direction: "sent".into(),
                timestamp_ms: 1,
                delivery_status: String::new(),
                ..Default::default()
            })
            .unwrap();
        task.storage
            .record_server_message_id("server-1", "local-1")
            .unwrap();
        let receipt = {
            use crate::proto::signaling::v1::{
                DeliveryReceipt, DirectReceipt, delivery_receipt::ReceiptType,
            };
            DeliveryReceipt {
                receipt_type: Some(ReceiptType::Direct(DirectReceipt {
                    message_ids: vec!["server-1".into(), "unknown".into()],
                    ..Default::default()
                })),
            }
        };

        task.receipt_received(&receipt.encode_to_vec()).unwrap();

        let messages = task.storage.get_messages("bob", 10).unwrap();
        assert_eq!(messages[0].delivery_status, "delivered");
    }

    #[test]
    fn a_profile_names_the_person_who_shared_it() {
        let mut task = test_task();
        let bob = "550e8400-e29b-41d4-a716-446655440000";
        task.storage
            .upsert_contact(&crate::local_store::StoredContact {
                user_id: bob.into(),
                display_name: "bob_k".into(),
                ..Default::default()
            })
            .unwrap();
        let profile = crate::profile::SharedProfile {
            display_name: "Боб".into(),
            edited_at_ms: 7,
            avatar: crate::profile::ProfileAvatar::Removed,
        };
        task.profile_received(bob, &profile.encode()).unwrap();
        let held = task.storage.get_contact_by_id(bob).unwrap().unwrap();
        assert_eq!(held.display_name, "Боб");
        task.profile_received(bob, b"\xff not a profile").unwrap();
        assert_eq!(
            task.storage
                .get_contact_by_id(bob)
                .unwrap()
                .unwrap()
                .display_name,
            "Боб"
        );
    }

    #[test]
    fn no_receipt_is_sent_once_they_are_turned_off() {
        let mut task = test_task();
        let key = vec![4u8; 32];
        let device = construct_core::device_id::derive_device_id(&key);
        task.peers.record(&task.storage, "bob", &device, &key);
        assert!(
            task.storage.sends_delivery_receipts(),
            "on until turned off"
        );
        task.storage.set_sends_delivery_receipts(false).unwrap();
        assert!(task.delivery_receipt(&device, "server-9").is_none());
        task.storage.set_sends_delivery_receipts(true).unwrap();
        assert!(task.delivery_receipt(&device, "server-9").is_some());
    }

    #[test]
    fn a_receipt_goes_to_the_writing_device_framed_as_ct_14() {
        let mut task = test_task();
        let key = vec![4u8; 32];
        let device = construct_core::device_id::derive_device_id(&key);
        task.peers.record(&task.storage, "bob", &device, &key);

        let Some(IncomingEvent::OutgoingMessage {
            contact_id,
            plaintext,
            ..
        }) = task.delivery_receipt(&device, "server-9")
        else {
            panic!("a filed device gets a receipt");
        };

        assert_eq!(contact_id, device);
        let frame = construct_core::knst::Frame::parse(&plaintext).expect("a KNST frame");
        assert_eq!(frame.content_type, crate::knst::CONTENT_DELIVERY_RECEIPT);
        let receipt =
            crate::proto::signaling::v1::DeliveryReceipt::decode(frame.body).expect("parses");
        let Some(crate::proto::signaling::v1::delivery_receipt::ReceiptType::Direct(direct)) =
            receipt.receipt_type
        else {
            panic!("a direct receipt");
        };
        assert_eq!(direct.message_ids, vec!["server-9".to_string()]);
        assert_eq!(direct.recipient_user_id, "bob");
        assert_eq!(direct.sender_device_id, "device-a");
    }

    #[tokio::test]
    async fn a_session_save_saves_the_envelope_book_with_it() {
        use construct_core::orchestration::actions::SecureStoreSlot;
        let mut task = test_task();
        let mut follow_ups = Vec::new();

        task.dispatch(
            Action::SaveToSecureStore {
                slot: SecureStoreSlot::Session {
                    contact_id: "bob-device".into(),
                },
                data: vec![1, 2, 3].into(),
            },
            &mut follow_ups,
        )
        .await;

        assert!(
            task.storage
                .secure_load("construct.orchestrator_state")
                .unwrap()
                .is_some(),
            "without the orchestrator state the session restores with no envelope keys"
        );
    }

    #[tokio::test]
    async fn a_notification_hint_is_not_a_second_message() {
        let (internal_tx, mut internal_rx) = mpsc::unbounded_channel();
        let mut task = test_task();
        task.internal_tx = internal_tx;
        let mut follow_ups = Vec::new();

        task.dispatch(
            Action::NotifyNewMessage {
                chat_id: "bob-device".into(),
                preview: "KNST raw frame".into(),
            },
            &mut follow_ups,
        )
        .await;

        assert!(internal_rx.try_recv().is_err());
    }

    const OWN_ACCOUNT: &str = "753f79af-ede4-432c-9fcd-41deb5a35f0e";

    fn test_task() -> Task {
        test_task_sending().0
    }

    #[tokio::test]
    async fn invite_command_uses_the_orchestrators_device_key() {
        let mut task = test_task();
        let bundle = task.orchestrator.get_registration_bundle_fields().unwrap();
        let (reply, result) = tokio::sync::oneshot::channel();
        task.handle_command(OrchestratorCommand::MintInvite {
            user_id: OWN_ACCOUNT.into(),
            server: "https://example.invalid".into(),
            address: vec![7; 32],
            reply,
        })
        .await;
        let invite = result.await.unwrap().unwrap();
        assert_eq!(invite.ttl, construct_core::invite::QR_TTL_SECONDS);
        assert!(
            invite
                .verify(&bundle.verifying_key, &bundle.identity_public, invite.ts)
                .is_ok()
        );
    }

    /// A task, and what it queues for the sealed sender worker.
    pub(super) fn test_task_sending() -> (Task, mpsc::UnboundedReceiver<Outbound>) {
        let client = ClassicKeys::generate(construct_core::utils::time::now())
            .expect("test device keys should initialize");
        let orchestrator = Orchestrator::new(client, "device-a".to_string());
        let storage = LocalStore::open_in_memory().expect("in-memory storage opens");
        let cursor = CursorTracker::load(&storage);
        let (internal_tx, _internal_rx) = mpsc::unbounded_channel();
        let (self_tx, _self_rx) = mpsc::unbounded_channel();
        let (sealed_tx, sealed_rx) = mpsc::unbounded_channel();
        let (self_cmd, _self_cmd_rx) = mpsc::unbounded_channel();
        let task = Task::new(
            orchestrator,
            storage,
            internal_tx,
            GrpcClient::new("https://127.0.0.1:1"),
            sealed_tx,
            cursor,
            Vec::new(),
            LocalIdentity {
                user_id: OWN_ACCOUNT.into(),
                device_id: "device-a".into(),
                identity_secret: vec![1u8; 32],
                signing_secret: vec![2u8; 32],
                replace_prekeys: false,
            },
            self_tx,
            self_cmd,
        );
        (task, sealed_rx)
    }
}

#[cfg(test)]
mod intake_tests {
    use super::*;
    use construct_core::intake::IntakeKeyState;

    const BOB: &str = "2f1d6c1e-6c39-4f8e-9a51-0d7d3c7a9b10";

    fn their_key(generation: u32) -> IntakeKeyState {
        IntakeKeyState {
            generation,
            key: vec![generation as u8; 32],
        }
    }

    /// A task that knows one device of Bob's and holds the server's token key.
    fn task_with_bob() -> (Task, mpsc::UnboundedReceiver<Outbound>, String) {
        let (mut task, rx) = tests::test_task_sending();
        let identity = vec![5u8; 32];
        let device = construct_core::device_id::derive_device_id(&identity);
        assert!(task.peers.record(&task.storage, BOB, &device, &identity));
        task.certificate = Some(crate::grpc::SenderCertificate {
            bytes: Vec::new(),
            expires_at: i64::MAX,
            token_key: x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([7; 32]))
                .as_bytes()
                .to_vec(),
        });
        (task, rx, device)
    }

    fn not_accepted() -> i32 {
        crate::proto::services::v1::IntakeVerdict::NotAccepted as i32
    }

    #[tokio::test]
    async fn an_envelope_presents_the_tag_of_a_key_we_hold_and_not_one_refused_today() {
        let (mut task, _rx, _) = task_with_bob();
        let mut inner = SealedInner::default();
        assert!(
            !task.present_tag(&mut inner, BOB).await,
            "no card from them yet"
        );
        assert!(inner.intake_tag_sealed.is_empty());

        crate::intake::Store(&task.storage)
            .offer_peer(BOB, &their_key(2))
            .unwrap();
        assert!(task.present_tag(&mut inner, BOB).await);
        assert!(!inner.intake_tag_sealed.is_empty());

        task.intake_suspended
            .suspend(BOB, crate::intake::epoch_now());
        let mut inner = SealedInner::default();
        assert!(
            !task.present_tag(&mut inner, BOB).await,
            "refused today: it pays"
        );
        assert!(inner.intake_tag_sealed.is_empty());
    }

    #[tokio::test]
    async fn not_accepted_on_a_tag_we_presented_rests_their_key_for_the_day() {
        let epoch = crate::intake::epoch_now();
        for (vouched, verdict, rests) in [
            (true, not_accepted(), true),
            (false, not_accepted(), false),
            (
                true,
                crate::proto::services::v1::IntakeVerdict::Unchecked as i32,
                false,
            ),
        ] {
            let (mut task, _rx, device) = task_with_bob();
            task.sealed_settled(
                device,
                "m1".into(),
                vouched,
                SealedOutcome::Sent {
                    server_id: "s1".into(),
                    intake_verdict: verdict,
                },
            )
            .await;
            assert_eq!(
                task.intake_suspended.is_suspended(BOB, epoch),
                rests,
                "vouched {vouched}, verdict {verdict}"
            );
        }
    }

    /// A device counts as handed our card when the server took the envelope, not before.
    #[tokio::test]
    async fn a_card_is_handed_over_when_the_server_takes_it() {
        let (mut task, _rx, device) = task_with_bob();
        task.cards_in_flight
            .insert(("card-1".into(), device.clone()));
        task.sealed_settled(
            device.clone(),
            "card-1".into(),
            false,
            SealedOutcome::Failed,
        )
        .await;
        assert!(task.cards_in_flight.is_empty());
        assert!(crate::intake::Store(&task.storage).sent_to().is_empty());

        task.cards_in_flight
            .insert(("card-2".into(), device.clone()));
        task.sealed_settled(
            device.clone(),
            "other".into(),
            false,
            SealedOutcome::Sent {
                server_id: "s0".into(),
                intake_verdict: 0,
            },
        )
        .await;
        assert!(
            crate::intake::Store(&task.storage).sent_to().is_empty(),
            "another message to that device"
        );
        task.sealed_settled(
            device.clone(),
            "card-2".into(),
            false,
            SealedOutcome::Sent {
                server_id: "s1".into(),
                intake_verdict: 0,
            },
        )
        .await;
        assert_eq!(crate::intake::Store(&task.storage).sent_to(), [device]);
        assert!(task.cards_in_flight.is_empty());
    }

    /// A Privacy Pass refusal of a vouched envelope: sent again once, without the tag, and the
    /// key rests for the day.
    #[tokio::test]
    async fn a_refused_tag_is_sent_again_without_it() {
        let (mut task, mut rx, device) = task_with_bob();
        let inner = SealedInner {
            intake_tag_sealed: vec![1; 76].into(),
            ..Default::default()
        };
        task.cards_in_flight
            .insert(("card-1".into(), device.clone()));
        task.sealed_settled(
            device.clone(),
            "card-1".into(),
            true,
            SealedOutcome::PaymentRefused(Box::new(inner)),
        )
        .await;
        assert!(
            task.intake_suspended
                .is_suspended(BOB, crate::intake::epoch_now())
        );
        let Ok(Outbound::Sealed {
            inner,
            local_id,
            device: to,
            vouched,
            retried,
        }) = rx.try_recv()
        else {
            panic!("not sent again");
        };
        assert!(inner.intake_tag_sealed.is_empty());
        assert!(!inner.token_spend_id.is_empty(), "it pays");
        assert!(!vouched);
        assert!(retried, "so a second refusal is an ordinary failure");
        assert_eq!(
            (local_id.as_str(), to.as_str()),
            ("card-1", device.as_str())
        );
        assert!(
            task.cards_in_flight.contains(&("card-1".into(), device)),
            "still a card on its way"
        );
    }

    /// Mutations that redden it: a second refusal sent again; another failure sent again.
    #[test]
    fn a_payment_refusal_goes_again_once() {
        use crate::grpc::GrpcError;
        let refusal = GrpcError::status(9, "privacy_pass:missing_token");
        assert!(sent_again_paying(&refusal, false));
        assert!(!sent_again_paying(&refusal, true));
        assert!(!sent_again_paying(
            &GrpcError::status(9, "rate limited"),
            false
        ));
        assert!(!sent_again_paying(
            &GrpcError::transport("privacy_pass:x"),
            false
        ));
    }

    /// A refusal of an envelope that paid (no tag): sent again once, paying afresh, and our pacing
    /// toward the issuer is dropped. construct-client let it fail until 0.89 (todo 378, B2).
    #[tokio::test]
    async fn a_refused_payment_is_sent_again_paying() {
        let (mut task, mut rx, device) = task_with_bob();
        task.issuance.started();
        task.issuance
            .ended(crate::tokens::rule::Outcome::Disabled, now_ms());
        let inner = SealedInner {
            token_nonce: vec![1; 32].into(),
            token_bytes: vec![2; 80].into(),
            ..Default::default()
        };
        task.sealed_settled(
            device.clone(),
            "m-1".into(),
            false,
            SealedOutcome::PaymentRefused(Box::new(inner)),
        )
        .await;
        assert!(
            !task
                .intake_suspended
                .is_suspended(BOB, crate::intake::epoch_now()),
            "no tag was presented"
        );
        let Ok(Outbound::Sealed { inner, retried, .. }) = rx.try_recv() else {
            panic!("not sent again");
        };
        assert!(retried);
        assert!(!inner.token_spend_id.is_empty(), "it pays");
        assert_ne!(
            &inner.token_nonce[..],
            &[1u8; 32][..],
            "not the refused token"
        );
        // The hour the disabled issuer was given is dropped: a batch was asked for at once, and
        // one that failed here (no server) waits a transport blip's two minutes, not the hour.
        assert_ne!(
            task.issuance.gate(
                1,
                now_ms() + crate::tokens::rule::TRANSIENT_RETRY_MS + 1_000
            ),
            crate::tokens::rule::Gate::BlockedByBackoff,
            "the back-off is stale"
        );
    }

    /// Removing a contact replaces our key even when the server cannot be asked: above our own
    /// generation, with who had the old one and its publish forgotten. (Without the network: the
    /// gRPC route is one per process, and another test moves it.)
    #[test]
    fn a_rotation_replaces_our_key() {
        let (mut task, _rx, _) = task_with_bob();
        let store = crate::intake::Store(&task.storage);
        store.adopt(&their_key(3));
        store.mark_sent(&["d1".into()]);
        assert!(store.mark_published(
            &their_key(3),
            &task.identity.user_id,
            crate::intake::epoch_now()
        ));
        assert!(task.rotated_key(None).is_some());
        let store = crate::intake::Store(&task.storage);
        let crate::intake::Held::Key(now) = store.own() else {
            panic!("no key after the rotation");
        };
        assert_eq!(now.generation, 4);
        assert_ne!(now.key, their_key(3).key);
        assert!(store.sent_to().is_empty());
        assert_eq!(store.published(), None, "the publish did not land");
        assert_eq!(
            store.card_key(&task.identity.user_id, crate::intake::epoch_now()),
            None
        );
    }

    /// A contact's card is kept by their account; one under our own id outside SENDER_SYNC is not.
    #[test]
    fn a_contacts_card_is_kept_and_our_own_is_not() {
        let (mut task, _rx, _) = task_with_bob();
        let card = crate::intake::own_card(&their_key(3));
        task.card_received(BOB, &card).unwrap();
        assert_eq!(
            crate::intake::Store(&task.storage).peer(BOB),
            Some(their_key(3))
        );
        let own = task.identity.user_id.clone();
        task.card_received(&own, &card).unwrap();
        assert_eq!(crate::intake::Store(&task.storage).peer(&own), None);
    }

    /// A newer card from a contact refused today lifts their suspension, and only theirs; the
    /// same card again does not (iOS #431, Android #207).
    #[test]
    fn a_newer_card_lifts_that_contacts_suspension() {
        const CAROL: &str = "7c3a9e52-1b4d-4f60-8e2a-5d9b0c1f3e47";
        let (mut task, _rx, _) = task_with_bob();
        let epoch = crate::intake::epoch_now();
        task.card_received(BOB, &crate::intake::own_card(&their_key(2)))
            .unwrap();
        task.intake_suspended.suspend(BOB, epoch);
        task.intake_suspended.suspend(CAROL, epoch);

        task.card_received(BOB, &crate::intake::own_card(&their_key(3)))
            .unwrap();
        assert!(!task.intake_suspended.is_suspended(BOB, epoch), "adopted");
        assert!(
            task.intake_suspended.is_suspended(CAROL, epoch),
            "not theirs"
        );

        task.intake_suspended.suspend(BOB, epoch);
        task.card_received(BOB, &crate::intake::own_card(&their_key(3)))
            .unwrap();
        assert!(
            task.intake_suspended.is_suspended(BOB, epoch),
            "the same card"
        );
        task.card_received(BOB, &crate::intake::own_card(&their_key(1)))
            .unwrap();
        assert!(
            task.intake_suspended.is_suspended(BOB, epoch),
            "an older card"
        );
    }
}

/// A blocked contact's deliveries are opened and dropped (iOS `SECURITY[block_drop]`): the ratchet
/// moves on, the queue drains, and nothing shows or answers.
#[cfg(test)]
mod block_tests {
    use super::*;

    const BOB: &str = "2f1d6c1e-6c39-4f8e-9a51-0d7d3c7a9b10";
    const CAROL: &str = "7c3a9e52-1b4d-4f60-8e2a-5d9b0c1f3e47";
    const MESSAGE: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";

    /// A task that knows Bob (a contact, blocked or not) and one device of his.
    fn task_with_bob(blocked: bool) -> (Task, String) {
        let (mut task, _rx) = tests::test_task_sending();
        let identity = vec![4u8; 32];
        let device = construct_core::device_id::derive_device_id(&identity);
        assert!(task.peers.record(&task.storage, BOB, &device, &identity));
        task.storage
            .upsert_contact(&crate::local_store::StoredContact {
                user_id: BOB.into(),
                display_name: "bob".into(),
                ..Default::default()
            })
            .unwrap();
        task.known_contacts.insert(BOB.into());
        assert!(task.storage.set_blocked(BOB, blocked).unwrap());
        (task, device)
    }

    async fn hears_text(task: &mut Task, device: &str) -> Vec<IncomingEvent> {
        task.cursor.track("m1", Some("5000-0"));
        let mut follow_ups = Vec::new();
        task.dispatch(
            Action::MessageDecrypted {
                envelope: Default::default(),
                contact_id: device.into(),
                message_id: "m1".into(),
                part: construct_core::orchestration::actions::MessagePart::from(
                    construct_core::knst::Frame::parse(&crate::knst::encode_text("hello", MESSAGE))
                        .unwrap(),
                ),
            },
            &mut follow_ups,
        )
        .await;
        follow_ups
    }

    #[tokio::test]
    async fn what_a_blocked_contact_sends_is_not_kept_and_not_answered_but_passed() {
        let (mut task, device) = task_with_bob(true);
        let follow_ups = hears_text(&mut task, &device).await;
        assert!(task.storage.get_messages(BOB, 10).unwrap().is_empty());
        assert!(
            follow_ups.is_empty(),
            "no receipt: it would tell them it arrived"
        );
        assert_eq!(
            task.storage.load_stream_cursor().unwrap().as_deref(),
            Some("5000-0"),
            "the queue drains: it is not delivered again"
        );
    }

    /// The same delivery from a contact who is not blocked is kept and answered.
    #[tokio::test]
    async fn the_same_from_a_contact_who_is_not_blocked_is_kept_and_answered() {
        let (mut task, device) = task_with_bob(false);
        let follow_ups = hears_text(&mut task, &device).await;
        assert_eq!(task.storage.get_messages(BOB, 10).unwrap().len(), 1);
        assert!(
            follow_ups
                .iter()
                .any(|e| matches!(e, IncomingEvent::OutgoingMessage { .. })),
            "a receipt"
        );
        assert_eq!(
            task.storage.load_stream_cursor().unwrap().as_deref(),
            Some("5000-0")
        );
    }

    #[tokio::test]
    async fn unsupported_parts_make_one_placeholder_and_blocked_senders_make_none() {
        for blocked in [false, true] {
            let (mut task, device) = task_with_bob(blocked);
            let mut follow_ups = Vec::new();
            for envelope in ["envelope-1", "envelope-2"] {
                task.dispatch(
                    Action::UnsupportedMessage {
                        envelope: Default::default(),
                        contact_id: device.clone(),
                        message_id: envelope.into(),
                        e2e_message_id: MESSAGE.into(),
                        content_type: 31,
                    },
                    &mut follow_ups,
                )
                .await;
            }
            let messages = task.storage.get_messages(BOB, 10).unwrap();
            assert_eq!(messages.len(), usize::from(!blocked));
            if let Some(message) = messages.first() {
                assert!(message.text.contains("update"));
            }
            assert_eq!(follow_ups.is_empty(), blocked);
        }
    }

    #[tokio::test]
    async fn a_blocked_contacts_control_frames_are_not_applied() {
        for (blocked, name) in [(true, "bob"), (false, "Боб")] {
            let (mut task, device) = task_with_bob(blocked);
            let profile = crate::profile::SharedProfile {
                display_name: "Боб".into(),
                edited_at_ms: 7,
                avatar: crate::profile::ProfileAvatar::Removed,
            };
            let mut follow_ups = Vec::new();
            task.dispatch(
                Action::ControlFrameDecrypted {
                    envelope: Default::default(),
                    contact_id: device,
                    message_id: "m2".into(),
                    control: construct_core::knst::ControlType::Profile,
                    body: profile.encode(),
                },
                &mut follow_ups,
            )
            .await;
            let held = task.storage.get_contact_by_id(BOB).unwrap().unwrap();
            assert_eq!(held.display_name, name, "blocked {blocked}");
        }
    }

    /// Our card is a key of ours: not to the blocked, not to ourselves, and the rotation's sweep
    /// leaves them out beside the one dropped.
    #[test]
    fn the_blocked_get_no_card_and_no_place_in_a_rotations_sweep() {
        let (mut task, _) = task_with_bob(true);
        task.known_contacts.insert(CAROL.into());
        let own = task.identity.user_id.clone();
        task.known_contacts.insert(own.clone());
        assert!(!task.may_get_our_card(BOB));
        assert!(task.may_get_our_card(CAROL));
        assert!(!task.may_get_our_card(&own));
        let who = |task: &Task, removed: &str| {
            let mut who: Vec<String> = task
                .card_schedule(removed)
                .into_iter()
                .map(|(a, _)| a)
                .collect();
            who.sort();
            who
        };
        assert_eq!(who(&task, "someone-removed"), [CAROL]);
        assert_eq!(who(&task, CAROL), Vec::<String>::new());
        assert!(
            task.card_schedule("someone-removed")
                .iter()
                .all(|(_, d)| *d < 3_600_000),
            "within the hour"
        );

        task.storage.set_blocked(BOB, false).unwrap();
        assert_eq!(
            who(&task, CAROL),
            [BOB],
            "unblocked, they are scheduled again"
        );
    }
}

/// Two devices open a session to each other at once — each by sending — and the one that wrote
/// first is heard by the other after it opened its own (todo/284).
#[cfg(test)]
mod crossing_open_tests {
    use super::*;
    use construct_core::crypto::handshake::x3dh::X3DHPublicKeyBundle;
    use construct_core::crypto::keys::ClassicKeys;
    use construct_core::crypto::sealed_sender::{SenderCertificate, build_cert_sign_payload};
    use construct_core::orchestration::orchestrator::{KyberBundleKeys, SessionBundle};
    use ed25519_dalek::{Signer, SigningKey};

    const BOB: &str = "2f1d6c1e-6c39-4f8e-9a51-0d7d3c7a9b10";
    const MESSAGE: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";

    /// Hybrid identity and a committed Kyber signed prekey: what a device publishes.
    fn publish_keys(o: &mut Orchestrator) {
        o.ensure_hybrid_signature_key().expect("hybrid key");
        o.begin_kyber_spk_rotation().expect("kyber spk");
        assert!(o.commit_kyber_spk_rotation());
    }

    /// What the key service serves for `peer`, with a one-time Kyber key.
    fn bundle_of(peer: &mut Orchestrator) -> (X3DHPublicKeyBundle, KyberBundleKeys) {
        let x3dh = peer.get_registration_bundle_fields().expect("bundle");
        let hybrid = peer.hybrid_signature_public_key().expect("hybrid key");
        let binding = peer
            .sign_with_device_key(&Orchestrator::build_hybrid_identity_bind_message(&hybrid))
            .expect("binding");
        let spk = peer.current_kyber_spk_upload().unwrap().expect("kyber spk");
        let otpk = peer.generate_kyber_one_time_prekeys(1).unwrap().remove(0);
        let kyber = KyberBundleKeys {
            pre_key_id: Some(spk.key_id),
            pre_key_public: Some(spk.public_key),
            pre_key_created_at: Some(spk.created_at),
            pre_key_signature: Some(spk.signature),
            pre_key_hybrid_signature: Some(spk.hybrid_signature),
            one_time_prekey_id: Some(otpk.key_id),
            one_time_prekey_public: Some(otpk.public_key),
            one_time_prekey_created_at: Some(otpk.created_at),
            one_time_prekey_signature: Some(otpk.signature),
            one_time_prekey_hybrid_signature: Some(otpk.hybrid_signature),
            hybrid_identity_key: Some(hybrid),
            hybrid_identity_signature: Some(binding),
        };
        (x3dh, kyber)
    }

    /// Bob: a device named by the id its identity key derives to, and that key.
    fn bob() -> (Orchestrator, String, Vec<u8>) {
        let mut o = Orchestrator::new(
            ClassicKeys::generate(construct_core::utils::time::now()).expect("client"),
            "pending".into(),
        );
        publish_keys(&mut o);
        let identity = o.get_registration_bundle_fields().unwrap().identity_public;
        let id = construct_core::device_id::derive_device_id(&identity);
        o.set_my_user_id(id.clone());
        (o, id, identity)
    }

    /// The certificate a server holding `server` issues for Bob's device.
    fn certificate(server: &SigningKey, identity: &[u8], device: &str) -> SenderCertificate {
        let now = now_ms() / 1000;
        let (issued_at, expires_at) = (now - 60, now + 86_400);
        let payload =
            build_cert_sign_payload(BOB, "example.org", identity, device, issued_at, expires_at);
        SenderCertificate {
            user_id: BOB.into(),
            domain: "example.org".into(),
            identity_key: identity.to_vec(),
            device_id: device.into(),
            issued_at,
            expires_at,
            signature: server.sign(&payload).to_bytes().to_vec(),
            server_kid: Vec::new(),
            server_signature_hybrid: Vec::new(),
        }
    }

    /// Bob writes first. Before his message reaches us, we open our own session to his device —
    /// a send of ours that crossed his. His message carries the handshake header; the core opens
    /// his state beside ours (`two_sides_opening_at_once_converge_on_one_state` in the core), and
    /// the message is read. Its stream cursor is older than our open, as it always is here.
    #[tokio::test]
    async fn the_first_message_of_a_peer_who_opened_at_the_same_time_is_read() {
        let (mut task, _rx) = tests::test_task_sending();
        // Held, so the receipt to Bob is sealed without asking the server for one: no test here
        // reaches the network, which other tests route through a tunnel of their own.
        task.certificate = Some(crate::grpc::SenderCertificate {
            bytes: Vec::new(),
            expires_at: i64::MAX,
            token_key: Vec::new(),
        });
        publish_keys(&mut task.orchestrator);
        let server = SigningKey::from_bytes(&[9u8; 32]);
        task.orchestrator
            .set_trusted_server_keys(vec![server.verifying_key().as_bytes().to_vec()]);

        let (mut bob, bob_device, bob_identity) = bob();
        assert!(
            task.peers
                .record(&task.storage, BOB, &bob_device, &bob_identity)
        );
        task.known_contacts.insert(BOB.into());

        // Bob opens to us and writes.
        let (x3dh, kyber) = bundle_of(&mut task.orchestrator);
        bob.reopen_session_with_bundle("device-a", x3dh, kyber, false)
            .expect("bob opens");
        let wire = bob
            .encrypt_bytes_for("device-a", &crate::knst::encode_text("hello", MESSAGE))
            .expect("bob writes");

        // We open to Bob before his message arrives.
        let (x3dh, kyber) = bundle_of(&mut bob);
        task.open_session(crate::grpc::FetchedPreKeyBundle {
            bundle: SessionBundle {
                x3dh,
                kyber,
                stale_age_secs: None,
            },
            device_id: bob_device.clone(),
            certificate: None,
        })
        .await
        .expect("we open");

        let delivery = || {
            (
                IncomingEvent::MessageReceived {
                    envelope: Default::default(),
                    message_id: "bob-m0".into(),
                    from: bob_device.clone(),
                    data: wire.clone(),
                    sender_certificate: Some(Box::new(certificate(
                        &server,
                        &bob_identity,
                        &bob_device,
                    ))),
                    envelope_session: None,
                },
                StreamMessageContext {
                    contact_id: BOB.into(),
                    message_id: "bob-m0".into(),
                    stream_cursor: Some("1000-0".into()),
                },
            )
        };
        let (event, context) = delivery();
        task.handle_stream_message(event, context).await;
        assert_eq!(
            task.storage.get_messages(BOB, 10).unwrap().len(),
            1,
            "Bob's first message is read, not dropped"
        );

        // The same delivery again — what the guard was for, in August, when a replay could tear
        // down a session — is the core's duplicate: kept once, nothing torn down.
        let (event, context) = delivery();
        task.handle_stream_message(event, context).await;
        assert_eq!(task.storage.get_messages(BOB, 10).unwrap().len(), 1);
        assert!(task.orchestrator.has_active_session(&bob_device));
    }

    /// A task that knows Bob and holds a certificate to seal with; it trusts the test server's
    /// key only when `trusted`.
    fn task_knowing_bob(trusted: bool) -> (Task, Orchestrator, String, Vec<u8>, SigningKey) {
        let (mut task, _rx) = tests::test_task_sending();
        task.certificate = Some(crate::grpc::SenderCertificate {
            bytes: Vec::new(),
            expires_at: i64::MAX,
            token_key: Vec::new(),
        });
        publish_keys(&mut task.orchestrator);
        let server = SigningKey::from_bytes(&[9u8; 32]);
        task.orchestrator.set_trusted_server_keys(if trusted {
            vec![server.verifying_key().as_bytes().to_vec()]
        } else {
            Vec::new()
        });
        let (bob, bob_device, bob_identity) = bob();
        assert!(
            task.peers
                .record(&task.storage, BOB, &bob_device, &bob_identity)
        );
        task.known_contacts.insert(BOB.into());
        (task, bob, bob_device, bob_identity, server)
    }

    fn delivery_from_bob(
        id: &str,
        wire: &[u8],
        server: &SigningKey,
        bob_device: &str,
        bob_identity: &[u8],
        cursor: &str,
    ) -> (IncomingEvent, StreamMessageContext) {
        (
            IncomingEvent::MessageReceived {
                envelope: Default::default(),
                message_id: id.into(),
                from: bob_device.into(),
                data: wire.to_vec(),
                sender_certificate: Some(Box::new(certificate(server, bob_identity, bob_device))),
                envelope_session: None,
            },
            StreamMessageContext {
                contact_id: BOB.into(),
                message_id: id.into(),
                stream_cursor: Some(cursor.into()),
            },
        )
    }

    /// Bob writes twice to a device that has never heard from him.
    fn bob_writes_twice(task: &mut Task, bob: &mut Orchestrator) -> (Vec<u8>, Vec<u8>) {
        let (x3dh, kyber) = bundle_of(&mut task.orchestrator);
        bob.reopen_session_with_bundle("device-a", x3dh, kyber, false)
            .expect("bob opens");
        let first = bob
            .encrypt_bytes_for("device-a", &crate::knst::encode_text("hello", MESSAGE))
            .expect("bob writes");
        let second = bob
            .encrypt_bytes_for(
                "device-a",
                &crate::knst::encode_text("again", "0b9e7f12-3c4d-4e5f-8a6b-7c8d9e0f1a2b"),
            )
            .expect("bob writes again");
        (first, second)
    }

    /// Bob's first message arrives before this device trusts the key that signed his
    /// certificate, and the core keeps it (`awaiting_server_key`). Until 2026-11-11 the cursor of
    /// whatever finished next — here a receipt behind it — was stored, the server trimmed up to
    /// it, and Bob's message lived only in memory: a restart lost it with no error. Now the cursor
    /// waits. Once the key is trusted, his next message opens the session, the core hands out
    /// both, and the cursor moves past all three.
    #[tokio::test]
    async fn a_message_the_core_holds_holds_the_cursor() {
        let (mut task, mut bob, bob_device, bob_identity, server) = task_knowing_bob(false);
        let (first, second) = bob_writes_twice(&mut task, &mut bob);

        // Bob's message, then a receipt, each tracked as the relay tracks them on arrival.
        task.cursor.track("bob-m0", Some("1000-0"));
        task.cursor.track_resolved(Some("1001-0"));
        let (event, context) = delivery_from_bob(
            "bob-m0",
            &first,
            &server,
            &bob_device,
            &bob_identity,
            "1000-0",
        );
        task.handle_stream_message(event, context).await;
        assert!(
            task.storage.get_messages(BOB, 10).unwrap().is_empty(),
            "the core holds it until the server's key is trusted"
        );
        assert!(task.orchestrator.pending_message_count(&bob_device) > 0);
        assert_eq!(
            task.storage.load_stream_cursor().unwrap(),
            None,
            "nothing may be trimmed while only memory holds it"
        );

        task.orchestrator
            .set_trusted_server_keys(vec![server.verifying_key().as_bytes().to_vec()]);
        task.cursor.track("bob-m1", Some("1002-0"));
        let (event, context) = delivery_from_bob(
            "bob-m1",
            &second,
            &server,
            &bob_device,
            &bob_identity,
            "1002-0",
        );
        task.handle_stream_message(event, context).await;
        assert_eq!(task.storage.get_messages(BOB, 10).unwrap().len(), 2);
        assert_eq!(
            task.storage.load_stream_cursor().unwrap().as_deref(),
            Some("1002-0"),
            "the held message was handed out in the next pass and released there"
        );
    }

    /// The same, but the key that is then trusted is not the one that signed Bob's certificates:
    /// the core gives both messages up. Nothing will read them, so they stop holding the cursor.
    #[tokio::test]
    async fn messages_the_core_gives_up_let_the_cursor_pass() {
        let (mut task, mut bob, bob_device, bob_identity, server) = task_knowing_bob(false);
        let (first, second) = bob_writes_twice(&mut task, &mut bob);

        task.cursor.track("bob-m0", Some("1000-0"));
        let (event, context) = delivery_from_bob(
            "bob-m0",
            &first,
            &server,
            &bob_device,
            &bob_identity,
            "1000-0",
        );
        task.handle_stream_message(event, context).await;
        assert_eq!(task.storage.load_stream_cursor().unwrap(), None);

        let other = SigningKey::from_bytes(&[5u8; 32]);
        task.orchestrator
            .set_trusted_server_keys(vec![other.verifying_key().as_bytes().to_vec()]);
        task.cursor.track("bob-m1", Some("1002-0"));
        let (event, context) = delivery_from_bob(
            "bob-m1",
            &second,
            &server,
            &bob_device,
            &bob_identity,
            "1002-0",
        );
        task.handle_stream_message(event, context).await;
        assert!(task.storage.get_messages(BOB, 10).unwrap().is_empty());
        assert_eq!(task.orchestrator.pending_message_count(&bob_device), 0);
        assert_eq!(
            task.storage.load_stream_cursor().unwrap().as_deref(),
            Some("1002-0")
        );
    }

    /// A message read in its own pass moves the cursor past it; the same delivery on the next
    /// connection is the core's duplicate and passes too, rather than holding the cursor.
    #[tokio::test]
    async fn a_read_message_and_its_repeat_both_let_the_cursor_pass() {
        let (mut task, mut bob, bob_device, bob_identity, server) = task_knowing_bob(true);
        let (x3dh, kyber) = bundle_of(&mut task.orchestrator);
        bob.reopen_session_with_bundle("device-a", x3dh, kyber, false)
            .expect("bob opens");
        let wire = bob
            .encrypt_bytes_for("device-a", &crate::knst::encode_text("hello", MESSAGE))
            .expect("bob writes");

        task.cursor.track("bob-m0", Some("1000-0"));
        let (event, context) = delivery_from_bob(
            "bob-m0",
            &wire,
            &server,
            &bob_device,
            &bob_identity,
            "1000-0",
        );
        task.handle_stream_message(event, context).await;
        assert_eq!(task.storage.get_messages(BOB, 10).unwrap().len(), 1);
        assert_eq!(
            task.storage.load_stream_cursor().unwrap().as_deref(),
            Some("1000-0")
        );

        task.cursor.reset();
        task.cursor.track("bob-m0", Some("1000-0"));
        task.cursor.track("later", Some("1002-0"));
        let (event, context) = delivery_from_bob(
            "bob-m0",
            &wire,
            &server,
            &bob_device,
            &bob_identity,
            "1000-0",
        );
        task.handle_stream_message(event, context).await;
        assert_eq!(task.storage.get_messages(BOB, 10).unwrap().len(), 1);
        task.cursor.resolve("later");
        assert_eq!(
            task.storage.load_stream_cursor().unwrap().as_deref(),
            Some("1002-0"),
            "the repeat did not hold the cursor"
        );
    }

    /// A message nobody can read — no handshake header, not readable on any state — is answered
    /// with a decryption error and nothing else names it. It is done with, and lets the cursor
    /// pass; held, it would stop the cursor on every connection, as one head did on iOS for three
    /// weeks in August.
    #[tokio::test]
    async fn an_unreadable_message_lets_the_cursor_pass() {
        let (mut task, mut bob, bob_device, bob_identity, server) = task_knowing_bob(true);
        let (first, _) = bob_writes_twice(&mut task, &mut bob);
        let (event, context) = delivery_from_bob(
            "bob-m0",
            &first,
            &server,
            &bob_device,
            &bob_identity,
            "1000-0",
        );
        task.handle_stream_message(event, context).await;
        assert_eq!(task.storage.get_messages(BOB, 10).unwrap().len(), 1);

        // We answer, so Bob's next message carries no handshake header.
        let reply = task
            .orchestrator
            .encrypt_bytes_for(&bob_device, &crate::knst::encode_text("hi", MESSAGE))
            .expect("we answer");
        bob.decrypt_bytes_for("device-a", &reply)
            .expect("bob reads the answer");
        let mut broken = bob
            .encrypt_bytes_for(
                "device-a",
                &crate::knst::encode_text("lost", "1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f"),
            )
            .expect("bob writes");
        let last = broken.len() - 1;
        broken[last] ^= 0x01;

        task.cursor.track("bob-m1", Some("1002-0"));
        let (event, context) = delivery_from_bob(
            "bob-m1",
            &broken,
            &server,
            &bob_device,
            &bob_identity,
            "1002-0",
        );
        task.handle_stream_message(event, context).await;
        assert_eq!(task.storage.get_messages(BOB, 10).unwrap().len(), 1);
        assert_eq!(
            task.storage.load_stream_cursor().unwrap().as_deref(),
            Some("1002-0")
        );
    }
}
