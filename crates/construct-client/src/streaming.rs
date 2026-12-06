//! Message streaming over the gRPC MessageStream.
//!
//! Screens never see h3; they send [`StreamCmd`] and receive [`StreamEvent`].
//! This worker reconnects the bidi stream on the shared [`GrpcClient`].

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message;
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, info, warn};

use crate::grpc::framing::{decode_frame, encode_frame};
use crate::grpc::{GrpcClient, open_message_stream};
use crate::local_store::LocalStore;
use crate::proto::core::v1::{Envelope, envelope::MessageIdType};
use crate::proto::services::v1::{
    Heartbeat, MessageStreamRequest, MessageStreamResponse, SubscribeRequest,
    message_stream_request, message_stream_response,
};
use construct_core::rule_state::stream_cursor;

pub(crate) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);

/// Commands sent **to** the stream handler from the app.
#[derive(Debug)]
pub enum StreamCmd {
    Subscribe(Vec<String>, Option<String>),
    #[allow(dead_code)]
    Close,
    Shutdown,
}

/// Events sent **from** the stream handler to the app.
#[derive(Debug)]
pub enum StreamEvent {
    Message {
        envelope: Box<Envelope>,
        stream_cursor: Option<String>,
    },
    Ack {
        message_id: String,
        stream_cursor: Option<String>,
    },
    Heartbeat {
        timestamp: i64,
        server_timestamp: i64,
        stream_cursor: Option<String>,
    },
    StreamError {
        message_id: String,
        error_code: i32,
        error_message: String,
        retryable: bool,
        retry_after_ms: Option<i64>,
        stream_cursor: Option<String>,
    },
    Connected,
    Disconnected,
    Reconnecting {
        attempt: u32,
        delay: Duration,
    },
    /// Stream rejected the bearer token (gRPC 16). Do not wipe keys.
    AuthRequired,
    /// The mailbox lost messages after our cursor before we collected them; sent once per
    /// stream, before the first delivery (`crate::mailbox_gap`).
    MailboxGap(crate::mailbox_gap::Report),
}

/// The stream resume cursor: shared by the relay (which tracks each frame in the order it
/// arrives), the orchestrator (which resolves it once handled) and the worker (which resumes from
/// the stored one). The rule is the core's (`construct_rules::stream_cursor`, as iOS and Android):
/// the cursor never moves past an entry that has not reached a durable end, since the server
/// trims its queue up to it. Until 2026-11-11 this kept a map from message to cursor and stored
/// the cursor of whichever message finished last — past one still waiting for its session.
#[derive(Clone)]
pub struct CursorTracker {
    storage: LocalStore,
    committed: Arc<Mutex<Option<String>>>,
    entries: Arc<Mutex<stream_cursor::Tracker>>,
}

/// The id a stream entry is tracked under: the envelope's message id, or its cursor when it has
/// none (a group message). The relay and the orchestrator name an entry the same way.
pub fn stream_entry_id(envelope: &Envelope, stream_cursor: Option<&str>) -> Option<String> {
    let id = match &envelope.message_id_type {
        Some(MessageIdType::MessageId(id)) if !id.is_empty() => id.as_str(),
        _ => stream_cursor?,
    };
    (!id.is_empty()).then(|| id.to_string())
}

impl CursorTracker {
    pub fn load(storage: &LocalStore) -> Self {
        let committed = storage.load_stream_cursor().ok().flatten();
        Self {
            storage: storage.clone(),
            committed: Arc::new(Mutex::new(committed)),
            entries: Arc::default(),
        }
    }

    pub fn committed(&self) -> Option<String> {
        self.committed.lock().map(|g| g.clone()).ok().flatten()
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, stream_cursor::Tracker> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new connection: what had not moved the cursor is delivered again and tracked again.
    pub fn reset(&self) {
        self.entries().reset();
    }

    /// A frame that carries something to handle, in the order it arrived.
    pub fn track(&self, entry_id: &str, cursor: Option<&str>) {
        if let Some(cursor) = cursor {
            self.entries().track(entry_id, cursor, now_ms());
        }
    }

    /// A frame with nothing to keep (an ack): in line, already resolved.
    pub fn track_resolved(&self, cursor: Option<&str>) {
        let Some(cursor) = cursor else {
            return;
        };
        let moved = self.entries().track_resolved(cursor, now_ms());
        self.persist(moved);
    }

    /// A tracked entry reached its end: kept, applied, or given up.
    pub fn resolve(&self, entry_id: &str) {
        let moved = self.entries().resolve(entry_id);
        self.persist(moved);
    }

    fn persist(&self, cursor: Option<String>) {
        let Some(cursor) = cursor else {
            return;
        };
        if self.storage.save_stream_cursor(&cursor).unwrap_or(false)
            && let Ok(mut committed) = self.committed.lock()
        {
            *committed = Some(cursor);
        }
    }
}

// Update the disclosure gate before queueing an event for the engine or UI.
struct StreamEvents {
    tx: mpsc::Sender<StreamEvent>,
    access: Option<crate::linked_profile::ReadAccess>,
}

impl StreamEvents {
    async fn send(&self, event: StreamEvent) -> Result<(), mpsc::error::SendError<StreamEvent>> {
        if let Some(access) = &self.access {
            access.observe(&event);
        }
        self.tx.send(event).await.inspect_err(|_| {
            if let Some(access) = &self.access {
                access.close();
            }
        })
    }
}

pub(crate) fn spawn_stream_worker(
    client: GrpcClient,
    subscribed_users: Vec<String>,
    cursor: CursorTracker,
    access: Option<crate::linked_profile::ReadAccess>,
) -> (mpsc::Sender<StreamCmd>, mpsc::Receiver<StreamEvent>) {
    let (cmd_tx, cmd_rx) = mpsc::channel::<StreamCmd>(64);
    let (tx, event_rx) = mpsc::channel::<StreamEvent>(256);
    let event_tx = StreamEvents { tx, access };

    tokio::spawn(async move {
        if let Err(e) = run_worker(client, subscribed_users, cursor, cmd_rx, &event_tx).await {
            warn!("stream worker exited: {e:#}");
        }
        let _ = event_tx.send(StreamEvent::Disconnected).await;
    });

    (cmd_tx, event_rx)
}

async fn run_worker(
    client: GrpcClient,
    mut subscribed_users: Vec<String>,
    cursor: CursorTracker,
    mut cmd_rx: mpsc::Receiver<StreamCmd>,
    event_tx: &StreamEvents,
) -> anyhow::Result<()> {
    let mut attempt: u32 = 0;

    loop {
        match cmd_rx.try_recv() {
            Ok(StreamCmd::Shutdown | StreamCmd::Close)
            | Err(mpsc::error::TryRecvError::Disconnected) => {
                return Ok(());
            }
            Ok(StreamCmd::Subscribe(ids, _)) => subscribed_users = ids,
            Err(mpsc::error::TryRecvError::Empty) => {}
        }

        // A new connection only after a failed one: the first open shares the connection the
        // unary calls are on, and dropping it under them broke them.
        if attempt > 0 {
            client.invalidate_h3().await;
        }
        // A new connection resumes from the stored cursor; what had not moved it comes again.
        cursor.reset();
        let since = cursor.committed();
        let disruptions = crate::grpc::route::disruptions();
        let (frame_tx, mut frame_rx) = mpsc::unbounded_channel();
        let open = open_message_stream(&client, subscribed_users.clone(), since, move |frame| {
            let _ = frame_tx.send(frame);
        })
        .await;

        let stream = match open {
            Ok(s) => s,
            Err(e) if e.is_unauthenticated() => {
                warn!("MessageStream unauthenticated — not wiping keys");
                let _ = event_tx.send(StreamEvent::AuthRequired).await;
                if wait_backoff(&mut cmd_rx, &mut subscribed_users, event_tx, &mut attempt).await? {
                    return Ok(());
                }
                continue;
            }
            Err(e) => {
                warn!("MessageStream open failed: {e}");
                use construct_core::rule_state::transport_route::StreamFailure;
                if crate::grpc::route::stream_failure_counts(&e) {
                    let failure = if e.to_string().contains("timed out") {
                        StreamFailure::OpenTimeout
                    } else {
                        StreamFailure::TransportUnknown
                    };
                    crate::grpc::route::report(
                        crate::grpc::route::Report::StreamFailed { failure },
                        disruptions,
                    );
                }
                if wait_backoff(&mut cmd_rx, &mut subscribed_users, event_tx, &mut attempt).await? {
                    return Ok(());
                }
                continue;
            }
        };

        attempt = 0;
        let _ = event_tx.send(StreamEvent::Connected).await;
        info!("message stream connected");
        crate::grpc::route::report(crate::grpc::route::Report::StreamOpened, disruptions);

        let mut live = true;
        if let Err(e) = stream.send_frame(encode_heartbeat_frame()).await {
            warn!("MessageStream heartbeat failed: {e}");
            live = false;
        }
        let mut heartbeat_tick =
            tokio::time::interval_at(Instant::now() + HEARTBEAT_INTERVAL, HEARTBEAT_INTERVAL);
        heartbeat_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        while live {
            tokio::select! {
                _ = heartbeat_tick.tick() => {
                    if let Err(e) = stream.send_frame(encode_heartbeat_frame()).await {
                        warn!("MessageStream heartbeat failed: {e}");
                        live = false;
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(StreamCmd::Subscribe(ids, sub_cursor)) => {
                            subscribed_users = ids.clone();
                            let req = MessageStreamRequest {
                                request: Some(message_stream_request::Request::Subscribe(
                                    SubscribeRequest {
                                        conversation_ids: ids,
                                        since_cursor: sub_cursor,
                                        include_presence: false,
                                    },
                                )),
                                request_id: uuid::Uuid::new_v4().to_string(),
                                attempt_id: None,
                            };
                            if let Err(e) = stream
                                .send_frame(encode_frame(&req.encode_to_vec()))
                                .await
                            {
                                warn!("stream subscribe failed: {e}");
                                live = false;
                            }
                        }
                        Some(StreamCmd::Close | StreamCmd::Shutdown) | None => {
                            return Ok(());
                        }
                    }
                }
                frame = frame_rx.recv() => {
                    let Some(frame) = frame else {
                        live = false;
                        continue;
                    };
                    dispatch_incoming(frame, event_tx).await;
                }
            }
        }

        drop(stream);
        // The loop leaves only when the stream died under us (a command returns instead).
        crate::grpc::route::report(
            crate::grpc::route::Report::StreamFailed {
                failure:
                    construct_core::rule_state::transport_route::StreamFailure::MidSessionUnknown,
            },
            disruptions,
        );
        let _ = event_tx.send(StreamEvent::Disconnected).await;
        if wait_backoff(&mut cmd_rx, &mut subscribed_users, event_tx, &mut attempt).await? {
            return Ok(());
        }
    }
}

fn encode_heartbeat_frame() -> bytes::Bytes {
    let req = MessageStreamRequest {
        request: Some(message_stream_request::Request::Heartbeat(Heartbeat {
            timestamp: now_ms(),
        })),
        request_id: uuid::Uuid::new_v4().to_string(),
        attempt_id: None,
    };
    encode_frame(&req.encode_to_vec())
}

fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_millis() as i64,
        Err(_) => 0,
    }
}

/// Sleep with backoff, draining cmds. `true` means the worker should exit.
async fn wait_backoff(
    cmd_rx: &mut mpsc::Receiver<StreamCmd>,
    subscribed_users: &mut Vec<String>,
    event_tx: &StreamEvents,
    attempt: &mut u32,
) -> anyhow::Result<bool> {
    let delay = backoff_delay(*attempt);
    let _ = event_tx
        .send(StreamEvent::Reconnecting {
            attempt: *attempt + 1,
            delay,
        })
        .await;
    *attempt = attempt.saturating_add(1);

    tokio::select! {
        _ = tokio::time::sleep(delay) => Ok(false),
        cmd = cmd_rx.recv() => match cmd {
            Some(StreamCmd::Shutdown | StreamCmd::Close) | None => Ok(true),
            Some(StreamCmd::Subscribe(ids, _)) => {
                *subscribed_users = ids;
                Ok(false)
            }
        },
    }
}

pub(crate) fn backoff_base_secs(attempt: u32) -> u64 {
    (1u64 << attempt.min(6)).min(60)
}

fn backoff_delay(attempt: u32) -> Duration {
    let base = backoff_base_secs(attempt) as f64;
    let jitter = base * 0.2 * (rand::random::<f64>() * 2.0 - 1.0);
    Duration::from_secs_f64((base + jitter).max(0.2))
}

async fn dispatch_incoming(frame: bytes::Bytes, event_tx: &StreamEvents) {
    let (msg, _) = match decode_frame(frame) {
        Ok(decoded) => decoded,
        Err(e) => {
            warn!("MessageStream frame decode failed: {e}");
            return;
        }
    };
    let resp = match MessageStreamResponse::decode(msg.as_ref()) {
        Ok(resp) => resp,
        Err(e) => {
            warn!("MessageStream response decode failed: {e}");
            return;
        }
    };
    let stream_cursor = resp.stream_cursor.clone();
    match resp.response {
        Some(message_stream_response::Response::Message(envelope)) => {
            log_incoming_envelope(&envelope, stream_cursor.as_deref());
            let _ = event_tx
                .send(StreamEvent::Message {
                    envelope: Box::new(envelope),
                    stream_cursor,
                })
                .await;
        }
        Some(message_stream_response::Response::Ack(ack)) => {
            info!(
                message_id = %ack.message_id,
                message_number = ack.message_number,
                delivery_count = ack.delivery_count,
                stream_cursor = ?stream_cursor,
                "MessageStream ack"
            );
            let _ = event_tx
                .send(StreamEvent::Ack {
                    message_id: ack.message_id,
                    stream_cursor,
                })
                .await;
        }
        Some(message_stream_response::Response::HeartbeatAck(ack)) => {
            info!(
                timestamp = ack.timestamp,
                server_timestamp = ack.server_timestamp,
                stream_cursor = ?stream_cursor,
                "MessageStream heartbeat ack"
            );
            let _ = event_tx
                .send(StreamEvent::Heartbeat {
                    timestamp: ack.timestamp,
                    server_timestamp: ack.server_timestamp,
                    stream_cursor,
                })
                .await;
        }
        Some(message_stream_response::Response::Error(error)) => {
            warn!(
                message_id = %error.message_id,
                error_code = error.error_code,
                retryable = error.retryable,
                retry_after_ms = ?error.retry_after_ms,
                stream_cursor = ?stream_cursor,
                "MessageStream error: {}",
                error.error_message
            );
            let _ = event_tx
                .send(StreamEvent::StreamError {
                    message_id: error.message_id,
                    error_code: error.error_code,
                    error_message: error.error_message,
                    retryable: error.retryable,
                    retry_after_ms: error.retry_after_ms,
                    stream_cursor,
                })
                .await;
        }
        Some(message_stream_response::Response::MailboxGap(gap)) => {
            // Messages trimmed from the mailbox after our cursor are gone; the server knows only
            // the interval (decisions/mailbox-gap-is-reported.md). The person is told.
            warn!(
                after_cursor = %gap.after_cursor,
                resumes_at = %gap.resumes_at,
                "MessageStream mailbox gap: undelivered messages were trimmed"
            );
            let _ = event_tx
                .send(StreamEvent::MailboxGap(crate::mailbox_gap::Report {
                    after_cursor: gap.after_cursor,
                    resumes_at: gap.resumes_at,
                }))
                .await;
        }
        Some(message_stream_response::Response::Receipt(_)) => {
            debug!("MessageStream receipt ignored");
        }
        Some(message_stream_response::Response::Typing(_)) => {
            debug!("MessageStream typing indicator ignored");
        }
        Some(message_stream_response::Response::Presence(_)) => {
            debug!("MessageStream presence update ignored");
        }
        Some(message_stream_response::Response::P2pHandoff(_)) => {
            debug!("MessageStream P2P handoff ignored");
        }
        None => warn!("MessageStream response missing response oneof"),
    }
}

fn log_incoming_envelope(envelope: &Envelope, stream_cursor: Option<&str>) {
    info!(
        message_id = %envelope_message_id(envelope),
        sender = %envelope
            .sender
            .as_ref()
            .map(|sender| sender.user_id.as_str())
            .unwrap_or(""),
        recipient = %envelope
            .recipient
            .as_ref()
            .map(|recipient| recipient.user_id.as_str())
            .unwrap_or(""),
        content_type = envelope.content_type,
        payload_len = envelope.encrypted_payload.len(),
        has_sealed_sender = envelope.sealed_sender.is_some(),
        stream_cursor = ?stream_cursor,
        "MessageStream incoming envelope"
    );
}

fn envelope_message_id(envelope: &Envelope) -> &str {
    match &envelope.message_id_type {
        Some(MessageIdType::MessageId(id)) => id,
        Some(MessageIdType::GroupMessageId(_)) | None => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::services::v1::{HeartbeatAck, MailboxGap, MessageError};

    #[tokio::test]
    async fn dispatch_routes_mailbox_gap() {
        let (tx, mut event_rx) = mpsc::channel::<StreamEvent>(1);
        let event_tx = StreamEvents { tx, access: None };
        let resp = MessageStreamResponse {
            response: Some(message_stream_response::Response::MailboxGap(MailboxGap {
                after_cursor: "1700000000000-0".to_string(),
                resumes_at: "1700000600000-0".to_string(),
            })),
            ..Default::default()
        };

        dispatch_incoming(encode_frame(&resp.encode_to_vec()), &event_tx).await;

        match event_rx.try_recv() {
            Ok(StreamEvent::MailboxGap(report)) => {
                assert_eq!(report.after_cursor, "1700000000000-0");
                assert_eq!(report.resumes_at, "1700000600000-0");
            }
            other => panic!("expected a mailbox gap, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn dispatch_closes_disclosure_before_waiting_for_a_full_event_queue() {
        let access = crate::linked_profile::ReadAccess::new("account", "device");
        let (tx, mut rx) = mpsc::channel::<StreamEvent>(1);
        let sink = StreamEvents {
            tx,
            access: Some(access.clone()),
        };

        let heartbeat = MessageStreamResponse {
            response: Some(message_stream_response::Response::HeartbeatAck(
                HeartbeatAck {
                    timestamp: 1,
                    server_timestamp: 2,
                },
            )),
            ..Default::default()
        };
        dispatch_incoming(encode_frame(&heartbeat.encode_to_vec()), &sink).await;
        assert!(access.require_stream().is_ok());

        let gap = MessageStreamResponse {
            response: Some(message_stream_response::Response::MailboxGap(MailboxGap {
                after_cursor: "1-0".into(),
                resumes_at: "2-0".into(),
            })),
            ..Default::default()
        };
        let delivery = dispatch_incoming(encode_frame(&gap.encode_to_vec()), &sink);
        tokio::pin!(delivery);
        tokio::select! {
            biased;
            () = &mut delivery => panic!("gap must not fit in the full event queue"),
            () = std::future::ready(()) => {}
        }
        assert!(
            access.require_stream().is_err(),
            "pending delivery must not delay denial"
        );
        assert!(matches!(rx.try_recv(), Ok(StreamEvent::Heartbeat { .. })));
        delivery.await;
        assert!(matches!(rx.try_recv(), Ok(StreamEvent::MailboxGap(_))));
    }

    #[test]
    fn backoff_caps_at_sixty() {
        let seq: Vec<u64> = (0..10).map(backoff_base_secs).collect();
        assert_eq!(&seq[..7], &[1, 2, 4, 8, 16, 32, 60]);
        assert!(seq[7..].iter().all(|&s| s == 60));
    }

    #[tokio::test]
    async fn shutdown_aborts_backoff() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<StreamCmd>(4);
        let (tx, mut event_rx) = mpsc::channel::<StreamEvent>(4);
        let event_tx = StreamEvents { tx, access: None };
        let mut ids = Vec::new();
        let mut attempt = 6; // 60s without interrupt
        let wait = wait_backoff(&mut cmd_rx, &mut ids, &event_tx, &mut attempt);
        cmd_tx.send(StreamCmd::Shutdown).await.unwrap();
        let exit = tokio::time::timeout(Duration::from_millis(500), wait)
            .await
            .expect("shutdown should not wait the full backoff")
            .expect("wait_backoff result");
        assert!(exit);
        assert!(matches!(
            event_rx.try_recv(),
            Ok(StreamEvent::Reconnecting { .. })
        ));
    }

    #[test]
    fn heartbeat_frame_encodes_stream_heartbeat_request() {
        let frame = encode_heartbeat_frame();
        let (msg, _) = decode_frame(frame).expect("heartbeat frame should decode");
        let req =
            MessageStreamRequest::decode(msg.as_ref()).expect("heartbeat request should decode");

        match req.request {
            Some(message_stream_request::Request::Heartbeat(heartbeat)) => {
                assert!(heartbeat.timestamp > 0);
            }
            other => panic!("expected heartbeat request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn dispatch_routes_heartbeat_ack() {
        let (tx, mut event_rx) = mpsc::channel::<StreamEvent>(1);
        let event_tx = StreamEvents { tx, access: None };
        let resp = MessageStreamResponse {
            response: Some(message_stream_response::Response::HeartbeatAck(
                HeartbeatAck {
                    timestamp: 10,
                    server_timestamp: 20,
                },
            )),
            stream_cursor: Some("cursor-1".to_string()),
            ..Default::default()
        };

        dispatch_incoming(encode_frame(&resp.encode_to_vec()), &event_tx).await;

        match event_rx.try_recv() {
            Ok(StreamEvent::Heartbeat {
                timestamp,
                server_timestamp,
                stream_cursor,
            }) => {
                assert_eq!(timestamp, 10);
                assert_eq!(server_timestamp, 20);
                assert_eq!(stream_cursor.as_deref(), Some("cursor-1"));
            }
            other => panic!("expected heartbeat event, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn dispatch_routes_stream_error() {
        let (tx, mut event_rx) = mpsc::channel::<StreamEvent>(1);
        let event_tx = StreamEvents { tx, access: None };
        let resp = MessageStreamResponse {
            response: Some(message_stream_response::Response::Error(MessageError {
                message_id: "msg-1".to_string(),
                error_code: 7,
                error_message: "denied".to_string(),
                retryable: true,
                retry_after_ms: Some(500),
            })),
            stream_cursor: Some("cursor-2".to_string()),
            ..Default::default()
        };

        dispatch_incoming(encode_frame(&resp.encode_to_vec()), &event_tx).await;

        match event_rx.try_recv() {
            Ok(StreamEvent::StreamError {
                message_id,
                error_code,
                error_message,
                retryable,
                retry_after_ms,
                stream_cursor,
            }) => {
                assert_eq!(message_id, "msg-1");
                assert_eq!(error_code, 7);
                assert_eq!(error_message, "denied");
                assert!(retryable);
                assert_eq!(retry_after_ms, Some(500));
                assert_eq!(stream_cursor.as_deref(), Some("cursor-2"));
            }
            other => panic!("expected stream error event, got {other:?}"),
        }
    }
}
