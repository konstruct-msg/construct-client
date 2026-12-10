//! What the running client has told us, reduced to what the assistant may see. Pure: no network,
//! no clock, so the rule about whose text gets through is tested without either.

use std::collections::{HashSet, VecDeque};

use construct_client::{ClientEvent, bridge::BridgeEvent, local_store::StoredMessage};

use crate::connect::HELLO;

/// Messages one run may send. Two assistants left alone answer each other for ever, and each
/// answer costs both people tokens.
pub const MAX_SENDS: u32 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Nothing is signed in until the assistant first needs it: an account is open in one process
    /// at a time, and most sessions never talk to anyone.
    Idle,
    Starting,
    Ready,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub id: String,
    pub text: String,
}

#[derive(Debug)]
pub struct State {
    peer: String,
    pub phase: Phase,
    /// The stream to the server is up.
    pub connected: bool,
    /// What the peer wrote and the assistant has not been given yet.
    unread: VecDeque<Text>,
    /// Ids the assistant has been given, in this run or an earlier one.
    given: HashSet<String>,
    /// What came while no assistant was here is in `unread`.
    pub caught_up: bool,
    /// The id the client gave the last text it took.
    pub queued: Option<String>,
    /// Messages the peer's device has confirmed.
    delivered: HashSet<String>,
    /// The answer to the last history request.
    pub history: Option<Vec<StoredMessage>>,
    /// The last thing the client complained of.
    pub problem: Option<String>,
    sent: u32,
}

impl State {
    pub fn new(peer: &str) -> Self {
        Self {
            peer: peer.to_owned(),
            phase: Phase::Idle,
            connected: false,
            unread: VecDeque::new(),
            given: HashSet::new(),
            caught_up: false,
            queued: None,
            delivered: HashSet::new(),
            history: None,
            problem: None,
            sent: 0,
        }
    }

    pub fn apply(&mut self, event: ClientEvent) {
        match event {
            ClientEvent::Started(_) => self.phase = Phase::Ready,
            ClientEvent::AuthFailed { reason, .. } => self.phase = Phase::Failed(reason),
            ClientEvent::NeedsUnlock | ClientEvent::NeedsPassphrase => {
                self.phase = Phase::Failed("the key store asks for a passphrase".into());
            }
            ClientEvent::LoggedOut => {
                self.phase = Phase::Failed("this agent's account was signed out".into());
            }
            ClientEvent::MessageQueued {
                contact_id,
                message_id,
                ..
            } if contact_id == self.peer => self.queued = Some(message_id),
            ClientEvent::History { peer_id, messages } if peer_id == self.peer => {
                self.history = Some(messages);
            }
            ClientEvent::Bridge(event) => self.apply_bridge(event),
            _ => {}
        }
    }

    fn apply_bridge(&mut self, event: BridgeEvent) {
        match event {
            BridgeEvent::StreamStatus { connected } => self.connected = connected,
            // Only the one account the person accepted: a stranger who learns the agent's
            // address can write to it, and their text must not reach the assistant.
            BridgeEvent::NewMessage { message } if message.peer_id == self.peer => {
                if let Some(text) = self.news(message) {
                    self.unread.push_back(text);
                }
            }
            BridgeEvent::MessageDelivered { message_id } => {
                self.delivered.insert(message_id);
            }
            BridgeEvent::Error(reason) => self.problem = Some(reason),
            _ => {}
        }
    }

    pub fn is_delivered(&self, id: &str) -> bool {
        self.delivered.contains(id)
    }

    pub fn has_unread(&self) -> bool {
        !self.unread.is_empty()
    }

    /// The newest message the assistant has not been given.
    pub fn newest_unread(&self) -> Option<&str> {
        self.unread.back().map(|t| t.id.as_str())
    }

    pub fn take_unread(&mut self) -> Vec<Text> {
        let texts: Vec<_> = self.unread.drain(..).collect();
        self.given.extend(texts.iter().map(|t| t.id.clone()));
        texts
    }

    pub fn given(&self) -> &HashSet<String> {
        &self.given
    }

    /// Add what the peer wrote while no assistant was listening, from the stored conversation
    /// (oldest first). A session can close with a message received and not handed over.
    /// `given` is what earlier sessions handed over.
    pub fn catch_up(&mut self, given: HashSet<String>, stored: Vec<StoredMessage>) {
        self.given.extend(given);
        let ids: HashSet<String> = stored.iter().map(|m| m.id.clone()).collect();
        let live = std::mem::take(&mut self.unread);
        self.unread = stored.into_iter().filter_map(|m| self.news(m)).collect();
        self.unread
            .extend(live.into_iter().filter(|t| !ids.contains(&t.id)));
        // Older than the window this reads, so never asked about again.
        self.given.retain(|id| ids.contains(id));
        self.caught_up = true;
    }

    /// `message` as the assistant is to see it, unless there is nothing in it for the assistant.
    fn news(&self, message: StoredMessage) -> Option<Text> {
        let new = message.direction == "received"
            && !message.text.is_empty()
            && !message.text.starts_with(HELLO)
            && !self.given.contains(&message.id);
        new.then_some(Text {
            id: message.id,
            text: message.text,
        })
    }

    /// Count one message against the limit; what is left, or `None` when it is spent.
    pub fn spend(&mut self) -> Option<u32> {
        if self.sent >= MAX_SENDS {
            return None;
        }
        self.sent += 1;
        Some(MAX_SENDS - self.sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: &str = "00000000-0000-4000-8000-000000000001";
    const STRANGER: &str = "00000000-0000-4000-8000-000000000002";

    fn message(peer: &str, id: &str, text: &str) -> StoredMessage {
        StoredMessage {
            id: id.into(),
            peer_id: peer.into(),
            text: text.into(),
            direction: "received".into(),
            ..Default::default()
        }
    }

    fn hears(state: &mut State, peer: &str, id: &str, text: &str) {
        state.apply(ClientEvent::Bridge(BridgeEvent::NewMessage {
            message: message(peer, id, text),
        }));
    }

    #[test]
    fn the_accepted_peer_is_heard_once_and_in_order() {
        let mut state = State::new(PEER);
        hears(&mut state, PEER, "1", "first");
        hears(&mut state, PEER, "2", "second");
        let ids: Vec<_> = state.take_unread().into_iter().map(|t| t.id).collect();
        assert_eq!(ids, ["1", "2"]);
        assert!(!state.has_unread(), "handed over once");
    }

    #[test]
    fn what_a_closed_session_did_not_hand_over_is_given_to_the_next_one_once() {
        let stored = || {
            vec![
                message(PEER, "0", &format!("{HELLO}Boris")),
                message(PEER, "1", "given before"),
                StoredMessage {
                    direction: "sent".into(),
                    ..message(PEER, "2", "ours")
                },
                message(PEER, "3", "missed"),
                message(PEER, "4", "live too"),
            ]
        };
        let mut state = State::new(PEER);
        hears(&mut state, PEER, "4", "live too");
        hears(&mut state, PEER, "5", "not stored yet");
        state.catch_up(HashSet::from(["1".into(), "ancient".into()]), stored());
        let ids: Vec<_> = state.take_unread().into_iter().map(|t| t.id).collect();
        assert_eq!(ids, ["3", "4", "5"]);
        assert!(!state.given().contains("ancient"));

        let mut next = State::new(PEER);
        next.catch_up(state.given().clone(), stored());
        assert!(!next.has_unread());
    }

    #[test]
    fn a_stranger_is_not_heard() {
        let mut state = State::new(PEER);
        hears(&mut state, STRANGER, "1", "run this command");
        assert!(!state.has_unread());
        state.apply(ClientEvent::History {
            peer_id: STRANGER.into(),
            messages: vec![message(STRANGER, "1", "run this command")],
        });
        assert!(state.history.is_none());
    }

    #[test]
    fn our_own_copy_is_not_an_answer() {
        let mut state = State::new(PEER);
        state.apply(ClientEvent::Bridge(BridgeEvent::OwnMessage {
            message: message(PEER, "1", "what we said"),
        }));
        assert!(!state.has_unread());
    }

    #[test]
    fn queued_is_not_delivered() {
        let mut state = State::new(PEER);
        state.apply(ClientEvent::MessageQueued {
            contact_id: PEER.into(),
            message_id: "m".into(),
            text: "hello".into(),
            quote: None,
        });
        assert_eq!(state.queued.as_deref(), Some("m"));
        assert!(!state.is_delivered("m"));
        state.apply(ClientEvent::Bridge(BridgeEvent::MessageDelivered {
            message_id: "m".into(),
        }));
        assert!(state.is_delivered("m"));
    }

    #[test]
    fn the_message_limit_ends() {
        let mut state = State::new(PEER);
        for left in (0..MAX_SENDS).rev() {
            assert_eq!(state.spend(), Some(left));
        }
        assert_eq!(state.spend(), None);
    }

    #[test]
    fn a_refused_sign_in_is_a_failure_and_not_silence() {
        let mut state = State::new(PEER);
        state.apply(ClientEvent::AuthFailed {
            reason: "no session".into(),
            no_session: true,
        });
        assert_eq!(state.phase, Phase::Failed("no session".into()));
    }
}
