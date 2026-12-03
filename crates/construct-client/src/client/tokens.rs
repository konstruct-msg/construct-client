//! Access tokens: renewed on a timer and on demand by signing in with the device key, and the
//! session re-saved with the new tokens.

use tokio::sync::oneshot;

use super::{AuthMsg, Client, ClientEvent, Inbox, auth::AuthSuccess};
use crate::{bridge::TokenRefreshMsg, config::Session};

/// One sign-in at a time, and everyone who asked for it told how it went. The stream's refusal,
/// the timer and every refused call may ask at once; each of them gets the one sign-in.
#[derive(Default)]
pub(super) struct Reauth {
    running: bool,
    waiting: Vec<oneshot::Sender<bool>>,
}

impl Reauth {
    /// Ask for a sign-in, to be told on `answer` whether a token from it is in place. True when
    /// none is running yet, so the caller starts one.
    pub(super) fn ask(&mut self, answer: Option<oneshot::Sender<bool>>) -> bool {
        self.waiting.extend(answer);
        !std::mem::replace(&mut self.running, true)
    }

    /// The sign-in landed, its token taken in (or not): tell everyone who asked.
    pub(super) fn landed(&mut self, renewed: bool) {
        self.running = false;
        for answer in self.waiting.drain(..) {
            let _ = answer.send(renewed);
        }
    }
}

/// A timer is for the token it was set for. Each sign-in sets a new one, so the timer of a token
/// a refused call already replaced must not sign in again: before, every such sign-in left one
/// more timer running.
pub(super) fn due_for_held_token(msg: &TokenRefreshMsg, held: Option<&Session>) -> bool {
    let TokenRefreshMsg::Due { expires_at } = msg;
    held.is_some_and(|session| session.expires_at == *expires_at)
}

impl Client {
    /// Renew now: the stream was refused (gRPC 16). A sign-in with the device key.
    pub(super) fn refresh_token_now(&mut self) {
        if self.current_session.is_some() {
            self.start_device_reauth(None);
        }
    }

    /// A call the server refused for its token asks for a new one (`GrpcClient::unary`).
    pub(super) fn renew_token(&mut self, answer: oneshot::Sender<bool>) {
        if self.current_session.is_none() {
            let _ = answer.send(false);
            return;
        }
        self.start_device_reauth(Some(answer));
    }

    pub(super) fn start_token_refresh(&self, session: &Session) {
        let inbox = self.inbox.clone();
        let mut rx = crate::bridge::spawn_token_refresh(session.expires_at);
        tokio::spawn(async move {
            if let Some(msg) = rx.recv().await {
                let _ = inbox.send(Inbox::TokenRefresh(msg));
            }
        });
    }

    /// The renewal timer fired.
    pub(super) fn apply_token_refresh(&mut self, msg: TokenRefreshMsg) {
        if !due_for_held_token(&msg, self.current_session.as_ref()) {
            return tracing::debug!("renewal timer of a token already replaced");
        }
        tracing::info!("Access token due — signing in with the device key");
        self.start_device_reauth(None);
    }

    /// The device-key sign-in landed: take it in like any other, then answer who waited for it.
    pub(super) fn reauth_landed(&mut self, msg: AuthMsg) {
        let renewed = matches!(msg, AuthMsg::Success(_));
        self.apply_auth(msg);
        self.reauth.landed(renewed);
    }

    /// Sign in with the device signing key: every renewal of the access token. It lands as
    /// [`Inbox::Reauth`] and is taken in as a normal [`AuthMsg::Success`], which updates tokens,
    /// persists the session and starts the next renewal timer. One at a time ([`Reauth`]).
    fn start_device_reauth(&mut self, answer: Option<oneshot::Sender<bool>>) {
        let Some(session) = self.current_session.clone() else {
            if let Some(answer) = answer {
                let _ = answer.send(false);
            }
            return self.emit(ClientEvent::Notice(
                "Device re-auth failed: no session in memory".into(),
            ));
        };
        if !self.reauth.ask(answer) {
            return;
        }
        let inbox = self.inbox.clone();
        let grpc = self.grpc.clone();
        tokio::spawn(async move {
            let before = crate::grpc::route::current();
            let msg = match crate::auth::authenticate_saved_session(session, &grpc).await {
                Ok(result) => {
                    let full = result
                        .session
                        .clone()
                        .expect("authenticate_saved_session always returns session");
                    AuthMsg::Success(Box::new(AuthSuccess {
                        user_id: result.user_id,
                        device_id: result.device_id,
                        access_token: result.access_token,
                        full_session: full.clone(),
                        pending_save: Some(full),
                        key_record: None,
                        link_cursor: None,
                        username: None,
                    }))
                }
                Err(e) => {
                    let direct =
                        super::auth::direct_throughout(before, crate::grpc::route::current());
                    super::auth::auth_failure(&e, direct, format!("Device re-auth failed: {e}"))
                }
            };
            let _ = inbox.send(Inbox::Reauth(msg));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mutations that redden it: start a second sign-in while one runs; forget a waiter; answer
    /// `true` for a failed sign-in; stay "running" after it landed.
    #[test]
    fn one_sign_in_answers_everyone_who_asked() {
        let mut reauth = Reauth::default();
        let (a, mut a_rx) = oneshot::channel();
        let (b, mut b_rx) = oneshot::channel();
        assert!(reauth.ask(Some(a)), "the first ask starts it");
        assert!(!reauth.ask(None), "the stream's ask joins it");
        assert!(!reauth.ask(Some(b)), "a refused call joins it");
        reauth.landed(true);
        assert_eq!(a_rx.try_recv(), Ok(true));
        assert_eq!(b_rx.try_recv(), Ok(true));

        let (c, mut c_rx) = oneshot::channel();
        assert!(
            reauth.ask(Some(c)),
            "after it landed, the next ask starts another"
        );
        reauth.landed(false);
        assert_eq!(c_rx.try_recv(), Ok(false));
    }

    /// Mutation that reddens it: ignore the expiry the timer was set for.
    #[test]
    fn a_timer_signs_in_only_for_the_token_it_was_set_for() {
        let session = |expires_at| Session {
            signing_key_hex: String::new(),
            identity_key_hex: String::new(),
            device_id: String::new(),
            user_id: String::new(),
            access_token: String::new(),
            refresh_token: String::new(),
            expires_at,
            spk_key_hex: String::new(),
            spk_sig_hex: String::new(),
        };
        let due = TokenRefreshMsg::Due { expires_at: 100 };
        assert!(due_for_held_token(&due, Some(&session(100))));
        assert!(
            !due_for_held_token(&due, Some(&session(200))),
            "a sign-in replaced that token"
        );
        assert!(!due_for_held_token(&due, None), "signed out");
    }
}
