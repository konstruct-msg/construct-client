//! Access tokens: renewed on a timer and on demand by signing in with the device key, and the
//! session re-saved with the new tokens. When to renew, and whether a refusal starts a sign-in, is
//! the core's `access_renewal` rule, the same on iOS and Android; this module does what it says.

use construct_core::rule_state::access_renewal::{self, Ask, SignInOutcome};
use tokio::sync::oneshot;

use super::{AuthMsg, Client, Inbox, auth::AuthSuccess};
use crate::{bridge::TokenRefreshMsg, config::Session};

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl Client {
    /// Renew now: the stream was refused (gRPC 16) with the token held.
    pub(super) fn refresh_token_now(&mut self) {
        self.ask_renewal(true, None);
    }

    /// A call the server refused for `refused` asks for another token (`GrpcClient::unary`).
    pub(super) fn renew_token(&mut self, refused: String, answer: oneshot::Sender<bool>) {
        // The token calls carry, not this client's copy of it: the one the server refused.
        let held_is_the_refused = self.grpc.auth_headers().0.as_deref() == Some(refused.as_str());
        self.ask_renewal(held_is_the_refused, Some(answer));
    }

    /// The renewal timer fired: for the token held, a renewal; for one replaced since, nothing.
    pub(super) fn apply_token_refresh(&mut self, msg: TokenRefreshMsg) {
        let TokenRefreshMsg::Due { expires_at } = msg;
        let held = self.current_session.as_ref().map(|s| s.expires_at);
        if !access_renewal::timer_is_for_held_token(expires_at, held) {
            return tracing::debug!("renewal timer of a token already replaced");
        }
        tracing::info!("Access token due — signing in with the device key");
        self.ask_renewal(true, None);
    }

    /// A renewal is wanted; the rule says whether this one starts a sign-in, joins the running
    /// one, finds the token already replaced, or holds.
    fn ask_renewal(&mut self, held_is_the_refused: bool, answer: Option<oneshot::Sender<bool>>) {
        let Some(session) = self.current_session.clone() else {
            if let Some(answer) = answer {
                let _ = answer.send(false);
            }
            return;
        };
        let route = crate::grpc::route::current().1;
        match self
            .renewal
            .ask(held_is_the_refused, now_secs() * 1000, route)
        {
            Ask::AlreadyReplaced => {
                if let Some(answer) = answer {
                    let _ = answer.send(true);
                }
            }
            Ask::Hold => {
                tracing::info!("token refused again within a minute of a sign-in: held");
                if let Some(answer) = answer {
                    let _ = answer.send(false);
                }
            }
            Ask::Join => self.renewal_waiters.extend(answer),
            Ask::Start => {
                // A new sign-in must not authorize output which began on the old session.
                if let Some(access) = &self.linked_access {
                    access.close();
                }
                self.renewal_waiters.extend(answer);
                self.start_device_reauth(session);
            }
        }
    }

    /// Wake for the token expiring at `expires_at` in `in_secs`.
    fn set_renewal_timer(&self, expires_at: i64, in_secs: u64) {
        let inbox = self.inbox.clone();
        let mut rx = crate::bridge::spawn_token_refresh(expires_at, in_secs);
        tokio::spawn(async move {
            if let Some(msg) = rx.recv().await {
                let _ = inbox.send(Inbox::TokenRefresh(msg));
            }
        });
    }

    pub(super) fn start_token_refresh(&self, session: &Session) {
        let in_secs = access_renewal::renew_in_secs(Some(session.expires_at), now_secs());
        self.set_renewal_timer(session.expires_at, in_secs);
    }

    /// The device-key sign-in landed: take it in like any other, answer who waited for it, and
    /// after a failure wake again when the rule says. A success sets its own timer
    /// (`apply_auth_success`); an erased device has nothing left to renew.
    pub(super) fn reauth_landed(&mut self, msg: AuthMsg) {
        let outcome = match &msg {
            AuthMsg::Success(success) => SignInOutcome::Renewed {
                expires_at: success.full_session.expires_at,
            },
            AuthMsg::Removed => SignInOutcome::Erased,
            AuthMsg::Failure(_) => SignInOutcome::Failed,
        };
        self.apply_auth(msg);
        self.renewal.landed();
        let renewed = matches!(outcome, SignInOutcome::Renewed { .. });
        for answer in self.renewal_waiters.drain(..) {
            let _ = answer.send(renewed);
        }
        if outcome == SignInOutcome::Failed
            && let Some(held) = self.current_session.as_ref().map(|s| s.expires_at)
            && let Some(in_secs) = access_renewal::next_renewal_in_secs(outcome, now_secs())
        {
            self.set_renewal_timer(held, in_secs);
        }
    }

    /// Sign in with the device signing key: every renewal of the access token. It lands as
    /// [`Inbox::Reauth`] and is taken in as a normal [`AuthMsg::Success`], which updates tokens,
    /// persists the session and starts the next renewal timer. Started only by [`Self::ask_renewal`].
    fn start_device_reauth(&self, session: Session) {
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
