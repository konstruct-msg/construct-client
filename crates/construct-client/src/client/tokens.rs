//! Access tokens: renewed on a timer and on demand by signing in with the device key, and the
//! session re-saved with the new tokens.

use super::{AuthMsg, Client, ClientEvent, Inbox, auth::AuthSuccess};
use crate::{bridge::TokenRefreshMsg, config::Session};

impl Client {
    /// Renew now: the stream was refused (gRPC 16). A sign-in with the device key.
    pub(super) fn refresh_token_now(&self) {
        if self.current_session.is_some() {
            self.start_device_reauth();
        }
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
        match msg {
            TokenRefreshMsg::Due => {
                tracing::info!("Access token due — signing in with the device key");
                self.start_device_reauth();
            }
        }
    }

    /// Sign in with the device signing key: every renewal of the access token. Success arrives
    /// as a normal [`AuthMsg::Success`], which updates tokens, persists the session and starts
    /// the next renewal timer.
    fn start_device_reauth(&self) {
        let Some(session) = self.current_session.clone() else {
            return self.emit(ClientEvent::Notice(
                "Device re-auth failed: no session in memory".into(),
            ));
        };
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
            let _ = inbox.send(Inbox::Auth(msg));
        });
    }
}
