//! Data minimization at the store boundary. The caller owns authorization and liveness;
//! neither a contact row nor a successful local read is a grant to an MCP host.
use anyhow::{Result, ensure};
use construct_store::payload::Payload;

use super::LocalStore;

/// Untrusted peer-authored text. No keys, quote previews, receipts, timestamps or attachments.
#[derive(Debug, PartialEq, Eq)]
pub struct IncomingText {
    pub message_id: String,
    pub peer_id: String,
    pub text: String,
}

/// A bounded recent transcript window, not a cursor or a complete inbox.
pub const INCOMING_TEXT_WINDOW: u32 = 10;

impl LocalStore {
    /// Read at most `limit` eligible incoming texts from the latest ten rows of this chat.
    /// Oldest first, repeatable; a more recent own copy does not consume the result limit.
    /// For a trusted caller only: supply the operator's grant separately from the request.
    pub fn incoming_texts(
        &self,
        grant: &crate::linked_profile::PermittedPeer,
        requested_peer: &str,
        limit: u32,
    ) -> Result<Vec<IncomingText>> {
        ensure!(
            (1..=INCOMING_TEXT_WINDOW).contains(&limit),
            "invalid text window"
        );
        self.require_permitted_contact(grant, requested_peer)?;
        let permitted_peer = grant.account_id();
        let Some(chat) = self.store.chat_for_peer(permitted_peer)? else {
            return Ok(Vec::new());
        };
        let rows = self
            .store
            .messages_before(&chat.id, None, INCOMING_TEXT_WINDOW)?;
        let mut result: Vec<_> = rows
            .into_iter()
            .rev()
            .filter_map(|row| {
                if row.is_sent_by_me
                    || row.from_user_id != permitted_peer
                    || row.to_user_id != self.own_account
                    || row.content_type != 0
                {
                    return None;
                }
                // Native plain texts only: never reinterpret unknown bytes or return a caption.
                let Payload::Text(text) = Payload::decode(&row.body) else {
                    return None;
                };
                Some(IncomingText {
                    message_id: row.id,
                    peer_id: row.from_user_id,
                    text: text.to_owned(),
                })
            })
            .take(limit as usize)
            .collect();
        result.reverse();
        Ok(result)
    }

    pub(crate) fn require_permitted_contact(
        &self,
        grant: &crate::linked_profile::PermittedPeer,
        requested_peer: &str,
    ) -> Result<()> {
        let permitted_peer = grant.account_id();
        ensure!(
            !self.own_account.is_empty()
                && requested_peer == permitted_peer
                && permitted_peer != self.own_account,
            "peer not permitted"
        );
        // Not is_blocked(): for normal delivery its unknown/error fallback is deliberately open.
        ensure!(
            self.store
                .contact(permitted_peer)?
                .is_some_and(|c| c.is_contact && !c.is_blocked),
            "peer not permitted"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests;
