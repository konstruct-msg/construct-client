//! Privacy Pass tokens: one goes with every sealed message that carries no intake tag (construct-docs
//! decisions/intake-key-is-the-accounts-not-the-devices.md, point 5). A token proves the sender was
//! issued one without saying who: the nonce is blinded before the issuer sees it.
//!
//! The wallet — batches checked against the pinned issuer key, the tokens kept, a spend that hands
//! out only the token sealed to the server — is the core's (`privacy_pass::wallet`); when to ask the
//! issuer and what an envelope pays with is its rule (`construct_rules::privacy_pass`), the same on
//! iOS and Android (construct-docs todo 378, B2). Here: the network call and the spend units this
//! client remembers.

use std::collections::{HashMap, VecDeque};

pub use construct_core::crypto::privacy_pass::wallet::{Answer, Batch, Wallet};
pub use construct_core::rule_state::sending::privacy_pass as rule;

/// The wallet in the account's store.
pub const WALLET_KEY: &str = "stealth_token_wallet";

/// The wallet that was kept: the core's CFE, or the 64-byte records this client kept before 0.89,
/// read once (`Wallet::import_earlier`, until 2027-03-01).
pub fn wallet_from_kept(kept: &[u8]) -> Wallet {
    if kept.is_empty() || construct_core::cfe::decode(kept).is_ok() {
        return Wallet::from_kept(kept);
    }
    let mut wallet = Wallet::new();
    let n = wallet.import_earlier(kept);
    tracing::info!(tokens = n, "token wallet read from the earlier format");
    wallet
}

/// One `IssueTokens` call for `points`: the issuer's answer, or what its failure was.
pub async fn issue(
    grpc: &crate::grpc::GrpcClient,
    points: &[Vec<u8>],
) -> Result<Answer, rule::Outcome> {
    crate::grpc::issue_tokens(grpc, points)
        .await
        .map_err(|e| outcome_of_error(&e))
}

fn outcome_of_error(e: &crate::grpc::GrpcError) -> rule::Outcome {
    use crate::grpc::GrpcError;
    match e {
        GrpcError::Status { code, message } => rule::outcome_of_status(Some(*code), message),
        GrpcError::Unauthenticated { .. } => rule::Outcome::Unauthenticated,
        _ => rule::outcome_of_status(None, ""),
    }
}

/// The label of the server's refusal of an envelope's payment, or `None` for any other failure.
pub fn refusal_label(e: &crate::grpc::GrpcError) -> Option<String> {
    match e {
        crate::grpc::GrpcError::Status { code, message } => {
            rule::refusal_label(Some(*code), message).map(str::to_owned)
        }
        _ => None,
    }
}

/// One logical message to one account pays once: every envelope of it to that account names the
/// same spend id, and once one carried a token the others ride on it while the unit covers them
/// (`rule::unit_covers`).
#[derive(Debug, Default)]
pub struct SpendUnits {
    /// The spend id, and when an envelope of it paid (Unix ms).
    units: HashMap<(String, String), (Vec<u8>, Option<i64>)>,
    order: VecDeque<(String, String)>,
}

/// Units remembered; a message's envelopes are queued together, long before this many others.
const UNITS_KEPT: usize = 1024;

impl SpendUnits {
    /// The spend id of `message_id` to `account`, and whether a paid envelope of it still covers one
    /// sent at `now_ms`.
    pub fn unit(&mut self, account: &str, message_id: &str, now_ms: i64) -> (Vec<u8>, bool) {
        let key = (account.to_owned(), message_id.to_owned());
        if let Some((id, paid_at)) = self.units.get(&key) {
            return (
                id.clone(),
                paid_at.is_some_and(|t| rule::unit_covers(t, now_ms)),
            );
        }
        if self.order.len() >= UNITS_KEPT
            && let Some(old) = self.order.pop_front()
        {
            self.units.remove(&old);
        }
        let id = rand::random::<[u8; 32]>().to_vec();
        self.units.insert(key.clone(), (id.clone(), None));
        self.order.push_back(key);
        (id, false)
    }

    /// An envelope of `message_id` to `account` carried a token at `now_ms`.
    pub fn paid(&mut self, account: &str, message_id: &str, now_ms: i64) {
        if let Some(unit) = self
            .units
            .get_mut(&(account.to_owned(), message_id.to_owned()))
        {
            unit.1 = Some(now_ms);
        }
    }
}

#[cfg(test)]
mod tests;
