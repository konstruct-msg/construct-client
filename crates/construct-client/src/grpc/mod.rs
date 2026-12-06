//! gRPC-over-HTTP/2 client for Konstruct.
//!
//! Production talks to `ams.konstruct.cc` the same way iOS does (TCP/TLS/H2,
//! system-root certs). QUIC/H3 is a different host (`quic.konstruct.cc`) with a
//! pinned gateway cert and is not this module.
//!
//! Screens and `app.rs` must not import `h2`/`rustls`. A later Linux/Windows
//! GUI can lift this directory into its own crate.
//!
//! Layout:
//! - [`client`] — connection, unary, token
//! - [`stream`] — MessageStream bidi
//! - [`media`] — attachment downloads
//! - [`stickers`] — sticker packs, fetched without a token
//! - [`auth`] / [`keys`] / [`users`] — typed RPCs

mod account;
pub(crate) use account::complete_blocked_users;
mod auth;
mod client;
mod connection;
mod error;
pub(crate) mod framing;
mod invite;
mod keys;
mod media;
mod paths;
pub mod route;
mod sealed;
mod signaling;
mod stickers;
mod stream;
pub(crate) mod users;
mod veil;

pub use account::{
    Device, block_user, blocked_users, delete_account, list_devices, logout, own_username,
    revoke_device, set_device_metadata, set_discoverable, set_username, unblock_user,
    username_refusal,
};
pub use auth::{
    AuthTokens, JoinRequest, LinkResult, approve_join_request, authenticate_device,
    check_join_request, confirm_device_link, device_link_result, device_public_keys,
    get_pow_challenge, get_recovery_status, initiate_device_link, publish_device_certificate,
    register_device, set_recovery_key, submit_join_request,
};
pub use client::GrpcClient;
pub use error::GrpcError;
pub use invite::{accept_invite, revoke_invite};
#[cfg(test)]
pub(crate) use keys::device_bundles;
pub use keys::{
    FetchedPreKeyBundle, PrekeyUpload, SignedPrekeyRotation, append_one_time_prekeys,
    get_pre_key_bundles, get_prekey_count, get_signed_prekey_age, rotate_signed_prekey,
    upload_prekeys_full,
};
pub use media::{Uploaded, download_media, upload_media};
pub use sealed::{
    SealedSent, SenderCertificate, get_intake_state, get_sender_certificate,
    get_server_trust_delegations, issue_tokens, publish_intake_tags, send_own_device_copy,
    send_sealed_message,
};
pub use signaling::{SignalStream, get_turn_credentials, initiate_call, open_signal_stream};
pub use stickers::{sticker_manifest, sticker_pack_blobs, sticker_packs};
pub use stream::open_message_stream;
pub use users::find_user;
pub use veil::{issue_bootstrap_voucher, issue_veil_capability};
