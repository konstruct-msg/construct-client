//! A profile a person shares with a contact: the name they chose and their avatar, sent inside
//! the ciphertext as content type 29 (`ProfileShare`), never to the server.
//!
//! The format and the apply rule are construct-core's since 0.88 (`construct_core::profile_share`,
//! held to `construct-protos/conformance/knst_profile_share.json` there;
//! decisions/profile-share-is-a-typed-versioned-state.md). In short:
//! - a profile is the sender's whole state at a version, `edited_at_ms`; one not strictly newer
//!   than the one held is ignored, so a resend or a reordered queue never puts an older one back;
//! - it is applied only onto a person already held: sending to us does not make a contact;
//! - the avatar is set (download it), removed (clear it) or unchanged (absent, or a key that is
//!   not 32 bytes: keep what is held);
//! - a generated name is no name: it is never sent, and never taken as one.
//!
//! An avatar goes out as a JPEG padded with zeros to one size, uploaded once per contact, so the
//! copies sent to different people cannot be matched by their length or their media id
//! (`AvatarPadding`).

pub use construct_core::profile_share::{AvatarAction, AvatarRef, ProfileAvatar, SharedProfile};

/// Every avatar on the wire is this long, or the next multiple (iOS `maxAvatarFileSize`).
pub const AVATAR_PADDED_LEN: usize = 200 * 1024;
/// The longest name iOS lets a person choose (`maxDisplayNameCharacters`).
pub const MAX_DISPLAY_NAME_CHARS: usize = 50;
/// The media store deletes everything after seven days; an avatar announced longer ago is not
/// worth asking for (iOS `pendingAvatarLifetime`).
pub const PENDING_AVATAR_LIFETIME_MS: i64 = 7 * 24 * 3600 * 1000;

/// Fetch the avatar `id`'s profile named, if one still waits, and make it theirs. True when it
/// did. Gone from the media store, or announced longer ago than the store keeps anything: the
/// wait ends and the avatar shown stays. Any other failure leaves it waiting for the next start.
pub async fn fetch_pending_avatar(
    store: &crate::local_store::LocalStore,
    anonymous: &crate::grpc::GrpcClient,
    id: &str,
) -> bool {
    let Ok(Some((stored, since))) = store.pending_avatar(id) else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    let drop = || {
        let _ = store.drop_pending_avatar(id, &stored);
        false
    };
    if now - since > PENDING_AVATAR_LIFETIME_MS {
        return drop();
    }
    let Some(r) = AvatarRef::read(&stored) else {
        return drop();
    };
    let blob = match crate::grpc::download_media(anonymous, &r.media_id, MAX_AVATAR_BLOB).await {
        Ok(blob) => blob,
        Err(crate::grpc::GrpcError::Status { code: 5, .. }) => return drop(),
        Err(e) => {
            tracing::info!("avatar not fetched, tried again at the next start: {e}");
            return false;
        }
    };
    match construct_core::media::open_media(&r.media_key, &blob) {
        // A newer profile may have named another avatar meanwhile; the store checks.
        Ok(avatar) => store
            .complete_pending_avatar(id, &stored, &avatar)
            .unwrap_or(false),
        Err(e) => {
            tracing::warn!("avatar did not open: {e}");
            drop()
        }
    }
}

/// An avatar blob larger than this is not one (a padded JPEG is 200 KiB, a few times that at
/// most).
const MAX_AVATAR_BLOB: usize = 4 * 1024 * 1024;

/// The name that goes out: the one chosen, else the username — never the generated one, which a
/// contact computes for itself and would take for a choice.
pub fn outgoing_name(display_name: &str, username: &str, own_account: &str) -> String {
    let name = display_name.trim();
    if name.is_empty() || crate::names::is_generated(name, own_account) {
        username.to_owned()
    } else {
        name.to_owned()
    }
}

/// `jpeg` followed by zeros up to the one avatar size, or the next multiple of it. A decoder stops
/// at the end of the image; the server sees only the length, the same for everyone.
pub fn padded(jpeg: &[u8]) -> Vec<u8> {
    let target = jpeg.len().div_ceil(AVATAR_PADDED_LEN).max(1) * AVATAR_PADDED_LEN;
    let mut out = jpeg.to_vec();
    out.resize(target, 0);
    out
}

/// A name a person typed for themselves, made one: trimmed, without control characters, cut to
/// the length iOS allows.
pub fn clean_display_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_DISPLAY_NAME_CHARS)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_name_is_neither_sent_nor_taken() {
        let id = "550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(outgoing_name("Cool Cobra", "anna_k", id), "anna_k");
        assert_eq!(outgoing_name("", "anna_k", id), "anna_k");
        assert_eq!(outgoing_name(" Анна ", "anna_k", id), "Анна");
        let p = |name: &str| SharedProfile {
            display_name: name.into(),
            edited_at_ms: 1,
            avatar: ProfileAvatar::Unchanged,
        };
        assert_eq!(p("cool cobra").chosen_name(id), None);
        assert_eq!(p("  ").chosen_name(id), None);
        assert_eq!(p("Анна").chosen_name(id).as_deref(), Some("Анна"));
    }

    #[test]
    fn every_avatar_goes_out_at_one_length() {
        assert_eq!(padded(&[0xFF; 10]).len(), AVATAR_PADDED_LEN);
        assert_eq!(padded(&vec![1; AVATAR_PADDED_LEN]).len(), AVATAR_PADDED_LEN);
        assert_eq!(
            padded(&vec![1; AVATAR_PADDED_LEN + 1]).len(),
            2 * AVATAR_PADDED_LEN
        );
        assert_eq!(&padded(b"jpeg")[..4], b"jpeg");
    }

    #[test]
    fn a_typed_name_is_cut_and_cleaned() {
        assert_eq!(clean_display_name("  Анна\u{7}  "), "Анна");
        assert_eq!(clean_display_name(&"я".repeat(60)).chars().count(), 50);
    }
}
