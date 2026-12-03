//! Stand for the 2026-12-02 outage, the case that is this client's: the server refuses an access
//! token the client holds as valid, mid-run. (At start it always signs in with the device key, so
//! the outage itself did not reach it.) Until the refused call asked for a sign-in, only the
//! stream's refusal led to one, and a refused send stayed refused until the stream reconnected.
//! Vault decisions/access-renews-by-device-signature.md. **Canon:** iOS
//! `RefusedAccessTokenStandTests`, Android `RefusedAccessTokenStandTest`.
//!
//! The refused token is the held one with one signature byte flipped: its claims read as before,
//! and the server's `verify_access` refuses it on the same path as a token without a kind. Against
//! the real server, with a stand account kept in `target/refused-token-stand-home` (its `HOME`):
//! registered on the first run, signed in with its device key on every later one, so a run of
//! mutations does not register an account each time.
//!
//! ```text
//! KONSTRUCT_STAND=1 cargo test -p construct-client --lib refused_token_stand -- --ignored
//! ```

use base64::Engine as _;
use tokio::sync::mpsc;

use super::*;
use crate::grpc::get_sender_certificate;

const SERVER: &str = "https://ams.konstruct.cc:443";
const WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// `v4.public.<base64url(message ‖ signature)>[.footer]` with the last signature byte flipped.
fn with_flipped_signature_byte(token: &str) -> Option<String> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    if parts.len() < 3 || parts[0] != "v4" || parts[1] != "public" {
        return None;
    }
    let mut bytes = b64.decode(&parts[2]).ok().filter(|b| !b.is_empty())?;
    *bytes.last_mut()? ^= 1;
    parts[2] = b64.encode(bytes);
    Some(parts.join("."))
}

async fn next_event(
    rx: &mut mpsc::UnboundedReceiver<ClientEvent>,
    step: &str,
    mut wanted: impl FnMut(&ClientEvent) -> bool,
) -> ClientEvent {
    tokio::time::timeout(WAIT, async {
        loop {
            let event = rx.recv().await.expect("the client is running");
            if wanted(&event) {
                return event;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{step}: no answer in {WAIT:?}"))
}

fn signed_in(event: &ClientEvent) -> bool {
    matches!(
        event,
        ClientEvent::Started(_) | ClientEvent::AuthFailed { .. }
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "stand against the real server: KONSTRUCT_STAND=1 … -- --ignored"]
async fn a_refused_call_signs_in_with_the_device_key_and_goes_once_more() {
    assert_eq!(
        std::env::var("KONSTRUCT_STAND").as_deref(),
        Ok("1"),
        "opt in with KONSTRUCT_STAND=1"
    );
    let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/refused-token-stand-home");
    std::fs::create_dir_all(&home).expect("the stand's HOME");
    // SAFETY: the stand runs alone (`--ignored` with its name), before the client reads HOME.
    unsafe { std::env::set_var("HOME", &home) };

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (client, grpc) = spawn_for_stand(
        ClientConfig {
            server_url: SERVER.into(),
            transport: Default::default(),
            no_encrypt: true,
            pq_active: true,
        },
        tx,
    );
    client.send(ClientCommand::RestoreFromDisk);
    let mut started = next_event(&mut rx, "sign-in with the stored account", signed_in).await;
    if let ClientEvent::AuthFailed {
        no_session: true, ..
    } = started
    {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        client.send(ClientCommand::Register {
            username: format!("stand_{:x}", nonce % (1 << 40)),
        });
        started = next_event(&mut rx, "registration", signed_in).await;
    }
    if let ClientEvent::AuthFailed { reason, .. } = started {
        panic!("not signed in: {reason}");
    }

    let (held, device_id) = grpc.auth_headers();
    let held = held.expect("signed in");
    // A client that asks nobody for a sign-in, to see what the server says to a token as is.
    let bare = GrpcClient::new(SERVER);
    bare.set_device_id(device_id);
    bare.set_token(Some(held.clone()));
    get_sender_certificate(&bare)
        .await
        .expect("the held token works");

    let refused = with_flipped_signature_byte(&held).expect("the held token is v4.public");
    bare.set_token(Some(refused.clone()));
    let refusal = get_sender_certificate(&bare)
        .await
        .expect_err("the server refuses it");
    assert!(
        refusal.is_unauthenticated(),
        "refused as unauthenticated: {refusal}"
    );

    // What the client does with it: its own channel, as every call it makes.
    grpc.set_token(Some(refused.clone()));
    // Bounded: a renewal that never answers must fail the stand, not hang it.
    let renewed = tokio::time::timeout(WAIT, get_sender_certificate(&grpc))
        .await
        .expect("the refused call was answered");
    let now = grpc.auth_headers().0.expect("still signed in");

    drop(client);

    renewed.expect("the call went once more, on a token from the device key");
    assert_ne!(now, refused, "a sign-in replaced the refused token");
}

#[test]
fn the_flip_keeps_the_claims_and_changes_the_signature() {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let body: Vec<u8> = [vec![7; 32], br#"{"sub":"u"}"#.to_vec(), vec![9; 64]].concat();
    let token = format!("v4.public.{}", b64.encode(&body));
    let flipped = with_flipped_signature_byte(&token).expect("v4.public");
    let after = b64
        .decode(flipped.trim_start_matches("v4.public."))
        .expect("base64url");
    assert_eq!(after.len(), body.len());
    assert_eq!(after[..body.len() - 1], body[..body.len() - 1]);
    assert_ne!(after.last(), body.last());
}
