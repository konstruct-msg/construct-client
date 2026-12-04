//! Stand for the Privacy Pass wallet in the core (construct-docs todo 378, B2): a batch from the
//! real issuer, finalized by `privacy_pass::wallet` against the issuer key the core pins (DLEQ),
//! then spent as the server's key seals it. The same stand account as `refused_token_stand`, so a
//! run registers nothing new.
//!
//! ```text
//! KONSTRUCT_STAND=1 cargo test -p construct-client --lib privacy_pass_stand -- --ignored
//! ```

use tokio::sync::mpsc;

use super::*;
use crate::grpc::get_sender_certificate;

const SERVER: &str = "https://ams.konstruct.cc:443";
const WAIT: std::time::Duration = std::time::Duration::from_secs(120);

#[tokio::test(flavor = "multi_thread")]
#[ignore = "stand against the real server: KONSTRUCT_STAND=1 … -- --ignored"]
async fn the_issuer_batch_finalizes_against_the_pin_and_spends_sealed() {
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
    async fn signed_in(rx: &mut mpsc::UnboundedReceiver<ClientEvent>) -> ClientEvent {
        tokio::time::timeout(WAIT, async {
            loop {
                let event = rx.recv().await.expect("the client is running");
                if matches!(
                    event,
                    ClientEvent::Started(_) | ClientEvent::AuthFailed { .. }
                ) {
                    return event;
                }
            }
        })
        .await
        .expect("signed in in time")
    }
    client.send(ClientCommand::RestoreFromDisk);
    let mut started = signed_in(&mut rx).await;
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
        started = signed_in(&mut rx).await;
    }
    if let ClientEvent::AuthFailed { reason, .. } = started {
        panic!("not signed in: {reason}");
    }

    let batch = crate::tokens::Batch::new(3);
    let answer = crate::grpc::issue_tokens(&grpc, &batch.blinded_points())
        .await
        .expect("the issuer answers");
    eprintln!(
        "issuer: {} points, key v{}, proof {} bytes",
        answer.evaluated.len(),
        answer.key_version,
        answer.dleq_proof.len()
    );
    assert_eq!(
        answer.key_version, 1,
        "the version the core pins: the proof is checked"
    );
    let mut wallet = crate::tokens::Wallet::new();
    let issued = wallet
        .deposit_batch(&batch, &answer)
        .expect("the batch verifies against the pinned key");
    assert!(issued > 0);
    assert_eq!(wallet.balance(), issued);

    let key = get_sender_certificate(&grpc)
        .await
        .expect("the certificate names the token key")
        .token_key;
    let spent = wallet
        .spend(&key)
        .expect("sealed to the server's key")
        .expect("a token");
    assert_eq!(spent.nonce.len(), 32);
    assert!(spent.sealed_token.len() > 32);
    assert_eq!(wallet.balance(), issued - 1);
    drop(client);
}
