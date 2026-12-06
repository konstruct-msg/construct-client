use super::*;
use crate::{
    local_store::{StoredContact, StoredMessage},
    mailbox_gap::Report,
};

const OWNER: &str = "00000000-0000-4000-8000-000000000003";
const PEER: &str = "00000000-0000-4000-8000-000000000001";
const THIRD: &str = "00000000-0000-4000-8000-000000000002";

fn fixture() -> (tempfile::TempDir, Reader) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let policy = br#"{"test":"operator configuration sentinel"}"#.to_vec();
    std::fs::write(&config, &policy).unwrap();
    let raw = construct_store::Store::open(dir.path().join("store.db"), &[7; 32]).unwrap();
    let store = LocalStore::new(raw, OWNER);
    for id in [PEER, THIRD] {
        store
            .upsert_contact(&StoredContact {
                user_id: id.into(),
                ..Default::default()
            })
            .unwrap();
    }
    for (id, from, direction) in [
        ("incoming", PEER, "received"),
        ("own", PEER, "sent"),
        ("third", THIRD, "received"),
    ] {
        store
            .store_message(&StoredMessage {
                id: id.into(),
                peer_id: from.into(),
                direction: direction.into(),
                text: format!("synthetic {id}"),
                ..Default::default()
            })
            .unwrap();
    }
    (
        dir,
        Reader {
            gate: ReadAccess::new(OWNER, "fixture device"),
            config,
            policy,
            grant: PermittedPeer::try_from(PEER.to_owned()).unwrap(),
            store,
            grpc: GrpcClient::new("https://unused.invalid"),
        },
    )
}

fn heartbeat(timestamp: i64) -> StreamEvent {
    StreamEvent::Heartbeat {
        timestamp,
        server_timestamp: 10,
        stream_cursor: None,
    }
}

fn read(reader: &Reader, peer: &str) -> Result<Vec<IncomingText>> {
    reader.store.incoming_texts(&reader.grant, peer, 10)
}

#[tokio::test]
async fn cached_text_needs_both_stream_and_fresh_server_confirmation() {
    let (_dir, reader) = fixture();
    let confirm = || async { Ok(()) };
    for event in [StreamEvent::Connected, heartbeat(0)] {
        reader.gate.observe(&event);
        assert!(
            reader
                .disclose(confirm(), || read(&reader, PEER))
                .await
                .is_err(),
            "{event:?} is not a solicited heartbeat"
        );
    }
    reader.gate.observe(&heartbeat(1));
    let expected = vec![IncomingText {
        message_id: "incoming".into(),
        peer_id: PEER.into(),
        text: "synthetic incoming".into(),
    }];
    assert_eq!(
        reader
            .disclose(confirm(), || read(&reader, PEER))
            .await
            .unwrap(),
        expected
    );
    assert!(
        reader
            .disclose(confirm(), || read(&reader, THIRD))
            .await
            .is_err()
    );
    reader.store.set_blocked(PEER, true).unwrap();
    assert!(
        reader
            .disclose(confirm(), || read(&reader, PEER))
            .await
            .is_err()
    );
    reader.store.set_blocked(PEER, false).unwrap();
    let denied = reader
        .disclose(async { anyhow::bail!("server unavailable") }, || {
            read(&reader, PEER)
        })
        .await;
    assert!(
        denied.is_err(),
        "remote failure must not return cached text"
    );
    assert!(
        reader
            .disclose(confirm(), || read(&reader, PEER))
            .await
            .is_err(),
        "concurrent requests must see the refusal too"
    );
}

#[tokio::test]
async fn the_server_must_list_this_active_link_not_the_primary_or_another_device() {
    fn device(id: &str, is_current: bool, is_primary: bool) -> grpc::Device {
        grpc::Device {
            device_id: id.into(),
            created_at: 0,
            is_current,
            is_primary,
            sealed_metadata: Vec::new(),
        }
    }
    let (_dir, reader) = fixture();
    let expected = &reader.gate.0.device;
    reader.gate.observe(&heartbeat(1));
    let active = device(expected, true, false);
    assert_eq!(
        reader
            .disclose(
                async { require_current_link(&[active], expected) },
                || read(&reader, PEER)
            )
            .await
            .unwrap()
            .len(),
        1
    );
    for list in [
        vec![],
        vec![device(expected, false, false)],
        vec![device(expected, true, true)],
        vec![device("different-device", true, false)],
    ] {
        assert!(require_current_link(&list, expected).is_err(), "{list:?}");
    }
    let other = device("primary", false, true);
    assert!(
        reader
            .disclose(async { require_current_link(&[other], expected) }, || read(
                &reader, PEER
            ))
            .await
            .is_err()
    );
    reader.gate.observe(&heartbeat(2));
    assert!(
        reader
            .disclose(async { Ok(()) }, || read(&reader, PEER))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn stream_disruption_while_waiting_for_server_denies_and_cannot_reopen() {
    for event in [
        StreamEvent::Disconnected,
        StreamEvent::AuthRequired,
        StreamEvent::MailboxGap(Report {
            after_cursor: "1-0".into(),
            resumes_at: "2-0".into(),
        }),
    ] {
        let (_dir, reader) = fixture();
        reader.gate.observe(&heartbeat(1));
        let result = reader
            .disclose(
                async {
                    reader.gate.observe(&event);
                    reader.gate.observe(&heartbeat(2));
                    Ok(())
                },
                || read(&reader, PEER),
            )
            .await;
        assert!(
            result.is_err(),
            "{event:?} must beat a successful server check"
        );
    }
}

#[tokio::test]
async fn policy_change_or_pause_after_read_discards_the_selected_text() {
    for action in [
        |reader: &Reader| std::fs::remove_file(&reader.config).unwrap(),
        |reader: &Reader| reader.gate.close(),
    ] {
        let (_dir, reader) = fixture();
        reader.gate.observe(&heartbeat(1));
        assert!(
            reader
                .disclose(async { Ok(()) }, || {
                    let text = read(&reader, PEER)?;
                    assert_eq!(text.len(), 1);
                    action(&reader);
                    Ok(text)
                })
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn persisted_gap_and_stalled_stream_are_not_ready() {
    let (_dir, reader) = fixture();
    reader.gate.observe(&heartbeat(1));
    let mut notice = crate::mailbox_gap::Notice::default();
    assert!(notice.record(Report {
        after_cursor: "1-0".into(),
        resumes_at: "2-0".into()
    }));
    reader.store.set_mailbox_gap(&notice).unwrap();
    assert!(
        reader
            .disclose(async { Ok(()) }, || read(&reader, PEER))
            .await
            .is_err()
    );
    notice.close();
    reader.store.set_mailbox_gap(&notice).unwrap();
    *reader.gate.0.stream.lock().unwrap() =
        StreamAccess::Confirmed(Instant::now() - HEARTBEAT_INTERVAL * 2);
    assert!(
        reader
            .disclose(async { Ok(()) }, || read(&reader, PEER))
            .await
            .is_err()
    );
}
