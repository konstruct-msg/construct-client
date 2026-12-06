use super::*;
use crate::linked_profile::PermittedPeer;
use crate::local_store::{StoredContact, StoredMessage};
use construct_store::{Message, Store, payload};

const PEER: &str = "00000000-0000-4000-8000-000000000001";
const THIRD: &str = "00000000-0000-4000-8000-000000000002";

#[test]
fn linked_window_reads_exact_rows_after_reopen_and_never_turns_a_read_error_into_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store.db");
    let open = || LocalStore::new(Store::open(&path, &[7; 32]).unwrap(), "me");
    let store = open();
    let grant = PermittedPeer::try_from(PEER.to_owned()).unwrap();
    assert!(
        store.incoming_texts(&grant, PEER, 1).is_err(),
        "unknown contact"
    );
    for id in [PEER, THIRD] {
        store
            .upsert_contact(&StoredContact {
                user_id: id.into(),
                ..Default::default()
            })
            .unwrap();
    }
    assert!(store.incoming_texts(&grant, PEER, 1).unwrap().is_empty());
    for (n, id, peer, dir) in [
        (1, "q1", PEER, "received"),
        (2, "q2", PEER, "received"),
        (3, "copy", PEER, "sent"),
        (4, "other", THIRD, "received"),
    ] {
        store
            .store_message(&StoredMessage {
                id: id.into(),
                peer_id: peer.into(),
                direction: dir.into(),
                text: format!("text-{id}"),
                timestamp_ms: n,
                ..Default::default()
            })
            .unwrap();
    }
    // Even inconsistent/imported rows in the permitted chat are not evidence of authorship.
    for (id, from, to, own, kind, body) in [
        (
            "sender",
            THIRD,
            "me",
            false,
            0,
            payload::encode(payload::kind::TEXT, b"wrong sender"),
        ),
        (
            "recipient",
            PEER,
            THIRD,
            false,
            0,
            payload::encode(payload::kind::TEXT, b"wrong recipient"),
        ),
        (
            "own",
            PEER,
            "me",
            true,
            0,
            payload::encode(payload::kind::TEXT, b"own sync"),
        ),
        (
            "caption",
            PEER,
            "me",
            false,
            2,
            payload::encode(payload::kind::TEXT, b"caption"),
        ),
        ("legacy", PEER, "me", false, 0, b"unknown bytes".to_vec()),
    ] {
        store
            .raw()
            .insert_message(
                &Message {
                    id: id.into(),
                    chat_id: PEER.into(),
                    from_user_id: from.into(),
                    to_user_id: to.into(),
                    is_sent_by_me: own,
                    content_type: kind,
                    body,
                    order_key: payload::local_order_key(5, id),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
    }
    drop(store);
    let store = open();
    for limit in [10, 1, 10] {
        let messages = store.incoming_texts(&grant, PEER, limit).unwrap();
        let wanted = if limit == 1 {
            &["q2"][..]
        } else {
            &["q1", "q2"][..]
        };
        assert_eq!(
            messages
                .iter()
                .map(|m| m.message_id.as_str())
                .collect::<Vec<_>>(),
            wanted
        );
        assert!(
            messages
                .iter()
                .all(|m| m.peer_id == PEER && m.text == format!("text-{}", m.message_id))
        );
    }
    assert!(store.incoming_texts(&grant, THIRD, 1).is_err());
    for limit in [0, 11] {
        assert!(store.incoming_texts(&grant, PEER, limit).is_err());
    }
    assert!(store.set_blocked(PEER, true).unwrap());
    assert!(store.incoming_texts(&grant, PEER, 1).is_err());
    assert!(store.set_blocked(PEER, false).unwrap());

    // Fault injection only: the production reader uses the shared store API, never SQL.
    let broken = rusqlite::Connection::open(&path).unwrap();
    broken
        .execute_batch(&format!(
            "PRAGMA key = \"x'{}'\"; ALTER TABLE messages RENAME TO unavailable;",
            hex::encode([7; 32])
        ))
        .unwrap();
    assert!(
        store.incoming_texts(&grant, PEER, 10).is_err(),
        "disk/query failure is not an empty chat"
    );
}
