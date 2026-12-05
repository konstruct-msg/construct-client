use super::*;
struct RefusingStore {
    inner: LocalStore,
    refuses_read: bool,
    refuses_write: bool,
}

impl WishesStore for RefusingStore {
    fn load_wishes(&self) -> anyhow::Result<Wishes> {
        anyhow::ensure!(!self.refuses_read, "store cannot be read");
        self.inner.block_wishes()
    }

    fn save_wishes(&self, wishes: &Wishes) -> anyhow::Result<()> {
        anyhow::ensure!(!self.refuses_write, "store cannot be written");
        self.inner.set_block_wishes(wishes)
    }
}

#[test]
fn a_failed_read_does_not_replace_waiting_wishes() {
    let inner = LocalStore::open_in_memory().unwrap();
    record(&inner, "bob", false, None).unwrap();
    let before = inner.block_wishes().unwrap();
    let store = RefusingStore {
        inner,
        refuses_read: true,
        refuses_write: false,
    };
    let recorded = record_in(&store, "alice", true, None);
    assert!(
        recorded.is_err(),
        "an unreadable queue is not an empty queue"
    );
    assert_eq!(
        store.inner.block_wishes().unwrap(),
        before,
        "the waiting unblock survives"
    );
}

#[test]
fn a_failed_settlement_is_reported_and_leaves_the_wish() {
    let inner = LocalStore::open_in_memory().unwrap();
    record(&inner, "bob", false, None).unwrap();
    let sent = inner.block_wishes().unwrap().get("bob").unwrap().clone();
    let store = RefusingStore {
        inner,
        refuses_read: false,
        refuses_write: true,
    };
    assert!(
        confirm(&store, "bob", &sent).is_err(),
        "the pass cannot claim a drained queue"
    );
    assert_eq!(store.inner.block_wishes().unwrap().get("bob"), Some(&sent));
}

use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use prost::Message;

use crate::grpc::route;
use crate::local_store::StoredContact;
use crate::proto::services::v1::{
    BlockUserRequest, BlockedUser, GetBlockedUsersResponse, UnblockUserRequest,
};

#[derive(Debug)]
struct Call {
    path: String,
    body: Vec<u8>,
}

struct Stand {
    grpc: GrpcClient,
    calls: Arc<Mutex<Vec<Call>>>,
    task: tokio::task::JoinHandle<()>,
    _route: tokio::sync::MutexGuard<'static, ()>,
    previous_route: route::Route,
}

impl Drop for Stand {
    fn drop(&mut self) {
        route::set_route(self.previous_route);
        self.task.abort();
    }
}

/// The real gRPC adapter over a loopback H2 server. Only the server's answers and I/O failures
/// are controlled; encoding, RPC dispatch, the core and the encrypted store are production code.
async fn stand(answer: impl Fn(&str, &[u8]) -> (u32, Vec<u8>) + Send + Sync + 'static) -> Stand {
    let turn = route::TEST_LOCK.lock().await;
    let previous_route = route::current().0;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    let answer = Arc::new(answer);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let seen = seen.clone();
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(tcp).await.unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let seen = seen.clone();
                    let answer = answer.clone();
                    tokio::spawn(async move {
                        let path = request.uri().path().rsplit('/').next().unwrap().to_owned();
                        let mut body = request.into_body();
                        let mut framed = Vec::new();
                        while let Some(chunk) = body.data().await {
                            let chunk = chunk.unwrap();
                            framed.extend_from_slice(&chunk);
                            body.flow_control().release_capacity(chunk.len()).unwrap();
                        }
                        assert!(framed.len() >= 5, "a gRPC frame header");
                        let payload = &framed[5..];
                        seen.lock().unwrap().push(Call {
                            path: path.clone(),
                            body: payload.to_vec(),
                        });
                        let (code, payload) = answer(&path, payload);
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut stream = respond.send_response(response, false).unwrap();
                        if code == 0 {
                            let mut frame = vec![0];
                            frame.extend_from_slice(
                                &u32::try_from(payload.len()).unwrap().to_be_bytes(),
                            );
                            frame.extend(payload);
                            stream.send_data(Bytes::from(frame), false).unwrap();
                        }
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", code.to_string().parse().unwrap());
                        stream.send_trailers(trailers).unwrap();
                    });
                }
            });
        }
    });
    route::set_route(route::Route::Veil { port });
    Stand {
        grpc: GrpcClient::new("https://blocks.example:443"),
        calls,
        task,
        _route: turn,
        previous_route,
    }
}

fn list(ids: &[&str]) -> Vec<u8> {
    GetBlockedUsersResponse {
        blocked_users: ids
            .iter()
            .map(|id| BlockedUser {
                user_id: (*id).into(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
    .encode_to_vec()
}

fn contact(store: &LocalStore, id: &str) {
    store
        .upsert_contact(&StoredContact {
            user_id: id.into(),
            ..Default::default()
        })
        .unwrap();
}

#[tokio::test]
async fn a_lost_unblock_retries_before_adopting_the_servers_blocks() {
    let store = LocalStore::open_in_memory().unwrap();
    contact(&store, "bob");
    contact(&store, "alice");
    contact(&store, "carol");
    store.set_blocked("carol", true).unwrap();
    record(&store, "bob", false, None).unwrap();
    let attempts = AtomicUsize::new(0);
    let stand = stand(move |path, _| {
        if path == "UnblockUser" && attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            (8, vec![])
        } else if path == "GetBlockedUsers" {
            (0, list(&["alice", "stranger", "alice", "carol", ""]))
        } else {
            (0, vec![])
        }
    })
    .await;
    let (events, mut rx) = mpsc::unbounded_channel();
    let mut waits = Vec::new();
    pass_with(&stand.grpc, &store, &events, |wait| {
        waits.push(wait);
        std::future::ready(())
    })
    .await
    .unwrap();
    assert_eq!(waits, [Duration::from_secs(2)]);
    let calls = stand.calls.lock().unwrap();
    assert_eq!(
        calls.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
        ["UnblockUser", "UnblockUser", "GetBlockedUsers"]
    );
    for call in &calls[..2] {
        assert_eq!(
            UnblockUserRequest::decode(call.body.as_slice())
                .unwrap()
                .user_id,
            "bob"
        );
    }
    assert!(store.block_wishes().unwrap().is_empty());
    assert!(!store.is_blocked("bob"));
    assert!(store.is_blocked("alice"));
    assert!(store.get_contact_by_id("stranger").unwrap().is_none());
    assert!(matches!(rx.try_recv(), Ok(ClientEvent::Bridge(
        crate::bridge::BridgeEvent::ContactUpdated { contact }
    )) if contact.user_id == "alice" && contact.blocked));
    assert!(rx.try_recv().is_err(), "one update for one adopted block");
}

#[tokio::test]
async fn a_pass_exhausts_the_core_waits_without_reading_back_over_an_unblock() {
    let store = LocalStore::open_in_memory().unwrap();
    record(&store, "bob", false, None).unwrap();
    let stand = stand(|_, _| (8, vec![])).await;
    let (events, _rx) = mpsc::unbounded_channel();
    let mut waits = Vec::new();
    pass_with(&stand.grpc, &store, &events, |wait| {
        waits.push(wait);
        std::future::ready(())
    })
    .await
    .unwrap();
    assert_eq!(waits, [2, 10, 30, 120].map(Duration::from_secs));
    let calls = stand.calls.lock().unwrap();
    assert_eq!(calls.len(), 5);
    assert!(calls.iter().all(|c| c.path == "UnblockUser"));
    assert!(!store.block_wishes().unwrap().get("bob").unwrap().blocked);
}

#[tokio::test]
async fn an_answer_for_a_block_keeps_the_unblock_recorded_in_flight() {
    let store = LocalStore::open_in_memory().unwrap();
    contact(&store, "bob");
    record(&store, "bob", true, Some("spam")).unwrap();
    let during = store.clone();
    let lists = AtomicUsize::new(0);
    let stand = stand(move |path, _| {
        if path == "BlockUser" {
            record(&during, "bob", false, None).unwrap();
            (7, vec![]) // a definitive refusal settles only the wish that was sent
        } else if path == "GetBlockedUsers" && lists.fetch_add(1, Ordering::SeqCst) == 0 {
            (0, list(&["bob"]))
        } else {
            (0, list(&[]))
        }
    })
    .await;
    let (events, mut rx) = mpsc::unbounded_channel();
    pass_with(&stand.grpc, &store, &events, |_| std::future::ready(()))
        .await
        .unwrap();
    assert_eq!(
        store.block_wishes().unwrap().get("bob"),
        Some(&Intent {
            blocked: false,
            reason: None
        })
    );
    assert!(
        !store.is_blocked("bob"),
        "server read-back must not overwrite the queued unblock"
    );
    assert!(rx.try_recv().is_err());
    pass_with(&stand.grpc, &store, &events, |_| std::future::ready(()))
        .await
        .unwrap();
    assert!(store.block_wishes().unwrap().is_empty());
    let calls = stand.calls.lock().unwrap();
    assert_eq!(
        calls.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
        [
            "BlockUser",
            "GetBlockedUsers",
            "UnblockUser",
            "GetBlockedUsers"
        ]
    );
    let sent = BlockUserRequest::decode(calls[0].body.as_slice()).unwrap();
    assert_eq!(sent.user_id, "bob");
    assert_eq!(sent.reason.as_deref(), Some("spam"));
}

#[tokio::test]
async fn a_storage_failure_stops_flush_and_preserves_waiting_wishes() {
    let inner = LocalStore::open_in_memory().unwrap();
    record(&inner, "bob", false, None).unwrap();
    let before = inner.block_wishes().unwrap();
    let mut store = RefusingStore {
        inner,
        refuses_read: true,
        refuses_write: false,
    };
    let stand = stand(|_, _| (0, vec![])).await;
    assert!(flush(&stand.grpc, &store).await.is_err());
    assert!(
        stand.calls.lock().unwrap().is_empty(),
        "no RPC after a failed read"
    );
    store.refuses_read = false;
    store.refuses_write = true;
    assert!(
        flush(&stand.grpc, &store).await.is_err(),
        "a refused settlement stops the pass"
    );
    assert_eq!(store.inner.block_wishes().unwrap(), before);
    assert_eq!(stand.calls.lock().unwrap().len(), 1);
}
