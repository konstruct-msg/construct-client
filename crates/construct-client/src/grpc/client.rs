//! Persistent HTTP/2 connection + unary gRPC.
//!
//! One `GrpcClient` per process: clone the handle (cheap Arc) and share it
//! across auth, the orchestrator, and the message stream.

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Request};
use tokio::sync::RwLock;
use tracing::debug;

use super::connection::{H2Session, connect_h2, connect_h2c};
use super::error::GrpcError;
use super::framing::{decode_frame, encode_frame};
use super::paths;
use super::route::{self, Route};
use construct_core::rule_state::network::transport_route::Lane;

pub(crate) type H2SendReq = h2::client::SendRequest<Bytes>;

/// The longest a unary call may take, connecting included.
const UNARY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// How a call whose token the server refused asks for a new one: the refused token, to the client,
/// which decides with the core's `access_renewal` whether to sign in with the device key. The
/// answer is whether a token other than the refused one is now in place.
pub(crate) type RenewToken = Arc<dyn Fn(String, tokio::sync::oneshot::Sender<bool>) + Send + Sync>;

struct Inner {
    host: String,
    port: u16,
    /// Which channel this client is for the VEIL router: signed in, or sealed (no identity).
    lane: Lane,
    /// The connection, and the route generation it was made under.
    session: RwLock<Option<(H2Session, u64)>>,
    token: std::sync::RwLock<Option<String>>,
    device_id: std::sync::RwLock<Option<String>>,
    renew: std::sync::RwLock<Option<RenewToken>>,
}

/// Shared gRPC-over-H2 client. Clone is cheap (`Arc`).
#[derive(Clone)]
pub struct GrpcClient {
    inner: Arc<Inner>,
}

impl GrpcClient {
    /// Parse `server_url` and install the rustls provider. Does not open TCP.
    pub fn new(server_url: &str) -> Self {
        Self::with_lane(server_url, Lane::Auth)
    }

    /// A client that never holds a token (sealed sends, attachments, sticker packs).
    pub fn new_anonymous(server_url: &str) -> Self {
        Self::with_lane(server_url, Lane::Sealed)
    }

    fn with_lane(server_url: &str, lane: Lane) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (host, port) = parse_server_url(server_url);
        Self {
            inner: Arc::new(Inner {
                host,
                port,
                lane,
                session: RwLock::new(None),
                token: std::sync::RwLock::new(None),
                device_id: std::sync::RwLock::new(None),
                renew: std::sync::RwLock::new(None),
            }),
        }
    }

    pub fn set_token(&self, token: Option<String>) {
        *self.inner.token.write().expect("token lock") = token;
    }

    pub fn set_device_id(&self, device_id: Option<String>) {
        *self.inner.device_id.write().expect("device_id lock") = device_id;
    }

    /// Where a refused call asks for a sign-in: the client, which owns the session and its keys.
    pub(crate) fn set_renewal(&self, renew: Option<RenewToken>) {
        *self.inner.renew.write().expect("renew lock") = renew;
    }

    fn token(&self) -> Option<String> {
        self.inner.token.read().expect("token lock").clone()
    }

    /// After the server refused `refused`: whether a token other than it is in place now.
    async fn renewed_after(&self, refused: String) -> bool {
        let Some(renew) = self.inner.renew.read().expect("renew lock").clone() else {
            return false;
        };
        let (answer, answered) = tokio::sync::oneshot::channel();
        renew(refused, answer);
        answered.await.unwrap_or(false)
    }

    pub fn authority(&self) -> String {
        format!("{}:{}", self.inner.host, self.inner.port)
    }

    /// Drop the live H2 session so the next RPC opens a new TCP/TLS connection.
    pub async fn invalidate(&self) {
        route::note_disruption();
        *self.inner.session.write().await = None;
    }

    /// Kept as a name the stream worker already calls.
    pub async fn invalidate_h3(&self) {
        self.invalidate().await;
    }

    /// Connect once: callers racing here share one connection. Checked again under the write
    /// lock, because a second connection replacing the first drops it and every call on it.
    /// A connection made on another route than the current one is replaced.
    async fn ensure(&self) -> Result<(), GrpcError> {
        let fresh = |s: &Option<(H2Session, u64)>| {
            s.as_ref()
                .is_some_and(|(_, made)| *made == route::current().1)
        };
        if fresh(&*self.inner.session.read().await) {
            return Ok(());
        }
        let mut session = self.inner.session.write().await;
        if !fresh(&session) {
            *session = None;
            let (route, generation) = route::open_within(route::TUNNEL_WAIT).await;
            let connection = match route {
                Route::Direct => connect_h2(&self.inner.host, self.inner.port).await?,
                Route::Veil { port } => connect_h2c(port).await?,
                Route::Closed => {
                    return Err(GrpcError::transport("VEIL is on and no front is available"));
                }
            };
            // Made while the route changed: it may be on the old path, and with VEIL turned on
            // that path is not allowed. Dropped; the call fails and the next one reconnects.
            if route::current().1 != generation {
                return Err(GrpcError::transport("the route changed while connecting"));
            }
            *session = Some((connection, generation));
        }
        Ok(())
    }

    async fn send_request(&self) -> Result<H2SendReq, GrpcError> {
        self.inner
            .session
            .read()
            .await
            .as_ref()
            .map(|(s, _)| s.send_request.clone())
            .ok_or_else(|| GrpcError::transport("H2 not connected"))
    }

    /// Unary gRPC call. `path` is `/package.Service/Method`.
    /// One retry after a transport error (new session), and one after the server refused the
    /// token the call carried and a sign-in with the device key replaced it ([`renewing`]).
    pub async fn unary(&self, path: &str, request_bytes: &[u8]) -> Result<Vec<u8>, GrpcError> {
        let since = route::disruptions();
        let result = renewing(
            path,
            self.token(),
            || self.unary_retrying(path, request_bytes),
            |refused| self.renewed_after(refused),
        )
        .await;
        let lane = self.inner.lane;
        match &result {
            Ok(_) => route::report(route::Report::RpcSucceeded { lane }, since),
            Err(e) => {
                if let Some(failure) = route::classify(e) {
                    route::report(route::Report::RpcFailed { lane, failure }, since);
                }
            }
        }
        result
    }

    async fn unary_retrying(&self, path: &str, request_bytes: &[u8]) -> Result<Vec<u8>, GrpcError> {
        match self.unary_timed(path, request_bytes).await {
            Err(e) if e.is_retryable_transport() => {
                debug!("unary '{path}' transport error, retrying once: {e}");
                // The call's own retry, on a new connection: not a disruption from outside, so
                // the failure (if the retry fails too) is still reported.
                *self.inner.session.write().await = None;
                self.unary_timed(path, request_bytes).await
            }
            other => other,
        }
    }

    /// No call waits forever: the orchestrator task awaits some of them, and everything else
    /// waits behind it.
    async fn unary_timed(&self, path: &str, request_bytes: &[u8]) -> Result<Vec<u8>, GrpcError> {
        match tokio::time::timeout(UNARY_TIMEOUT, self.unary_once(path, request_bytes)).await {
            Ok(result) => result,
            Err(_) => {
                *self.inner.session.write().await = None;
                Err(GrpcError::transport(format!("'{path}' timed out")))
            }
        }
    }

    async fn unary_once(&self, path: &str, request_bytes: &[u8]) -> Result<Vec<u8>, GrpcError> {
        self.ensure().await?;
        let mut send_req = self.send_request().await?;
        let token = self.inner.token.read().expect("token lock").clone();
        let device_id = self.inner.device_id.read().expect("device_id lock").clone();
        let authority = self.authority();

        let result = do_unary(
            &mut send_req,
            path,
            &authority,
            request_bytes,
            token.as_deref(),
            device_id.as_deref(),
        )
        .await;

        if matches!(&result, Err(e) if e.is_retryable_transport()) {
            *self.inner.session.write().await = None;
            debug!("H2 dropped after transport error");
        }
        result
    }

    pub(crate) async fn send_request_handle(&self) -> Result<H2SendReq, GrpcError> {
        self.ensure().await?;
        self.send_request().await
    }

    pub(crate) fn auth_headers(&self) -> (Option<String>, Option<String>) {
        (
            self.inner.token.read().expect("token lock").clone(),
            self.inner.device_id.read().expect("device_id lock").clone(),
        )
    }
}

/// A call, and when the server refused the token it carried, the same call once more after a
/// sign-in with the device key put a new one in place. A token the server refuses while the client
/// still holds it as valid is how server #202 broke every client (vault
/// decisions/access-renews-by-device-signature.md, "Выкат 2026-12-02"); here only the stream's
/// refusal led to the sign-in, and a refused send stayed refused until the stream reconnected.
/// **Canon:** Android `AuthSessionManager.withAuthRetry`, iOS `GRPCCallExecutor.handleAuthRetry`.
///
/// Whether to renew is the core's `access_renewal::after_call_failure`: a refusal of the token the
/// call carried, once, never for the sign-in itself (it is how a new token is got, and asking it
/// for one would wait on itself). A failed or held renewal returns the refusal.
async fn renewing<T, C, CF, R, RF>(
    path: &str,
    sent: Option<String>,
    call: C,
    renewed_after: R,
) -> Result<T, GrpcError>
where
    C: Fn() -> CF,
    CF: std::future::Future<Output = Result<T, GrpcError>>,
    R: FnOnce(String) -> RF,
    RF: std::future::Future<Output = bool>,
{
    use construct_core::rule_state::account::access_renewal::{
        AfterCallFailure, CallFailure, after_call_failure,
    };
    use construct_core::rule_state::network::grpc::CallError as SendError;
    let e = match call().await {
        Err(e) => e,
        ok => return ok,
    };
    let failure = CallFailure {
        status: match e.as_send_error() {
            SendError::NoAnswer => None,
            SendError::Status(code) => Some(code),
        },
        carried_token: sent.is_some(),
        is_sign_in: path == paths::AUTH_AUTHENTICATE,
        retried: false,
    };
    match (after_call_failure(failure), sent) {
        (AfterCallFailure::RenewThenRetry, Some(refused)) => {
            if renewed_after(refused).await {
                call().await
            } else {
                Err(e)
            }
        }
        _ => Err(e),
    }
}

pub fn parse_server_url(url: &str) -> (String, u16) {
    let rest = url
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let hostport = rest.split('/').next().unwrap_or(rest);
    if let Some((host, port)) = hostport.split_once(':') {
        (host.to_string(), port.parse().unwrap_or(443))
    } else {
        (hostport.to_string(), 443)
    }
}

pub(crate) fn apply_auth_headers(
    mut builder: http::request::Builder,
    token: Option<&str>,
    device_id: Option<&str>,
) -> http::request::Builder {
    builder = builder
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-encoding", "identity")
        .header(
            "user-agent",
            format!("konstruct-tui/{}", env!("CARGO_PKG_VERSION")),
        );
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    if let Some(id) = device_id {
        builder = builder.header("x-device-id", id);
    }
    builder
}

pub(crate) fn check_grpc_status(headers: &HeaderMap) -> Result<(), GrpcError> {
    let Some(code) = headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u32>().ok())
    else {
        return Ok(());
    };
    if code == 0 {
        return Ok(());
    }
    let msg = percent_decode(
        headers
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
    );
    if code == 16 {
        // Why it refused this device is a number, never the text (`DeviceRefusal`).
        let refusal = headers
            .get(construct_core::rule_state::account::device_refusal::METADATA_KEY)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        return Err(GrpcError::refused(msg, refusal));
    }
    if code == 7 {
        return Err(GrpcError::permission_denied(msg));
    }
    Err(GrpcError::status(code, msg))
}

/// `grpc-message` is percent-encoded on the wire (gRPC over HTTP/2): "already%20taken".
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
        match (bytes[i], hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (b, ..) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Send `data` as the peer's flow-control window allows: a chunk per grant of capacity.
///
/// It waited for capacity for the whole message and then sent it in one go. A message larger
/// than the window (a prekey upload with 99 Kyber keys, ~500 KB) then never got that capacity,
/// and the call hung with the orchestrator task behind it.
pub(crate) async fn send_h2_data(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
) -> Result<(), GrpcError> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let granted = match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(n)) => n,
            Some(Err(e)) => return Err(GrpcError::transport(format!("h2 capacity: {e}"))),
            None => return Err(GrpcError::transport("h2 send stream closed")),
        };
        if granted == 0 {
            continue;
        }
        let chunk = data.split_to(granted.min(data.len()));
        send.send_data(chunk, false)
            .map_err(|e| GrpcError::transport(format!("h2 send_data: {e}")))?;
    }
    Ok(())
}

async fn do_unary(
    send_req: &mut H2SendReq,
    path: &str,
    authority: &str,
    request_bytes: &[u8],
    token: Option<&str>,
    device_id: Option<&str>,
) -> Result<Vec<u8>, GrpcError> {
    let builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", authority);
    let req = apply_auth_headers(builder, token, device_id)
        .body(())
        .map_err(|e| GrpcError::transport(format!("build request: {e}")))?;

    let (resp_fut, mut send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| GrpcError::transport(format!("send_request '{path}': {e}")))?;

    send_h2_data(&mut send_stream, encode_frame(request_bytes)).await?;
    send_stream
        .send_data(Bytes::new(), true)
        .map_err(|e| GrpcError::transport(format!("end stream: {e}")))?;

    let response = resp_fut
        .await
        .map_err(|e| GrpcError::transport(format!("recv_response '{path}': {e}")))?;
    if response.status() != http::StatusCode::OK {
        return Err(GrpcError::transport(format!(
            "HTTP {} from '{path}'",
            response.status()
        )));
    }
    check_grpc_status(response.headers())?;

    let mut recv = response.into_body();
    let mut body = BytesMut::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.map_err(|e| GrpcError::transport(format!("recv_data: {e}")))?;
        let n = chunk.len();
        body.extend_from_slice(&chunk);
        let _ = recv.flow_control().release_capacity(n);
    }

    if let Ok(Some(trailers)) = recv.trailers().await {
        check_grpc_status(&trailers)?;
    }

    if body.is_empty() {
        return Ok(Vec::new());
    }
    let (msg, _) = decode_frame(body.freeze())?;
    Ok(msg.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The refusal number travels in its own trailer and is kept beside the text.
    /// Mutation that reddens it: drop the header read in `check_grpc_status`.
    #[test]
    fn an_unauthenticated_status_keeps_its_refusal_number() {
        let mut headers = HeaderMap::new();
        headers.insert("grpc-status", "16".parse().unwrap());
        headers.insert("grpc-message", "Device%20is%20inactive".parse().unwrap());
        headers.insert("construct-device-refusal", "1".parse().unwrap());
        let e = check_grpc_status(&headers).unwrap_err();
        assert_eq!(
            e.device_refusal(),
            construct_core::rule_state::account::device_refusal::Refusal::Removed
        );
        headers.remove("construct-device-refusal");
        assert_eq!(
            check_grpc_status(&headers).unwrap_err().device_refusal(),
            construct_core::rule_state::account::device_refusal::Refusal::Unspecified,
            "the text alone"
        );
    }

    /// A call the server refused for its token goes again once a sign-in replaced the token, with
    /// the new one; a failed sign-in, a call without a token and the sign-in itself return the
    /// refusal. Mutations that redden it: no second call, the second call without asking, asking
    /// for a token-less call, asking from the sign-in.
    #[tokio::test]
    async fn a_refused_token_is_replaced_by_a_sign_in_and_the_call_goes_once_more() {
        use std::sync::Mutex;
        const SEND: &str = "/shared.proto.services.v1.MessagingService/SendMessage";
        // The server: refuses "old", takes "new".
        let held = Mutex::new("old".to_string());
        let calls = Mutex::new(Vec::new());
        let call = || async {
            let token = held.lock().unwrap().clone();
            calls.lock().unwrap().push(token.clone());
            if token == "new" {
                Ok(token)
            } else {
                Err(GrpcError::unauthenticated("Invalid or expired token"))
            }
        };
        let asked = Mutex::new(Vec::new());
        let sign_in = |works: bool| {
            let (held, asked) = (&held, &asked);
            move |refused: String| async move {
                asked.lock().unwrap().push(refused);
                if works {
                    *held.lock().unwrap() = "new".into();
                }
                works
            }
        };

        assert_eq!(
            renewing(SEND, Some("old".into()), call, sign_in(true))
                .await
                .unwrap(),
            "new"
        );
        assert_eq!(*calls.lock().unwrap(), ["old", "new"]);
        assert_eq!(
            *asked.lock().unwrap(),
            ["old"],
            "asked for the token that was refused"
        );

        for (path, sent, works) in [
            (SEND, Some("old".to_string()), false),
            (SEND, None, true),
            (paths::AUTH_AUTHENTICATE, Some("old".to_string()), true),
        ] {
            *held.lock().unwrap() = "old".into();
            calls.lock().unwrap().clear();
            asked.lock().unwrap().clear();
            let e = renewing(path, sent.clone(), call, sign_in(works))
                .await
                .unwrap_err();
            assert!(
                e.is_unauthenticated(),
                "{path} {sent:?}: the refusal comes back"
            );
            assert_eq!(
                calls.lock().unwrap().len(),
                1,
                "{path} {sent:?}: called once"
            );
            if sent.is_none() || path == paths::AUTH_AUTHENTICATE {
                assert!(
                    asked.lock().unwrap().is_empty(),
                    "{path} {sent:?}: no sign-in asked"
                );
            }
        }
    }

    /// Another error is not a reason to sign in.
    #[tokio::test]
    async fn only_a_refused_token_asks_for_a_sign_in() {
        let asked = std::sync::atomic::AtomicBool::new(false);
        let e = renewing(
            "/x",
            Some("old".into()),
            || async { Err::<(), _>(GrpcError::permission_denied("no")) },
            |_| async {
                asked.store(true, std::sync::atomic::Ordering::SeqCst);
                true
            },
        )
        .await
        .unwrap_err();
        assert!(!e.is_unauthenticated());
        assert!(!asked.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn clones_share_token() {
        let a = GrpcClient::new("https://ams.konstruct.cc:443");
        let b = a.clone();
        a.set_token(Some("tok-1".into()));
        a.set_device_id(Some("dev-1".into()));
        let (token, device) = b.auth_headers();
        assert_eq!(token.as_deref(), Some("tok-1"));
        assert_eq!(device.as_deref(), Some("dev-1"));
    }

    #[test]
    fn a_status_message_is_read_as_the_server_wrote_it() {
        let mut headers = HeaderMap::new();
        headers.insert("grpc-status", "6".parse().unwrap());
        headers.insert(
            "grpc-message",
            "username%20is%20already%20taken".parse().unwrap(),
        );
        let err = check_grpc_status(&headers).unwrap_err();
        assert_eq!(err.to_string(), "grpc 6: username is already taken");
        assert_eq!(percent_decode("50%"), "50%");
    }

    #[test]
    fn parse_url_host_port() {
        assert_eq!(
            parse_server_url("https://ams.konstruct.cc:443"),
            ("ams.konstruct.cc".into(), 443)
        );
        assert_eq!(
            parse_server_url("https://example.com"),
            ("example.com".into(), 443)
        );
    }

    /// A peer whose flow-control window is 16 KB still receives a 200 KB message whole. Before
    /// the message went in chunks, this hung waiting for capacity the window never grants.
    #[tokio::test]
    async fn a_message_larger_than_the_window_is_sent_whole() {
        const LEN: usize = 200_000;
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .initial_window_size(16_384)
                .initial_connection_window_size(16_384)
                .handshake::<_, Bytes>(server_io)
                .await
                .expect("server handshake");
            let (request, _respond) = conn.accept().await.expect("a request").expect("ok");
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut body = request.into_body();
            let mut received = 0;
            while let Some(chunk) = body.data().await {
                let chunk = chunk.expect("data");
                received += chunk.len();
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            received
        });

        let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(connection);
        let (_response, mut send) = client
            .send_request(http::Request::post("/x").body(()).unwrap(), false)
            .expect("request");
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            send_h2_data(&mut send, Bytes::from(vec![7u8; LEN])),
        )
        .await
        .expect("the send finishes")
        .expect("the send succeeds");
        send.send_data(Bytes::new(), true).expect("end of stream");

        assert_eq!(server.await.unwrap(), LEN);
    }

    /// Where calls go follows the route: into the tunnel's local port with the server's own
    /// `host`, nowhere while it is closed (VEIL on, no front — never directly), and a connection
    /// made on an earlier route is not reused.
    #[tokio::test]
    async fn calls_follow_the_route() {
        use std::sync::{Arc, Mutex};
        let _turn = route::TEST_LOCK.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tokio::spawn({
            let (seen, connections) = (seen.clone(), connections.clone());
            async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    connections.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let mut conn = h2::server::handshake(tcp).await.unwrap();
                        while let Some(Ok((request, mut respond))) = conn.accept().await {
                            let host = request
                                .headers()
                                .get("host")
                                .map(|h| h.to_str().unwrap().to_owned());
                            seen.lock().unwrap().push(format!(
                                "{} {}",
                                request.uri().path(),
                                host.unwrap_or_default()
                            ));
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let mut stream = respond.send_response(response, false).unwrap();
                            stream
                                .send_data(Bytes::from_static(&[0, 0, 0, 0, 0]), false)
                                .unwrap();
                            let mut trailers = HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            stream.send_trailers(trailers).unwrap();
                        }
                    });
                }
            }
        });
        let client = GrpcClient::new("https://server.example:443");

        route::set_route(Route::Veil { port });
        client
            .unary("/svc.S/One", b"")
            .await
            .expect("through the tunnel");
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            ["/svc.S/One server.example:443"]
        );

        route::set_route(Route::Closed);
        let err = client.unary("/svc.S/Two", b"").await.unwrap_err();
        assert!(err.to_string().contains("VEIL is on"), "{err}");
        assert_eq!(seen.lock().unwrap().len(), 1, "nothing sent while closed");

        route::set_route(Route::Veil { port });
        client
            .unary("/svc.S/Three", b"")
            .await
            .expect("through the tunnel again");
        assert_eq!(
            connections.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the connection from before the change is not reused"
        );
        route::set_route(Route::Direct);
    }
}
