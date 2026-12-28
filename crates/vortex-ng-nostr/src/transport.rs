//! WebSockets to relays, each over a stream a nick's own [`NickConnector`] opens.
//!
//! So everything a nick exchanges with a relay leaves under its own SOCKS credentials or Tor client, whichever
//! library does the talking, and nothing on this machine listens for it that another program could use too. TLS
//! settings are made anew for every connection: a session resumed on another one would tell the relay that both
//! are ours.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_wsocket::Message;
use futures::stream::SplitSink;
use futures::{Sink, SinkExt, StreamExt};
use nostr::types::url::{Host, Url};
use nostr_sdk::error::Error;
use nostr_sdk::transport::websocket::{WebSocketSink, WebSocketStream, WebSocketTransport};
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use vortex_ng_channel::socks::{BoxedStream, NickConnector};
use vortex_ng_channel::tls::{self, RootCertStore};

/// A WebSocket to a relay.
pub(crate) type Socket = tokio_tungstenite::WebSocketStream<BoxedStream>;

/// The largest message heard where a nick subscribes, bytes: what the relay library takes. A smaller limit would let
/// whoever gets a larger event onto the relay end the subscription each time it is sent.
const LARGEST_HEARD: usize = 5 * 1024 * 1024;
/// Bytes set aside for reading, per connection.
const READ_BUFFER: usize = 16 * 1024;
/// What the relay library calls itself: a relay cannot tell our connections from any other client's of its own.
const USER_AGENT: &str = "nostr-sdk/0.45.7";

/// A stream to the host that `url`, a `ws://` or `wss://` one, names: for `wss` one that has proved it is that host,
/// to `roots`.
pub(crate) async fn dial(
    url: &Url,
    way: &NickConnector,
    roots: fn() -> RootCertStore,
) -> Result<BoxedStream, String> {
    let secure = match url.scheme() {
        "wss" => true,
        "ws" => false,
        _ => return Err("not a ws:// or wss:// URL".to_string()),
    };
    // An IPv6 address without the brackets it has in a URL.
    let host = match url.host() {
        Some(Host::Domain(name)) => name.to_string(),
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => ip.to_string(),
        None => return Err("no host".to_string()),
    };
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "no port".to_string())?;
    let stream = way
        .connect(&host, port)
        .await
        .map_err(|e| format!("cannot reach it: {e}"))?;
    if secure {
        tls::secure(stream, &host, &tls::client_config(roots())?).await
    } else {
        Ok(stream)
    }
}

/// Open a WebSocket to `url` by `way`. A message of more than `largest` bytes, whole or in frames, ends it: what a
/// relay sends is held in memory until it is complete.
pub(crate) async fn open(url: &Url, way: &NickConnector, largest: usize) -> Result<Socket, String> {
    open_trusting(url, way, largest, tls::web_roots).await
}

async fn open_trusting(
    url: &Url,
    way: &NickConnector,
    largest: usize,
    roots: fn() -> RootCertStore,
) -> Result<Socket, String> {
    let stream = dial(url, way, roots).await?;
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|e| e.to_string())?;
    request
        .headers_mut()
        .insert("user-agent", HeaderValue::from_static(USER_AGENT));
    let config = WebSocketConfig::default()
        .read_buffer_size(READ_BUFFER)
        .write_buffer_size(0)
        .max_message_size(Some(largest))
        .max_frame_size(Some(largest));
    let opening = tokio_tungstenite::client_async_with_config(request, stream, Some(config));
    let (socket, _) = Box::pin(opening).await.map_err(|e| e.to_string())?;
    Ok(socket)
}

/// Who sees what comes over the relay library's connections before the library does, which passes over what it cannot
/// read, and says nothing of a connection it has lost.
pub(crate) trait Witness: std::fmt::Debug + Send + Sync {
    /// A connection has come about (`up`), or is gone.
    fn changed(&self, up: bool);
    /// The relay said `text`.
    fn said(&self, text: &str);
}

/// A connection somebody is to know of, until it is gone.
struct Witnessed(Arc<dyn Witness>);

impl Witnessed {
    fn by(witness: &Arc<dyn Witness>) -> Witnessed {
        witness.changed(true);
        Witnessed(Arc::clone(witness))
    }
}

impl Drop for Witnessed {
    fn drop(&mut self) {
        self.0.changed(false);
    }
}

/// How the relay library reaches relays by a nick's own way.
#[derive(Clone, Debug)]
pub(crate) struct NickTransport {
    way: Arc<NickConnector>,
    witness: Option<Arc<dyn Witness>>,
}

impl NickTransport {
    pub(crate) fn new(way: Arc<NickConnector>) -> NickTransport {
        NickTransport { way, witness: None }
    }

    /// The same, before the eyes of `witness`.
    pub(crate) fn seen_by(self, witness: Arc<dyn Witness>) -> NickTransport {
        NickTransport {
            witness: Some(witness),
            ..self
        }
    }
}

type Opening<'a> =
    Pin<Box<dyn Future<Output = Result<(WebSocketSink, WebSocketStream), Error>> + Send + 'a>>;

impl WebSocketTransport for NickTransport {
    fn support_ping(&self) -> bool {
        true
    }

    fn connect<'a>(&'a self, url: &'a Url, proxy: Option<SocketAddr>) -> Opening<'a> {
        Box::pin(async move {
            // The way out is the nick's connector. Whoever sets a proxy as well expects it to be used.
            if proxy.is_some() {
                return Err(Error::transport("a nick's connections take no other proxy"));
            }
            let socket = open(url, &self.way, LARGEST_HEARD)
                .await
                .map_err(Error::transport)?;
            let (to_relay, from_relay) = socket.split();
            // The library lets go of this when the connection is over, before it makes another one.
            let witnessed = self.witness.as_ref().map(Witnessed::by);
            let heard = from_relay.filter_map(move |message| {
                std::future::ready(match message {
                    Ok(message) => {
                        let message = read(message);
                        if let (Some(witnessed), Some(Message::Text(text))) = (&witnessed, &message)
                        {
                            witnessed.0.said(text);
                        }
                        message.map(Ok)
                    }
                    Err(e) => Some(Err(Error::transport(e))),
                })
            });
            Ok((
                Box::pin(ToRelay(to_relay)) as WebSocketSink,
                Box::pin(heard) as WebSocketStream,
            ))
        })
    }
}

/// `message` as the relay library has it; `None` for a bare frame, which never comes out of a socket.
fn read(message: tungstenite::Message) -> Option<Message> {
    Some(match message {
        tungstenite::Message::Text(text) => Message::Text(text.to_string()),
        tungstenite::Message::Binary(data) => Message::Binary(data.to_vec()),
        tungstenite::Message::Ping(data) => Message::Ping(data.to_vec()),
        tungstenite::Message::Pong(data) => Message::Pong(data.to_vec()),
        tungstenite::Message::Close(frame) => Message::Close(frame.map(Into::into)),
        tungstenite::Message::Frame(_) => return None,
    })
}

/// A socket's sending half as the relay library has it. (Not `sink_map_err`, which panics when a sink is used again
/// after an error, as the library does: rust-nostr issue 984.)
struct ToRelay(SplitSink<Socket, tungstenite::Message>);

impl Sink<Message> for ToRelay {
    type Error = Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.0.poll_ready_unpin(cx).map_err(Error::transport)
    }

    fn start_send(mut self: Pin<&mut Self>, message: Message) -> Result<(), Error> {
        self.0
            .start_send_unpin(message.into())
            .map_err(Error::transport)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.0.poll_flush_unpin(cx).map_err(Error::transport)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.0.poll_close_unpin(cx).map_err(Error::transport)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::FutureExt;
    use nostr_sdk::transport::websocket::DefaultWebsocketTransport;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use vortex_ng_channel::socks::Outbound;

    use super::*;
    use crate::testing::AuthSocks;
    use crate::testing::tls::{acceptor, other_roots, test_roots};

    /// Longer than anything here takes, also on a machine with much else to do.
    const WAIT: Duration = Duration::from_secs(20);

    async fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    /// The upgrade request that the next connection to `listener` opens with. It is never answered.
    async fn upgrade_request(listener: &TcpListener) -> Vec<String> {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let byte = conn.read_u8().await.unwrap();
            request.push(byte);
        }
        let text = String::from_utf8(request).unwrap();
        text.split("\r\n").map(str::to_string).collect()
    }

    #[tokio::test]
    async fn a_relay_cannot_tell_our_connections_from_the_librarys_own() {
        let (listener, port) = listener().await;
        let ours = NickTransport::new(Arc::new(NickConnector::Direct));
        for at in ["", "/", "/nostr?a=b"] {
            let url = url(&format!("ws://127.0.0.1:{port}{at}"));
            let (mut lines, mut librarys) = (Vec::new(), Vec::new());
            tokio::select! {
                _ = ours.connect(&url, None) => {}
                request = upgrade_request(&listener) => lines = request,
            }
            tokio::select! {
                _ = DefaultWebsocketTransport.connect(&url, None) => {}
                request = upgrade_request(&listener) => librarys = request,
            }
            assert!(lines.contains(&format!("user-agent: {USER_AGENT}")));
            // The key is drawn for each request.
            for request in [&mut lines, &mut librarys] {
                let key = request
                    .iter_mut()
                    .find(|line| line.starts_with("Sec-WebSocket-Key: "));
                *key.unwrap() = "a key".to_string();
            }
            assert_eq!(lines, librarys);
        }
    }

    #[tokio::test]
    async fn no_proxy_but_the_nicks_own_is_used() {
        let (listener, port) = listener().await;
        let proxy = listener.local_addr().unwrap();
        let transport = NickTransport::new(Arc::new(NickConnector::Direct));
        let url = url(&format!("ws://127.0.0.1:{port}"));
        // Refused, and not by somebody who would have been asked.
        let connecting = tokio::time::timeout(WAIT, transport.connect(&url, Some(proxy)));
        assert!(connecting.await.expect("it is asked").is_err());
    }

    /// A relay's side of one WebSocket on `listener`, which sends `frames` as they are.
    fn sends(listener: TcpListener, frames: Vec<Vec<u8>>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(conn).await.unwrap();
            let raw: &mut TcpStream = socket.get_mut();
            for frame in frames {
                // Our side may have hung up by now.
                if raw.write_all(&frame).await.is_err() {
                    break;
                }
            }
            // Held open: whatever ends the connection is our side's doing.
            let _ = raw.read_to_end(&mut Vec::new()).await;
        })
    }

    /// A text frame (or the continuation of one) of `len` bytes, the last of its message or not.
    fn frame(len: usize, first: bool, last: bool) -> Vec<u8> {
        let mut frame = vec![(u8::from(last) << 7) | u8::from(first), 127];
        frame.extend_from_slice(&(len as u64).to_be_bytes());
        frame.resize(frame.len() + len, b'x');
        frame
    }

    #[tokio::test]
    async fn a_message_too_large_ends_the_connection_before_it_is_all_here() {
        const LARGEST: usize = 1000;
        let heard = |frames: Vec<Vec<u8>>| async move {
            let (listener, port) = listener().await;
            let relay = sends(listener, frames);
            let url = url(&format!("ws://127.0.0.1:{port}"));
            let mut socket = open(&url, &NickConnector::Direct, LARGEST).await.unwrap();
            let first = tokio::time::timeout(WAIT, socket.next())
                .await
                .expect("waits for the rest")
                .unwrap();
            drop(socket);
            relay.await.unwrap();
            first.map(|message| message.len())
        };
        // As large as it may be, in one frame or in several.
        assert_eq!(
            heard(vec![frame(LARGEST, true, true)]).await.unwrap(),
            LARGEST
        );
        let halves = vec![
            frame(LARGEST / 2, true, false),
            frame(LARGEST / 2, false, true),
        ];
        assert_eq!(heard(halves).await.unwrap(), LARGEST);
        // One frame that says it is larger, of which nothing more comes; and frames that add up to more, though
        // none is the last.
        let mut announced = frame(LARGEST + 1, true, true);
        announced.truncate(10);
        assert!(heard(vec![announced]).await.is_err());
        let endless = vec![frame(LARGEST, true, false), frame(1, false, false)];
        assert!(heard(endless).await.is_err());
    }

    /// A relay behind TLS that takes one WebSocket, with the test certificate (for `irc.test`), and whether one came
    /// about.
    fn behind_tls(listener: TcpListener) -> tokio::task::JoinHandle<bool> {
        tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            match acceptor().accept(conn).await {
                Ok(conn) => tokio_tungstenite::accept_async(conn).await.is_ok(),
                Err(_) => false,
            }
        })
    }

    #[tokio::test]
    async fn a_wss_relay_proves_who_it_is_through_the_proxy_too() {
        let proxy = AuthSocks::start().await.unwrap();
        let way = Outbound::IsolatingProxy(proxy.addr()).connector();
        for (host, roots, trusted) in [
            ("irc.test", test_roots as fn() -> RootCertStore, true),
            ("other.test", test_roots, false),
            ("irc.test", other_roots, false),
        ] {
            let (listener, port) = listener().await;
            let relay = behind_tls(listener);
            let url = url(&format!("wss://{host}:{port}"));
            let opened = open_trusting(&url, &way, 1000, roots).await;
            assert_eq!(opened.is_ok(), trusted, "{host}");
            assert_eq!(relay.await.unwrap(), trusted, "{host}");
        }
        // The name was the proxy's to resolve.
        assert!(proxy.seen().iter().all(|(_, to)| to.contains(".test:")));
    }

    #[tokio::test]
    async fn only_a_relays_url_is_dialled_an_ipv6_one_too() {
        let way = NickConnector::Direct;
        // Somebody would take the connection.
        let (listener, port) = listener().await;
        for scheme in ["http", "https"] {
            let not_one = url(&format!("{scheme}://127.0.0.1:{port}/"));
            let dialling = tokio::time::timeout(WAIT, dial(&not_one, &way, tls::web_roots));
            assert!(dialling.await.expect("it is dialled").is_err());
        }
        assert!(listener.accept().now_or_never().is_none(), "it was dialled");
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            // No IPv6 on this machine.
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let url = url(&format!("ws://[::1]:{port}"));
        assert!(dial(&url, &way, tls::web_roots).await.is_ok());
    }
}
