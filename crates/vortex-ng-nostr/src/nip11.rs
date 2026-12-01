//! A relay's NIP-11 document, read before the relay is used (the draft's relay requirements): a client skips a
//! relay that does not list NIP-40, since every offer and gift wrap carries an `expiration`, and one whose
//! advertised limits leave no room for this channel's events.
//!
//! The document is fetched over the stream a [`NickConnector`] opens, so through Tor when the nicks go through
//! Tor, on a circuit of its own. Only the fields judged here are read; anything else in the document, well
//! formed or not, is ignored.

use std::time::Duration;

use nostr::types::url::{Host, Url};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vortex_ng_channel::socks::{BoxedStream, NickConnector, Outbound};
use vortex_ng_channel::tls;

use crate::private::{MAX_EVENT_CONTENT, MAX_EVENT_MESSAGE};

/// Largest response read, headers included, bytes.
const MAX_RESPONSE: usize = 64 * 1024;
/// Fewest subscriptions per connection a relay must allow (the draft's relay requirements).
pub const MIN_SUBSCRIPTIONS: i64 = 4;
/// Fewest tags per event a relay must allow.
pub const MIN_EVENT_TAGS: i64 = 32;

/// What a usable relay's document says about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayDocument {
    /// The operator's key, as the document gives it (`pubkey`), when it gives one.
    pub operator: Option<String>,
}

/// Why `doc`, a relay's NIP-11 document, rules the relay out, if it does.
pub fn shortfall(doc: &Value) -> Option<String> {
    let nips = doc.get("supported_nips").and_then(Value::as_array);
    if !nips.is_some_and(|nips| nips.iter().any(|n| n.as_u64() == Some(40))) {
        return Some("its NIP-11 document does not list NIP-40 (expiration)".to_string());
    }
    let limitation = doc.get("limitation");
    let field = |name: &str| limitation.and_then(|l| l.get(name));
    let floors = [
        ("max_message_length", MAX_EVENT_MESSAGE as i64),
        ("max_content_length", MAX_EVENT_CONTENT as i64),
        ("max_subscriptions", MIN_SUBSCRIPTIONS),
        ("max_event_tags", MIN_EVENT_TAGS),
    ];
    for (name, floor) in floors {
        if let Some(limit) = field(name).and_then(Value::as_i64)
            && limit < floor
        {
            return Some(format!("its {name} is {limit}, below {floor}"));
        }
    }
    // Every key here is ephemeral and gift wraps go out without AUTH, so a relay that wants AUTH, payment,
    // known writers or proof of work before it takes an event cannot carry this channel.
    for name in ["auth_required", "payment_required", "restricted_writes"] {
        if field(name).and_then(Value::as_bool) == Some(true) {
            return Some(format!("its {name} is set"));
        }
    }
    if let Some(difficulty) = field("min_pow_difficulty").and_then(Value::as_i64)
        && difficulty > 0
    {
        return Some(format!("it wants proof of work ({difficulty} bits)"));
    }
    None
}

/// Read `relay`'s NIP-11 document through `connector` and judge it: the document, or why the relay is not
/// used (no document within `timeout`, or one that rules it out).
pub async fn check(
    relay: &str,
    connector: &NickConnector,
    timeout: Duration,
) -> Result<RelayDocument, String> {
    let doc = tokio::time::timeout(timeout, fetch(relay, connector))
        .await
        .map_err(|_| "its NIP-11 document did not arrive in time".to_string())??;
    if let Some(why) = shortfall(&doc) {
        return Err(why);
    }
    Ok(RelayDocument {
        operator: doc
            .get("pubkey")
            .and_then(Value::as_str)
            .filter(|key| !key.is_empty())
            .map(str::to_string),
    })
}

/// [`check`] for each of `relays` at once, each on a connector of its own from `outbound`: no nick's path,
/// and no two relays' documents on one path.
pub async fn check_all(
    relays: &[String],
    outbound: &Outbound,
    timeout: Duration,
) -> Vec<Result<RelayDocument, String>> {
    futures::future::join_all(
        relays
            .iter()
            .map(|relay| async move { check(relay, &outbound.connector(), timeout).await }),
    )
    .await
}

/// GET `relay`'s NIP-11 document (`Accept: application/nostr+json` on the relay's own URL, `http` for `ws`
/// and `https` for `wss`).
async fn fetch(relay: &str, connector: &NickConnector) -> Result<Value, String> {
    let url = Url::parse(relay).map_err(|_| "not a URL".to_string())?;
    let secure = match url.scheme() {
        "wss" => true,
        "ws" => false,
        _ => return Err("not a ws:// or wss:// URL".to_string()),
    };
    let (host, name) = match url.host() {
        Some(Host::Domain(name)) => (name.to_string(), name.to_string()),
        Some(Host::Ipv4(ip)) => (ip.to_string(), ip.to_string()),
        Some(Host::Ipv6(ip)) => (ip.to_string(), format!("[{ip}]")),
        None => return Err("no host".to_string()),
    };
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "no port".to_string())?;
    let mut stream: BoxedStream = connector
        .connect(&host, port)
        .await
        .map_err(|e| format!("cannot reach it for its NIP-11 document: {e}"))?;
    if secure {
        let config = tls::client_config(tls::web_roots())?;
        stream = tls::secure(stream, &host, &config).await?;
    }
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let authority = match url.port() {
        Some(port) => format!("{name}:{port}"),
        None => name,
    };
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/nostr+json\r\n\
         Connection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("NIP-11 request: {e}"))?;
    document(&read_response(&mut stream).await?)
}

/// Read an HTTP response up to the end of its message: its `Content-Length`, its last chunk, or else the
/// close of the connection. A relay that closes TLS without `close_notify` after a whole message makes the
/// next read fail, so a whole message is never read past; one cut short is refused.
async fn read_response(stream: &mut BoxedStream) -> Result<Vec<u8>, String> {
    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if whole(&response)? {
            return Ok(response);
        }
        let read = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("NIP-11 response: {e}"))?;
        if read == 0 {
            return Ok(response);
        }
        response.extend_from_slice(&buf[..read]);
        if response.len() > MAX_RESPONSE {
            return Err("its NIP-11 document is too large".to_string());
        }
    }
}

fn unusable(why: &str) -> String {
    format!("its NIP-11 document is unusable: {why}")
}

/// What this module reads of an HTTP response's head.
struct Head<'a> {
    /// The status line.
    status: &'a str,
    /// Whether the body is chunked.
    chunked: bool,
    /// The declared `Content-Length`, if any.
    length: Option<usize>,
    /// Where the body starts.
    body: usize,
}

/// The head of `response`, once all of it has arrived.
fn head(response: &[u8]) -> Result<Option<Head<'_>>, String> {
    let Some(end) = find(response, b"\r\n\r\n") else {
        return Ok(None);
    };
    let text =
        std::str::from_utf8(&response[..end]).map_err(|_| unusable("headers are not text"))?;
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let (mut chunked, mut length) = (false, None);
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        let name = name.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked |= value.to_ascii_lowercase().contains("chunked");
        } else if name.eq_ignore_ascii_case("content-length") {
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| unusable("an unreadable Content-Length"))?,
            );
        }
    }
    Ok(Some(Head {
        status,
        chunked,
        length,
        body: end + 4,
    }))
}

/// Whether `response` holds a whole message: its head and its body, to the declared length or the last chunk.
/// A body without either ends only with the connection.
fn whole(response: &[u8]) -> Result<bool, String> {
    let Some(head) = head(response)? else {
        return Ok(false);
    };
    let body = &response[head.body..];
    Ok(if head.chunked {
        dechunk(body).is_some()
    } else {
        head.length.is_some_and(|length| body.len() >= length)
    })
}

/// The JSON object an HTTP response carries, if it is a 200 with one.
fn document(response: &[u8]) -> Result<Value, String> {
    let head = head(response)?.ok_or_else(|| unusable("no end of headers"))?;
    let mut parts = head.status.split(' ');
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) || parts.next() != Some("200") {
        return Err(unusable(&format!(
            "the relay answered {:?}",
            head.status.chars().take(40).collect::<String>()
        )));
    }
    let body = &response[head.body..];
    let body = if head.chunked {
        dechunk(body).ok_or_else(|| unusable("broken chunked encoding"))?
    } else if let Some(length) = head.length {
        body.get(..length)
            .ok_or_else(|| unusable("cut short of its Content-Length"))?
            .to_vec()
    } else {
        body.to_vec()
    };
    let doc: Value = serde_json::from_slice(&body).map_err(|_| unusable("not JSON"))?;
    if !doc.is_object() {
        return Err(unusable("not a JSON object"));
    }
    Ok(doc)
}

/// A chunked HTTP body, joined, once all of it has arrived: the last chunk (`0`), any trailer fields (ignored)
/// and the empty line that ends them.
fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut joined = Vec::new();
    loop {
        let line = find(body, b"\r\n")?;
        let size = std::str::from_utf8(&body[..line]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        body = &body[line + 2..];
        if size == 0 {
            let ended = body.starts_with(b"\r\n") || find(body, b"\r\n\r\n").is_some();
            return ended.then_some(joined);
        }
        let chunk = body.get(..size)?;
        if body.get(size..size.checked_add(2)?)? != b"\r\n" {
            return None;
        }
        joined.extend_from_slice(chunk);
        body = &body[size + 2..];
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    /// The draft's profile of a conforming relay.
    fn conforming() -> Value {
        json!({
            "supported_nips": [1, 9, 11, 40, 42],
            "limitation": {
                "max_message_length": 65536,
                "max_content_length": 65536,
                "max_subscriptions": 4,
                "max_event_tags": 32,
                "auth_required": false,
                "payment_required": false,
                "restricted_writes": false
            }
        })
    }

    #[test]
    fn the_drafts_profile_passes_and_each_shortfall_is_named() {
        assert_eq!(shortfall(&conforming()), None);
        // No limits stated is no limit.
        assert_eq!(shortfall(&json!({"supported_nips": [40]})), None);
        // Exactly the floors.
        assert_eq!(
            shortfall(&json!({"supported_nips": [40], "limitation": {
                "max_message_length": 40000, "max_content_length": 39000,
                "max_subscriptions": 4, "max_event_tags": 32, "min_pow_difficulty": 0}})),
            None
        );
        let short = |change: &dyn Fn(&mut Value)| {
            let mut doc = conforming();
            change(&mut doc);
            shortfall(&doc).expect("ruled out")
        };
        assert!(short(&|d| d["supported_nips"] = json!([1, 11])).contains("NIP-40"));
        assert!(short(&|d| d["supported_nips"] = json!("40")).contains("NIP-40"));
        assert!(
            short(&|d| {
                d.as_object_mut().unwrap().remove("supported_nips");
            })
            .contains("NIP-40")
        );
        for (name, low) in [
            ("max_message_length", 16384),
            ("max_content_length", 38999),
            ("max_subscriptions", 3),
            ("max_event_tags", 20),
        ] {
            assert!(short(&|d| d["limitation"][name] = json!(low)).contains(name));
        }
        for name in ["auth_required", "payment_required", "restricted_writes"] {
            assert!(short(&|d| d["limitation"][name] = json!(true)).contains(name));
        }
        assert!(
            short(&|d| d["limitation"]["min_pow_difficulty"] = json!(8)).contains("proof of work")
        );
    }

    /// A one-shot HTTP server answering `response` to the first request, and the request it got.
    async fn serve(response: Vec<u8>) -> (String, tokio::task::JoinHandle<String>) {
        serve_holding(response, false).await
    }

    /// [`serve`], keeping the connection open afterwards when `hold` (as a relay may, or one that closes TLS
    /// without `close_notify` makes the client see).
    async fn serve_holding(
        response: Vec<u8>,
        hold: bool,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/nostr", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while find(&request, b"\r\n\r\n").is_none() {
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            // A client that stops reading (a document too large) may close first.
            let _ = socket.write_all(&response).await;
            if hold {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
            let _ = socket.shutdown().await;
            String::from_utf8(request).unwrap()
        });
        (url, server)
    }

    fn ok(body: &str, headers: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\n{headers}\r\n{body}")
            .into_bytes()
    }

    #[tokio::test]
    async fn a_document_is_read_from_the_relays_own_url() {
        let mut doc = conforming();
        doc["pubkey"] = json!("ab".repeat(32));
        let (url, server) = serve(ok(&doc.to_string(), "")).await;
        let got = check(&url, &NickConnector::Direct, WAIT).await.unwrap();
        assert_eq!(got.operator, Some("ab".repeat(32)));
        let request = server.await.unwrap();
        let mut lines = request.split("\r\n");
        assert_eq!(lines.next(), Some("GET /nostr HTTP/1.1"));
        let host = url.trim_start_matches("ws://").trim_end_matches("/nostr");
        assert!(request.contains(&format!("\r\nHost: {host}\r\n")));
        assert!(request.contains("\r\nAccept: application/nostr+json\r\n"));
    }

    #[tokio::test]
    async fn a_chunked_document_is_joined() {
        let body = conforming().to_string();
        let (first, rest) = body.split_at(10);
        let chunked = format!(
            "{:x};ext=1\r\n{first}\r\n{:x}\r\n{rest}\r\n0\r\n\r\n",
            first.len(),
            rest.len()
        );
        let (url, _server) = serve(ok(&chunked, "Transfer-Encoding: chunked\r\n")).await;
        assert!(check(&url, &NickConnector::Direct, WAIT).await.is_ok());
    }

    #[tokio::test]
    async fn a_whole_message_is_read_without_waiting_for_the_connection_to_close() {
        let body = conforming().to_string();
        let sized = ok(&body, &format!("Content-Length: {}\r\n", body.len()));
        let chunked = ok(
            &format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len()),
            "Transfer-Encoding: chunked\r\n",
        );
        for response in [sized, chunked] {
            let (url, _server) = serve_holding(response, true).await;
            let quick = Duration::from_secs(5);
            assert!(check(&url, &NickConnector::Direct, quick).await.is_ok());
        }
        // A chunked body cut short after its last chunk, and one cut short of its declared length, are refused
        // when the connection closes.
        let (url, _server) = serve(ok(
            &format!("{:x}\r\n{body}\r\n0\r\n", body.len()),
            "Transfer-Encoding: chunked\r\n",
        ))
        .await;
        let refused = check(&url, &NickConnector::Direct, WAIT).await.unwrap_err();
        assert!(refused.contains("chunked"), "{refused}");
        let cut = ok(&body, &format!("Content-Length: {}\r\n", body.len() + 10));
        let (url, _server) = serve(cut).await;
        let refused = check(&url, &NickConnector::Direct, WAIT).await.unwrap_err();
        assert!(refused.contains("cut short"), "{refused}");
        let (url, _server) = serve(ok(&body, "Content-Length: many\r\n")).await;
        let refused = check(&url, &NickConnector::Direct, WAIT).await.unwrap_err();
        assert!(refused.contains("Content-Length"), "{refused}");
    }

    #[tokio::test]
    async fn a_relay_without_a_usable_document_is_not_used() {
        let refusals: [(Vec<u8>, &str); 6] = [
            (b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec(), "404"),
            (ok("<html></html>", ""), "not JSON"),
            (ok("[40]", ""), "not a JSON object"),
            (ok(r#"{"supported_nips":[1,11]}"#, ""), "NIP-40"),
            (ok("5\r\nabc", "Transfer-Encoding: chunked\r\n"), "chunked"),
            (ok(&" ".repeat(MAX_RESPONSE), ""), "too large"),
        ];
        for (response, why) in refusals {
            let (url, _server) = serve(response).await;
            let refused = check(&url, &NickConnector::Direct, WAIT).await.unwrap_err();
            assert!(refused.contains(why), "{refused:?} should name {why:?}");
        }
        // Nothing listening, and a relay that never answers.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", closed.local_addr().unwrap());
        drop(closed);
        assert!(
            check(&url, &NickConnector::Direct, WAIT)
                .await
                .unwrap_err()
                .contains("reach")
        );
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", silent.local_addr().unwrap());
        let late = check(&url, &NickConnector::Direct, Duration::from_millis(300)).await;
        assert!(late.unwrap_err().contains("in time"));
    }

    #[test]
    fn chunked_bodies_must_be_whole() {
        assert_eq!(dechunk(b"3\r\nabc\r\n0\r\n\r\n").unwrap(), b"abc");
        assert_eq!(dechunk(b"0\r\n\r\n").unwrap(), b"");
        assert_eq!(dechunk(b"3\r\nabcd\r\n0\r\n\r\n"), None);
        assert_eq!(dechunk(b"3\r\nab"), None);
        assert_eq!(dechunk(b"zz\r\nab\r\n"), None);
        assert_eq!(dechunk(b"ffffffffffffffff\r\nab\r\n"), None);
        assert_eq!(dechunk(b"3\r\nabc\r\n"), None);
        // The last chunk is not the end: the empty line after any trailer fields is.
        assert_eq!(dechunk(b"3\r\nabc\r\n0\r\n"), None);
        assert_eq!(dechunk(b"3\r\nabc\r\n0\r\nX-T: 1\r\n"), None);
        assert_eq!(dechunk(b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n").unwrap(), b"abc");
    }
}
