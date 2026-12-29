//! One JSON-RPC call at a time over HTTP, and each sent once.
//!
//! jsonrpc's own transport sends a call again, on a new connection, when no answer to it comes. The call may be a
//! broadcast with a deadline, and the node on the new connection may be another than before (restarted on another
//! network, say): whoever asks has to look at both first. So a call without an answer fails here. And once a network is
//! required, a new connection carries nothing before the node on it has said that it is on that one. A node, or a proxy
//! in front of it, that closes each connection after one answer can then not be used: neither Bitcoin Core nor rbitcoin
//! does that.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use jsonrpc::{Request, Response};
use vortex_ng_core::bitcoin::Network;
use vortex_ng_core::bitcoin::base64::Engine;
use vortex_ng_core::bitcoin::base64::engine::general_purpose::STANDARD;
use vortex_ng_core::host::{ONION_REFUSED, is_onion};

use crate::{ChainError, chain_error, network_of};

/// How long a connection may have been idle and still carry the next call. Bitcoin Core and rbitcoin close one after 30
/// seconds, and a call that crosses with the closing is lost.
const IDLE: Duration = Duration::from_secs(10);
/// The most an answer's head may hold.
const MAX_HEAD: u64 = 64 * 1024;
/// The most an answer's body may hold: twice the largest one asked for, a block of 4 MB in hex.
const MAX_BODY: usize = 16 * 1024 * 1024;
/// The call whose answer names the node's network.
const INFO: &str = "getblockchaininfo";

/// What the [`CoreRpc`](crate::CoreRpc) that shares it wants of the connection its next call goes out on.
#[derive(Clone, Copy, Default)]
pub(crate) struct Terms {
    /// The network the node on it has to be on, if any.
    pub(crate) network: Option<Network>,
    /// Whether it has to be the one the last call left open.
    pub(crate) at_once: bool,
}

pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A node's HTTP side. It holds the login, so it has no `Debug`.
pub(crate) struct Http {
    /// Where the node may listen: the first of them that takes a connection is asked.
    addresses: Vec<SocketAddr>,
    /// What every request begins with, up to the length of its body. The login is in it.
    head: String,
    /// How long making a connection may take, all addresses together, and then each call on it.
    timeout: Duration,
    terms: Arc<Mutex<Terms>>,
    /// The connection the last call left open.
    open: Mutex<Option<Connection>>,
}

/// The socket of a connection. A call has `limit` to be sent and answered in full, however slowly the answer comes in.
struct Socket {
    stream: TcpStream,
    limit: Duration,
    /// When the call that is on it now has to be over.
    until: Instant,
}

impl Socket {
    /// A call goes out on it now.
    fn begin(&mut self) {
        self.until = Instant::now() + self.limit;
    }

    /// How long the call that is on it may still take.
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

impl Read for Socket {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buffer)
    }
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

struct Connection {
    stream: BufReader<Socket>,
    /// When it last carried an answer.
    used: Instant,
    /// Whether the node leaves it open after that answer.
    stays: bool,
    /// The network the node on it was found to be on, once one was required.
    network: Option<Network>,
}

/// An answer as HTTP carries it.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    body: Vec<u8>,
    /// Whether the node leaves the connection open after it.
    stays: bool,
}

fn broken(why: &str) -> ChainError {
    ChainError::Transport(why.into())
}

/// What went wrong before a call was sent.
fn not_sent(e: ChainError) -> ChainError {
    match e {
        ChainError::Transport(why) => ChainError::NotSent(why),
        e => e,
    }
}

/// Why a connection failed.
fn lost(e: std::io::Error) -> ChainError {
    match e.kind() {
        // How a socket says that its time limit has passed.
        ErrorKind::WouldBlock | ErrorKind::TimedOut => broken("no answer in time"),
        ErrorKind::UnexpectedEof => broken("the node closed the connection within an answer"),
        _ => ChainError::Transport(e.to_string()),
    }
}

/// What `connect` gets from the first of `addresses` that gives it something. They have `limit` between them, and each
/// may take an even share of what is left of it: one that says nothing takes the time of none behind it. Once none is
/// left, no other is tried. `now` tells the time.
fn first_to_answer<T>(
    addresses: &[SocketAddr],
    limit: Duration,
    now: impl Fn() -> Instant,
    mut connect: impl FnMut(&SocketAddr, Duration) -> std::io::Result<T>,
) -> Result<T, ChainError> {
    let until = now() + limit;
    let mut why = broken("the node's URL names no address");
    for (address, still) in addresses.iter().zip((1..=addresses.len()).rev()) {
        let left = until.saturating_duration_since(now());
        let share = left / u32::try_from(still).unwrap_or(u32::MAX);
        if share.is_zero() {
            return Err(broken("no answer in time"));
        }
        match connect(address, share) {
            Ok(answer) => return Ok(answer),
            Err(e) => why = lost(e),
        }
    }
    Err(why)
}

impl Http {
    /// The node at `url`, asked with `login` (`user:password`). No connection is made yet.
    pub(crate) fn new(
        url: &str,
        login: &str,
        timeout: Duration,
        terms: Arc<Mutex<Terms>>,
    ) -> Result<Http, ChainError> {
        let ((name, port), host, path) =
            url_parts(url).map_err(|why| ChainError::NotSent(why.into()))?;
        let addresses: Vec<SocketAddr> = (name, port)
            .to_socket_addrs()
            .map_err(|e| ChainError::NotSent(format!("{name}: {e}")))?
            .collect();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Basic {}\r\n\
             Content-Type: application/json\r\nContent-Length: ",
            STANDARD.encode(login)
        );
        Ok(Http {
            addresses,
            head,
            timeout,
            terms,
            open: Mutex::new(None),
        })
    }

    /// A connection to the first of the node's addresses that takes one.
    fn reach(&self) -> Result<Connection, ChainError> {
        let stream = first_to_answer(
            &self.addresses,
            self.timeout,
            Instant::now,
            TcpStream::connect_timeout,
        )?;
        let now = Instant::now();
        Ok(Connection {
            stream: BufReader::new(Socket {
                stream,
                limit: self.timeout,
                until: now,
            }),
            used: now,
            stays: true,
            network: None,
        })
    }

    /// A new connection. With a network `required`, the node on it has said that it is on that.
    fn connect(&self, required: Option<Network>) -> Result<Connection, ChainError> {
        let mut connection = self.reach()?;
        if required.is_some() {
            let nothing = jsonrpc::try_arg([(); 0]).map_err(|_| ChainError::Parse("params"))?;
            let which = Request {
                method: INFO,
                params: Some(&nothing),
                id: 0.into(),
                jsonrpc: Some("2.0"),
            };
            let answer = connection.ask(&self.head, &which)?;
            connection.hear_network(&answer, required)?;
            if !connection.stays {
                return Err(broken(
                    "the node, or a proxy in front of it, closes the connection once it has named its network: no \
                     call can follow on it",
                ));
            }
        }
        Ok(connection)
    }

    fn send(&self, request: &Request) -> Result<Response, ChainError> {
        let Terms { network, at_once } = *locked(&self.terms);
        // This call may be the first on a connection: its own answer names the network.
        let names_it = request.method == INFO;
        let mut open = locked(&self.open);
        // Taken out, so that a call that fails leaves none open: its answer may still come, and is not the next call's.
        let left_open = open
            .take()
            .filter(|left| left.is_quiet() && (names_it || left.network == network));
        let mut connection = match left_open {
            Some(connection) => connection,
            None if at_once => {
                return Err(ChainError::NotSent(
                    "the connection to the node is gone".into(),
                ));
            }
            None => self
                .connect(network.filter(|_| !names_it))
                .map_err(not_sent)?,
        };
        let answer = connection.ask(&self.head, request)?;
        if names_it {
            connection.hear_network(&answer, network)?;
        }
        if connection.stays {
            *open = Some(connection);
        }
        Ok(answer)
    }
}

impl jsonrpc::Transport for Http {
    fn send_request(&self, request: Request) -> Result<Response, jsonrpc::Error> {
        self.send(&request)
            .map_err(|e| jsonrpc::Error::Transport(Box::new(e)))
    }

    fn send_batch(&self, _: &[Request]) -> Result<Vec<Response>, jsonrpc::Error> {
        Err(jsonrpc::Error::Transport("one call at a time".into()))
    }

    fn fmt_target(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a Bitcoin node")
    }
}

impl Connection {
    /// Whether the next call may go over it: used a moment ago, not closed by the node, and with nothing on it that
    /// nobody asked for.
    fn is_quiet(&self) -> bool {
        let socket = &self.stream.get_ref().stream;
        let nothing_there = || {
            let looked = socket.set_nonblocking(true).map(|()| socket.peek(&mut [0]));
            let nothing = matches!(looked, Ok(Err(e)) if e.kind() == ErrorKind::WouldBlock);
            nothing && socket.set_nonblocking(false).is_ok()
        };
        self.used.elapsed() < IDLE && self.stream.buffer().is_empty() && nothing_there()
    }

    /// Send `request`, once, and read the answer to it.
    fn ask(&mut self, head: &str, request: &Request) -> Result<Response, ChainError> {
        let body = serde_json::to_vec(request).map_err(|_| ChainError::Parse("params"))?;
        let mut bytes = format!("{head}{}\r\n\r\n", body.len()).into_bytes();
        bytes.extend(body);
        let socket = self.stream.get_mut();
        socket.begin();
        socket.write_all(&bytes).map_err(lost)?;
        let answer = read_answer(&mut self.stream)?;
        self.used = Instant::now();
        self.stays = answer.stays;
        // Core before 28 tells an RPC error with a status of its own, later ones and rbitcoin with 200: what is wrong
        // is in the body either way. A body that is no answer to a call comes with the status only (Core's queue of
        // calls is full, say).
        let response: Response = serde_json::from_slice(&answer.body).map_err(|e| {
            ChainError::Transport(match answer.status {
                200 => format!("not an answer to a call: {e}"),
                status => format!("HTTP status {status}"),
            })
        })?;
        if response.id != request.id {
            return Err(broken("the node answers another call"));
        }
        Ok(response)
    }

    /// Take in what the node says of its network in `answer`, which must be the one `required`.
    fn hear_network(
        &mut self,
        answer: &Response,
        required: Option<Network>,
    ) -> Result<(), ChainError> {
        let Some(wanted) = required else {
            return Ok(());
        };
        let on = network_of(&answer.result().map_err(chain_error)?)?;
        if on != wanted {
            return Err(ChainError::OtherNetwork { on, wanted });
        }
        self.network = required;
        Ok(())
    }
}

/// The host to look up with its port, the host as the URL has it, and the path, of a node's URL.
fn url_parts(url: &str) -> Result<((&str, u16), &str, &str), &'static str> {
    if url.contains(|c: char| c.is_control() || c.is_whitespace()) {
        return Err("a node's URL has no spaces in it");
    }
    let (rest, usual_port) = match url.split_once("://") {
        Some(("http", rest)) => (rest, 80),
        Some(_) => return Err("a node is asked over plain HTTP only: http://<host>:<port>"),
        None => (url, 8332),
    };
    // Also behind the first '/': there may be one in the password.
    if rest.contains('@') {
        return Err("a node's URL has no login in it: that is given apart from it");
    }
    let (host, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) if !port.ends_with(']') => (name, Some(port)),
        _ => (host, None),
    };
    let in_brackets = name
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'));
    let name = match in_brackets {
        Some(name) => name,
        None if name.contains(':') => {
            return Err("an IPv6 address stands in brackets in a URL: http://[::1]:<port>");
        }
        None => name,
    };
    if name.is_empty() {
        return Err("a node's URL names a host");
    }
    if is_onion(name) {
        return Err(ONION_REFUSED);
    }
    let port: u16 = match port {
        Some(port) => port
            .parse()
            .map_err(|_| "the port in a node's URL is a number up to 65535")?,
        None => usual_port,
    };
    Ok(((name, port), host, path))
}

/// The next line of an answer's head, without its end.
fn head_line(head: &mut impl BufRead) -> Result<String, ChainError> {
    let mut line = String::new();
    head.read_line(&mut line).map_err(lost)?;
    if !line.ends_with('\n') {
        return Err(broken("the node closed the connection without an answer"));
    }
    Ok(line.trim_end().to_string())
}

/// Read the answer to one request.
fn read_answer(from: &mut impl BufRead) -> Result<Answer, ChainError> {
    let mut head = from.by_ref().take(MAX_HEAD);
    let status: u16 = head_line(&mut head)?
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3)?.parse().ok())
        .ok_or_else(|| broken("the node does not answer in HTTP/1.1"))?;
    let (mut length, mut stays) = (None, true);
    loop {
        let line = head_line(&mut head)?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| broken("the node does not answer in HTTP/1.1"))?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let bytes = value.parse().ok().filter(|bytes| *bytes <= MAX_BODY);
                length = Some(bytes.ok_or_else(|| broken("an answer of an impossible length"))?);
            }
            "transfer-encoding" => return Err(broken("the node answers in chunks")),
            "connection" => {
                let closes = |option: &str| option.trim().eq_ignore_ascii_case("close");
                stays &= !value.split(',').any(closes);
            }
            _ => {}
        }
    }
    // A refused login is told by the status alone: a body, if one comes, is not read, and its length may be missing.
    if status == 401 {
        return Err(broken("the node refuses the login (HTTP status 401)"));
    }
    let mut body = Vec::new();
    if let Some(length) = length {
        body.resize(length, 0);
        from.read_exact(&mut body).map_err(lost)?;
    } else {
        // The end of the connection is the end of the answer.
        stays = false;
        let most = MAX_BODY as u64 + 1;
        from.take(most).read_to_end(&mut body).map_err(lost)?;
        if body.len() > MAX_BODY {
            return Err(broken("an answer of an impossible length"));
        }
    }
    Ok(Answer {
        status,
        body,
        stays,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::{Value, json};
    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_core::bitcoin::{OutPoint, Transaction, Txid};

    use super::*;
    use crate::{Auth, CoreRpc, Utxo};

    /// What a node does with one connection: it says that it is on `on` (nothing while it starts: then each answer is an
    /// error), answers that many calls, and `ends` it.
    #[derive(Clone, Copy)]
    struct Serves {
        on: &'static str,
        answers: usize,
        ends: Ends,
    }

    #[derive(Clone, Copy)]
    enum Ends {
        /// It closes it right after its last answer.
        Closed,
        /// Its last answer says that it closes it. It takes one more call all the same.
        AsSaid,
        /// It takes one more call and closes it without an answer.
        Silent,
        /// Its last answer has more behind it that nobody asked for. It takes one more call too.
        Talking,
    }

    /// One that answers for as long as it is asked.
    const REGTEST: Serves = Serves {
        on: "regtest",
        answers: usize::MAX,
        ends: Ends::Closed,
    };

    /// A node that serves the connections of a plan one after another, and none after them.
    struct Node {
        url: String,
        auth: Auth,
        /// The calls it got, each with the number of its connection.
        calls: Arc<Mutex<Vec<(usize, String)>>>,
        /// How many connections it has closed.
        closed: Arc<AtomicUsize>,
    }

    impl Node {
        fn start(plan: &[Serves]) -> Node {
            let password = format!("{:016x}", vortex_ng_core::tx::random_u64());
            let login = STANDARD.encode(format!("user:{password}"));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let node = Node {
                url: format!("http://{address}/a"),
                auth: Auth::UserPass("user".into(), password),
                calls: Arc::default(),
                closed: Arc::default(),
            };
            let begins = [
                "POST /a HTTP/1.1".to_string(),
                format!("Host: {address}"),
                format!("Authorization: Basic {login}"),
            ];
            let (plan, calls, closed) = (
                plan.to_vec(),
                Arc::clone(&node.calls),
                Arc::clone(&node.closed),
            );
            std::thread::spawn(move || {
                for (at, serves) in plan.into_iter().enumerate() {
                    let mut stream = BufReader::new(listener.accept().unwrap().0);
                    let mut left = serves.answers;
                    while let Some((head, call)) = read_call(&mut stream) {
                        assert_eq!(head[..3], begins);
                        let method = call["method"].as_str().unwrap().to_string();
                        calls.lock().unwrap().push((at, method.clone()));
                        if left == 0 {
                            break;
                        }
                        left -= 1;
                        let result = match method.as_str() {
                            INFO => json!({"chain": serves.on, "blocks": 200}),
                            _ => Value::Null,
                        };
                        let starting = json!({"code": -28, "message": "Loading block index"});
                        let error = serves.on.is_empty().then_some(starting);
                        let body = json!({"result": result, "error": error, "id": call["id"]});
                        let (says, more) = match serves.ends {
                            Ends::AsSaid if left == 0 => ("Connection: close\r\n", ""),
                            Ends::Talking if left == 0 => ("", "HTTP/1.1 200 OK\r\n"),
                            _ => ("", ""),
                        };
                        let mut answer = http(200, says, &body.to_string());
                        answer.extend(more.bytes());
                        let _ = stream.get_mut().write_all(&answer);
                        if left == 0 && matches!(serves.ends, Ends::Closed) {
                            break;
                        }
                    }
                    drop(stream);
                    closed.fetch_add(1, Ordering::SeqCst);
                }
            });
            node
        }

        fn log_in(&self) -> CoreRpc {
            CoreRpc::new(&self.url, &self.auth, Duration::from_secs(5)).unwrap()
        }

        /// The calls it got since the last look.
        fn calls(&self) -> Vec<(usize, String)> {
            std::mem::take(&mut self.calls.lock().unwrap())
        }

        /// Wait until it has closed that many connections.
        fn has_closed(&self, connections: usize) {
            while self.closed.load(Ordering::SeqCst) < connections {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn http(status: u16, more: &str, body: &str) -> Vec<u8> {
        let length = body.len();
        format!("HTTP/1.1 {status} Status\r\n{more}Content-Length: {length}\r\n\r\n{body}").into()
    }

    /// The next call on `from`, the lines of its head and its body, or `None` once the client has closed it.
    fn read_call(from: &mut BufReader<TcpStream>) -> Option<(Vec<String>, Value)> {
        let (mut head, mut length) = (Vec::new(), 0);
        loop {
            let mut line = String::new();
            if from.read_line(&mut line).ok()? == 0 {
                return None;
            }
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some(bytes) = line.strip_prefix("Content-Length: ") {
                length = bytes.parse().unwrap();
            }
            head.push(line.to_string());
        }
        let mut body = vec![0; length];
        from.read_exact(&mut body).ok()?;
        Some((head, serde_json::from_slice(&body).unwrap()))
    }

    fn info(connection: usize) -> (usize, String) {
        (connection, INFO.into())
    }

    fn gettxout(connection: usize) -> (usize, String) {
        (connection, "gettxout".into())
    }

    fn look(node: &CoreRpc) -> Result<Option<Utxo>, ChainError> {
        node.utxo(&OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        })
    }

    #[test]
    fn a_call_without_an_answer_is_not_sent_again() {
        let tx = Transaction {
            version: vortex_ng_core::bitcoin::transaction::Version::TWO,
            lock_time: vortex_ng_core::bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        // Neither on a new connection nor on one that has carried calls before.
        for before in [0, 2] {
            let silent = Serves {
                answers: before,
                ends: Ends::Silent,
                ..REGTEST
            };
            let node = Node::start(&[silent, REGTEST]);
            let chain = node.log_in();
            for _ in 0..before {
                assert_eq!(look(&chain), Ok(None));
            }
            assert_eq!(node.calls(), vec![gettxout(0); before]);
            let sent = chain.broadcast(&tx);
            assert!(matches!(sent, Err(ChainError::Transport(_))), "{sent:?}");
            assert_eq!(node.calls(), [(0, "sendrawtransaction".to_string())]);
            // The next one is a call of its own.
            assert_eq!(look(&chain), Ok(None));
            assert_eq!(node.calls(), [gettxout(1)]);
        }
    }

    #[test]
    fn a_node_that_comes_back_on_another_network_is_asked_nothing_else() {
        let first = Serves {
            answers: 2,
            ..REGTEST
        };
        let other = Serves {
            on: "signet",
            ..REGTEST
        };
        let starting = Serves { on: "", ..REGTEST };
        let node = Node::start(&[first, starting, other, other, REGTEST]);
        let chain = node.log_in();
        chain.require(Network::Regtest).unwrap();
        assert_eq!(look(&chain), Ok(None));
        node.has_closed(1);
        // It is back, but does not say yet which one it is on.
        let not_yet = look(&chain);
        assert!(
            matches!(not_yet, Err(ChainError::Rpc { code: -28, .. })),
            "{not_yet:?}"
        );
        let refused = Err(ChainError::OtherNetwork {
            on: Network::Signet,
            wanted: Network::Regtest,
        });
        assert_eq!(look(&chain), refused);
        // Nor is it believed what it says of its chain.
        assert_eq!(chain.tip_height(), refused.map(|_| 0));
        // Once it is the right one, it is asked again.
        assert_eq!(look(&chain), Ok(None));
        let calls = [
            info(0),
            gettxout(0),
            info(1),
            info(2),
            info(3),
            info(4),
            gettxout(4),
        ];
        assert_eq!(node.calls(), calls);
        // Another network can be asked for. The connection has to go by that from then on.
        assert!(chain.require(Network::Signet).is_err());
        assert!(look(&chain).is_err());
        assert_eq!(node.calls(), [info(4)]);
    }

    #[test]
    fn a_connection_carries_calls_until_the_node_closes_it() {
        let first = Serves {
            answers: 3,
            ..REGTEST
        };
        let node = Node::start(&[first, REGTEST]);
        let chain = node.log_in();
        chain.require(Network::Regtest).unwrap();
        assert_eq!(look(&chain), Ok(None));
        assert_eq!(look(&chain), Ok(None));
        node.has_closed(1);
        assert_eq!(look(&chain), Ok(None));
        assert_eq!(look(&chain), Ok(None));
        let calls = [
            info(0),
            gettxout(0),
            gettxout(0),
            info(1),
            gettxout(1),
            gettxout(1),
        ];
        assert_eq!(node.calls(), calls);
    }

    #[test]
    fn a_node_that_closes_after_each_answer_is_asked_nothing_but_its_network() {
        let once = Serves {
            answers: 1,
            ends: Ends::AsSaid,
            ..REGTEST
        };
        let node = Node::start(&[once; 3]);
        let chain = node.log_in();
        chain.require(Network::Regtest).unwrap();
        let refused = look(&chain);
        assert!(
            matches!(&refused, Err(ChainError::NotSent(why)) if why.contains("closes")),
            "{refused:?}"
        );
        assert_eq!(chain.tip_height(), Ok(200));
        assert_eq!(node.calls(), [info(0), info(1), info(2)]);
    }

    #[test]
    fn a_call_that_goes_out_at_once_waits_for_no_connection() {
        let first = Serves {
            answers: 2,
            ..REGTEST
        };
        let node = Node::start(&[first, REGTEST]);
        let mut chain = node.log_in();
        // None is open yet.
        let gone = Err(ChainError::NotSent(
            "the connection to the node is gone".into(),
        ));
        assert_eq!(chain.at_once(look), gone);
        chain.require(Network::Regtest).unwrap();
        assert_eq!(chain.at_once(look), Ok(None));
        assert_eq!(node.calls(), [info(0), gettxout(0)]);
        node.has_closed(1);
        assert_eq!(chain.at_once(look), gone);
        // That ends with the call: the next one waits, and its connection is the node's second.
        assert_eq!(look(&chain), Ok(None));
        assert_eq!(node.calls(), [info(1), gettxout(1)]);
    }

    #[test]
    fn only_a_call_that_was_sent_may_have_reached_the_node() {
        let nobody = CoreRpc::new(
            "http://127.0.0.1:1",
            &Auth::UserPass("user".into(), String::new()),
            Duration::from_secs(5),
        );
        let refused = look(&nobody.unwrap());
        assert!(
            matches!(refused, Err(ChainError::NotSent(_))),
            "{refused:?}"
        );
        // The node hangs up without an answer: on its second connection to the question for its network, on its third to
        // the call that follows it.
        let silent = |answers| Serves {
            answers,
            ends: Ends::Silent,
            ..REGTEST
        };
        let node = Node::start(&[REGTEST, silent(0), silent(1)]);
        let chain = node.log_in();
        assert_eq!(look(&chain), Ok(None));
        // Its first connection is from before a network was required. It is still open, and must not carry the next call.
        locked(&chain.terms).network = Some(Network::Regtest);
        let not_sent = look(&chain);
        assert!(
            matches!(not_sent, Err(ChainError::NotSent(_))),
            "{not_sent:?}"
        );
        assert_eq!(node.calls(), [gettxout(0), info(1)]);
        let lost = look(&chain);
        assert!(matches!(lost, Err(ChainError::Transport(_))), "{lost:?}");
        assert_eq!(node.calls(), [info(2), gettxout(2)]);
    }

    #[test]
    fn what_nobody_asked_for_is_not_taken_for_an_answer() {
        let talking = Serves {
            answers: 1,
            ends: Ends::Talking,
            ..REGTEST
        };
        let node = Node::start(&[talking, REGTEST]);
        let chain = node.log_in();
        assert_eq!(look(&chain), Ok(None));
        assert_eq!(look(&chain), Ok(None));
        assert_eq!(node.calls(), [gettxout(0), gettxout(1)]);
    }

    #[test]
    fn a_connection_that_was_idle_carries_no_call() {
        let node = Node::start(&[REGTEST, REGTEST]);
        let Auth::UserPass(user, password) = &node.auth else {
            unreachable!()
        };
        let login = format!("{user}:{password}");
        let http = Http::new(&node.url, &login, Duration::from_secs(5), Arc::default());
        let mut http = http.unwrap_or_else(|e| panic!("{e}"));
        // Where nobody listens, the next of the node's addresses is tried.
        http.addresses.insert(0, ([127, 0, 0, 1], 1).into());
        let ask = || {
            http.send(&Request {
                method: "gettxout",
                params: None,
                id: 1.into(),
                jsonrpc: Some("2.0"),
            })
        };
        assert!(ask().is_ok() && ask().is_ok());
        locked(&http.open).as_mut().unwrap().used -= IDLE;
        assert!(ask().is_ok());
        assert_eq!(node.calls(), [gettxout(0), gettxout(0), gettxout(1)]);
    }

    #[test]
    fn the_addresses_of_a_node_share_the_time_for_a_connection() {
        let addresses: Vec<SocketAddr> =
            (1..=4).map(|port| ([127, 0, 0, 1], port).into()).collect();
        let limit = Duration::from_secs(60);
        // What comes of it, what each may take and how long it all takes, when the first `silent` of them say nothing
        // (and are given up `late`), and the others up to the last refuse.
        let ask = |silent: u16, late: Duration, last: u16| {
            let began = Instant::now();
            let clock = Cell::new(began);
            let mut shares = Vec::new();
            let connect = |address: &SocketAddr, share: Duration| {
                shares.push(share);
                match address.port() {
                    port if port <= silent => {
                        clock.set(clock.get() + share + late);
                        Err(ErrorKind::TimedOut.into())
                    }
                    port if port == last => Ok(port),
                    _ => Err(ErrorKind::ConnectionRefused.into()),
                }
            };
            let got = first_to_answer(&addresses, limit, || clock.get(), connect);
            (got, shares, clock.get() - began)
        };
        let silence = || Err(ChainError::Transport("no answer in time".into()));
        let secs = |all: &[u64]| all.iter().copied().map(Duration::from_secs).collect();
        let on_time = Duration::ZERO;
        // All of them are silent: they take no longer than one would.
        assert_eq!(ask(4, on_time, 0), (silence(), secs(&[15; 4]), limit));
        // One that answers behind two silent ones is still asked, and has time for it.
        let (got, shares, took) = ask(2, on_time, 3);
        assert_eq!((got, shares), (Ok(3), secs(&[15; 3])));
        assert_eq!(took, limit / 2);
        // Those that refuse at once leave their time to the last.
        let (got, shares, _) = ask(0, on_time, 4);
        assert_eq!((got, shares), (Ok(4), secs(&[15, 20, 30, 60])));
        // Once the time is up, no other is asked, not even one that would answer.
        let (got, shares, _) = ask(2, limit / 2, 3);
        assert_eq!((got, shares), (silence(), secs(&[15, 5])));
    }

    #[test]
    fn a_node_that_says_nothing_is_not_waited_for_without_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = listener.local_addr().unwrap().to_string();
        let login = Auth::UserPass("user".into(), String::new());
        let chain = CoreRpc::new(&url, &login, Duration::from_millis(100)).unwrap();
        let mut open = Vec::new();
        for _ in 0..2 {
            let silence = ChainError::Transport("no answer in time".into());
            assert_eq!(look(&chain), Err(silence));
            // Each on a connection of its own: an answer that comes late is not the next call's.
            open.push(listener.accept().unwrap());
        }
    }

    #[test]
    fn an_answer_that_trickles_in_is_not_waited_for_without_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut stream = BufReader::new(listener.accept().unwrap().0);
            read_call(&mut stream).unwrap();
            let whole = json!({"result": null, "error": null, "id": 1}).to_string();
            // No byte is long in coming, but all of them together are.
            for byte in http(200, "", &whole) {
                std::thread::sleep(Duration::from_millis(20));
                if stream.get_mut().write_all(&[byte]).is_err() {
                    break;
                }
            }
        });
        let login = Auth::UserPass("user".into(), String::new());
        let chain = CoreRpc::new(&url, &login, Duration::from_millis(500)).unwrap();
        let late = ChainError::Transport("no answer in time".into());
        assert_eq!(look(&chain), Err(late));
    }

    /// What becomes of a call that gets `answer`.
    fn after(answer: Vec<u8>) -> Result<Value, ChainError> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut stream = BufReader::new(listener.accept().unwrap().0);
            read_call(&mut stream).unwrap();
            stream.get_mut().write_all(&answer).unwrap();
            // The connection stays open: whoever waits for more than the answer waits in vain.
            let _ = read_call(&mut stream);
        });
        let login = Auth::UserPass("user".into(), String::new());
        CoreRpc::new(&url, &login, Duration::from_secs(5))
            .unwrap()
            .call("getblockcount", json!([]))
    }

    #[test]
    fn an_answer_says_what_the_node_means() {
        let id = 1;
        let fine = json!({"result": 200, "error": null, "id": id}).to_string();
        assert_eq!(after(http(200, "", &fine)), Ok(json!(200)));
        // As Core before 28 tells an RPC error, also that it is still starting, and as later ones and rbitcoin do.
        let error = json!({"code": -28, "message": "Loading"});
        let old = json!({"result": null, "error": error, "id": id});
        let new = json!({"jsonrpc": "2.0", "error": error, "id": id});
        for (status, body) in [(500, old), (200, new)] {
            let starting = ChainError::Rpc {
                code: -28,
                message: "Loading".into(),
            };
            assert_eq!(after(http(status, "", &body.to_string())), Err(starting));
        }
        let transport = |answer| match after(answer) {
            Err(ChainError::Transport(why)) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            transport(http(503, "", "Work queue depth exceeded")),
            "HTTP status 503"
        );
        assert!(transport(http(200, "", "<html>")).starts_with("not an answer to a call"));
        let other = json!({"result": 200, "error": null, "id": 2}).to_string();
        assert_eq!(
            transport(http(200, "", &other)),
            "the node answers another call"
        );
        // Without a length and with the connection open, as a refused login may be answered.
        let refused = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n\r\n";
        assert!(transport(refused.to_vec()).contains("refuses the login"));
    }

    #[test]
    fn only_a_whole_http_answer_is_read() {
        let read = |raw: &[u8]| read_answer(&mut &raw[..]);
        let answer = |body: &[u8], stays| {
            Ok(Answer {
                status: 200,
                body: body.to_vec(),
                stays,
            })
        };
        assert_eq!(read(&http(200, "", "{}")), answer(b"{}", true));
        assert_eq!(
            read(b"HTTP/1.1 200 OK\r\ncontent-length:2\r\nCONNECTION: upgrade, Close\r\n\r\n{}"),
            answer(b"{}", false)
        );
        // What follows the answer is left where it is.
        let mut two = &[http(200, "", "{}"), http(200, "", "[]")].concat()[..];
        assert_eq!(read_answer(&mut two), answer(b"{}", true));
        assert_eq!(read_answer(&mut two), answer(b"[]", true));
        // One that says no length ends with the connection.
        assert_eq!(read(b"HTTP/1.1 200 OK\r\n\r\n{}"), answer(b"{}", false));
        // Whole answers, but for their size.
        let long_head = http(200, &format!("A: {}\r\n", "a".repeat(70_000)), "{}");
        let long_body = http(200, "", &" ".repeat(MAX_BODY + 1));
        let long_rest = [&b"HTTP/1.1 200 OK\r\n\r\n"[..], &vec![b' '; MAX_BODY + 1]].concat();
        for wrong in [
            &b""[..],
            b"HTTP/1.1 200 OK",
            b"HTTP/1.1 200 OK\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nnothing\r\n\r\n",
            b"HTTP/1.1 2x0 OK\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 20\r\n\r\n",
            b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            b"\xff\xfe\r\n\r\n",
            &long_head,
            &long_body,
            &long_rest,
        ] {
            let read = read(wrong);
            let start = String::from_utf8_lossy(&wrong[..wrong.len().min(60)]);
            assert!(matches!(read, Err(ChainError::Transport(_))), "{start:?}");
        }
    }

    #[test]
    fn an_ipv6_address_may_name_its_interface() {
        let url = "http://[fe80::1%lo]:1";
        let http = Http::new(url, "", Duration::from_secs(5), Arc::default());
        let addresses = http.unwrap_or_else(|e| panic!("{e}")).addresses;
        assert!(
            matches!(addresses[..], [SocketAddr::V6(at)] if at.port() == 1 && at.scope_id() != 0),
            "{addresses:?}"
        );
    }

    #[test]
    fn a_nodes_url_is_taken_apart() {
        // The host stands twice: as it is looked up, and as the URL has it, with a port only if that names one.
        for (url, name, port, host, path) in [
            (
                "http://127.0.0.1:18443",
                "127.0.0.1",
                18443,
                "127.0.0.1:18443",
                "/",
            ),
            ("http://127.0.0.1", "127.0.0.1", 80, "127.0.0.1", "/"),
            ("127.0.0.1", "127.0.0.1", 8332, "127.0.0.1", "/"),
            ("node:1/", "node", 1, "node:1", "/"),
            ("http://[::1]:1/wallet/a", "::1", 1, "[::1]:1", "/wallet/a"),
            ("http://[::1]", "::1", 80, "[::1]", "/"),
        ] {
            assert_eq!(url_parts(url), Ok(((name, port), host, path)), "{url}");
        }
        for wrong in [
            "https://127.0.0.1:18443",
            "ftp://127.0.0.1",
            "http://",
            "http:///wallet",
            "http://:18443",
            "http://127.0.0.1:",
            "http://127.0.0.1:65536",
            "http://127.0.0.1 :1",
            "http://127.0.0.1/\r\nHost: b",
            "http://127.0.0.1/\u{1}",
            // A login, or what may be one.
            "http://someone@node:1",
            "someone@node",
            "http://node:1/a@b:c",
            // Without brackets, the port could be a part of the address.
            "::1",
            "http://::1:18443",
            "http://fe80::abcd",
            "http://[::1",
            "http://[]:1",
            "",
        ] {
            assert!(url_parts(wrong).is_err(), "{wrong:?}");
        }
        for onion in [
            "http://node.onion:8332",
            "NODE.Onion.",
            "node.onion:1/wallet",
        ] {
            assert_eq!(url_parts(onion), Err(ONION_REFUSED), "{onion}");
        }
    }
}
