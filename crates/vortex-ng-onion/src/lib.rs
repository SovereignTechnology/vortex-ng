//! JoinMarket's onion message channel: directory nodes, as joinmarket-clientserver (`jmdaemon/onionmc.py`)
//! and JoinMarket-NG (`jmcore/directory_client.py`) speak it (ADR 0007).
//!
//! An [`OnionChannel`] is one nick connected to every configured directory node at once. Unless it serves an
//! onion of its own (below), it says `NOT-SERVING-ONION`, and a private line is relayed by a directory unless
//! a direct connection carries it: the directory sees who talks to whom, when, and how much, and the
//! plain-text steps of a round (`!fill`, `!pubkey`); the encrypted steps stay encrypted. Private lines are
//! JMP-0001 lines signed with `hostid` `onion-network`; public lines are unsigned.
//!
//! Direct connections (a taker's, issue #45): directories tell where peers that serve an onion are (peer
//! lists, which joinmarket-clientserver's directories send when they relay a line and JoinMarket-NG's on
//! request). When a taker has chosen its makers ([`Channel::prepare`]), the channel connects to each one that
//! serves an onion, on a way out of its own (its own Tor circuit), says its handshake, and from then on sends
//! that maker's private lines there and reads the maker's answers there; the directory no longer sees them. A
//! connection that fails or drops leaves the lines to the directories. Only the directory a maker answered
//! through is believed about where that maker is: it could already see or drop those lines, while another
//! directory naming a location would gain a way into them.
//!
//! Serving (a maker's, issue #46, [`Serve`]): the channel listens on `127.0.0.1` and says where in its
//! handshakes, so directories name it in peer lists and takers can connect to it. On regtest the loopback
//! address itself can be the location (as joinmarket-clientserver's testing mode does); otherwise it is an
//! onion: an ephemeral one published through Tor's control port ([`control`], `SAFECOOKIE`), or one the
//! operator's Tor already forwards to a loopback port ([`Serve::Onion`], as JoinMarket-NG's
//! `MAKER__ONION_HOST` does). An inbound peer gets 10 s to say a valid
//! handshake and gets ours back (joinmarket-clientserver counts a peer as handshaked only once it has had
//! the peer's handshake, whichever side connected), then may send private lines in its own nick only, at a
//! bounded rate, and is dropped after 5 minutes of silence; at most 32 connections are open, 16 of them in their
//! handshake. Anybody can open one, so nobody holds a place for good: when all are taken, one drawn at random gives
//! way to a new one, but not in its first 5 minutes, nor in the 5 after its peer showed a coin in a round of ours
//! or went on with that round ([`Channel::keep`]), since a line on its way on a connection that gives way is lost,
//! and the maker's part in the round with it. If none can give way, the new one is closed at once, and its taker
//! sends everything through the directories. The nick in a handshake proves nothing, so a connection is never
//! chosen for a nick: an answer goes back on it only when the line being answered, signed by that nick, came in on
//! it.
//!
//! A line's signature does not cover its recipient, so a maker chosen for a round can hand the taker's signed
//! `!fill` to another maker over a connection of its own. The maker driver keeps that from taking the
//! session away (`vortex-ng-node`, `maker_step`): the real taker's `!fill` is answered too, with the same
//! `!pubkey`, and from `!auth` on the round follows only lines encrypted for the session, which only the
//! taker can write. `vortex-ng maker --serve-onion` serves an onion the operator's Tor forwards; publishing
//! one through the control port is not offered by the commands yet (issue #52). This is the project's only
//! inbound listener (ADR 0007).
//!
//! Each directory has a task that connects (through the nick's own [`NickConnector`], so a Tor daemon gives
//! this nick circuits of its own), does the handshake (and JoinMarket-NG's nick authentication, JMP-0005,
//! when the directory's identity is known and it offers it), answers pings, forwards what arrives, and
//! reconnects with back-off when the connection drops. A line delivered by several directories is seen once.
//!
//! A nick that cannot reach Tor can reach the directories through a [`Tunnel`] instead (a bridge over Nostr,
//! `vortex-ng-bridge`, the onion bridge draft): the tunnel carries the same lines, so the handshake, the nick
//! authentication and every signature are this nick's own. A tunneled nick neither serves nor connects to
//! peers: its private lines all go through the directories.

pub mod control;
pub mod wire;

#[cfg(any(test, feature = "test-util"))]
pub mod testing;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle};
use vortex_ng_channel::socks::{BoxedStream, NickConnector, Outbound};
use vortex_ng_channel::{Channel, ChannelError, Incoming, MAX_UNLINKED, Next, SideSlot, SideTasks};
use vortex_ng_core::bitcoin::hashes::{Hash, sha256};
use vortex_ng_core::bitcoin::hex::DisplayHex;
use vortex_ng_core::bitcoin::secp256k1::Secp256k1;
use vortex_ng_core::command::{Command, parse_plaintext};
use vortex_ng_core::line::{sign_line, verify_line};
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_core::offer::{Offer, Pit};
use vortex_ng_core::protocol::ONION_HOSTID;
use vortex_ng_core::sigmsg;
use vortex_ng_core::tx::random_u64;

use crate::wire::{
    DN_HANDSHAKE, GETPEERLIST, HANDSHAKE, NICK_AUTH_CHALLENGE, NICK_AUTH_PROOF, NICK_AUTH_RESULT,
    PEERLIST, PING, PONG, PRIVMSG, PUBMSG, encode, parse_peerlist, public_line, read_client_hello,
    read_directory_hello, read_peer_hello, read_public_line,
};

/// The port directory nodes listen on.
pub const DIRECTORY_PORT: u16 = 5222;
/// How long a line is remembered to recognise its copies from other directories.
const DEDUP_WINDOW: Duration = Duration::from_secs(60);
/// Most lines remembered for that.
const DEDUP_CAP: usize = 50_000;
/// Lines from all directories waiting to be read.
const INBOX: usize = 1_024;
/// Lines waiting to be written to one directory.
const OUTBOX: usize = 256;
/// The longest wait between reconnection attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(600);
/// How long a nick-authentication step may take (JoinMarket-NG's limit).
const NICK_AUTH_TIMEOUT: Duration = Duration::from_secs(30);
/// Most peer locations remembered from each directory, so one cannot crowd out what the others said.
const MAX_LOCATIONS: usize = 10_000;
/// How long a peer location is trusted after a directory named it.
const LOCATION_TTL: Duration = Duration::from_secs(3_600);
/// Most direct connections open at once.
const MAX_LINKS: usize = 32;
/// How long a peer may take to answer our handshake on a direct connection (it need not answer at all).
const PEER_HELLO_WAIT: Duration = Duration::from_secs(2);
/// How long `prepare` waits for directories to name unknown peers' locations.
const LOCATION_WAIT: Duration = Duration::from_secs(3);
/// The longest `prepare` takes, at most `config.timeout`.
const PREPARE_LIMIT: Duration = Duration::from_secs(30);
/// How long an inbound peer has to say its handshake.
const INBOUND_HELLO: Duration = Duration::from_secs(10);
/// Most inbound connections still in their handshake.
const MAX_PENDING_INBOUND: usize = 16;
/// Most lines a direct connection may carry per minute before it is closed.
const MAX_LINK_LINES_PER_MINUTE: u32 = 600;
/// A direct connection silent this long is closed.
const LINK_IDLE: Duration = Duration::from_secs(300);
/// How long an inbound connection keeps its place from its opening, and from each step of its peer's round after that
/// ([`Channel::keep`]). As long as a maker lets a taker wait with its `!auth`, which is longer than with any later
/// step.
const LINK_KEPT: Duration = Duration::from_secs(300);
/// How long one line may take to go out on a direct connection, and everything still queued once nobody reads from it
/// any more.
const LINK_WRITE: Duration = Duration::from_secs(30);

fn transport(e: impl std::fmt::Display) -> ChannelError {
    ChannelError::Transport(format!("onion directory: {e}"))
}

/// A directory node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory {
    /// Its host: a `.onion` name, or an address on a test network.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The identity its nick-authentication challenges name (JMP-0005): derived for a v3 onion, set by hand
    /// for anything else; none means no nick authentication.
    pub id: Option<String>,
}

impl Directory {
    /// From `host:port` (the port defaults to [`DIRECTORY_PORT`]).
    pub fn parse(text: &str) -> Option<Directory> {
        let text = text.trim();
        let (host, port) = match text.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (text, DIRECTORY_PORT),
        };
        let valid = !host.is_empty()
            && host.len() <= 255
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        valid.then(|| Directory {
            host: host.to_string(),
            port,
            id: wire::directory_id(host, port),
        })
    }

    /// From `host:port#id` as a command line names one: [`Directory::parse`], then after `#` the identity its
    /// nick-authentication challenges name (JMP-0005), for a host that is not a v3 onion. An onion's identity
    /// follows from its name, so one given for it is refused; without `#`, as [`Directory::parse`].
    pub fn parse_with_id(text: &str) -> Option<Directory> {
        let text = text.trim();
        let Some((place, id)) = text.split_once('#') else {
            return Directory::parse(text);
        };
        let mut directory = Directory::parse(place)?;
        let valid = directory.id.is_none()
            && !id.is_empty()
            && id.len() <= MAX_DIRECTORY_ID
            && id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b',' && b != b'#');
        valid.then(|| {
            directory.id = Some(id.to_string());
            directory
        })
    }
}

/// Longest identity [`Directory::parse_with_id`] takes.
const MAX_DIRECTORY_ID: usize = 255;

/// Whether, and where, a taker connects to makers directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerPolicy {
    /// Never: every private line goes through the directories.
    Relay,
    /// To makers that serve a v3 onion, through the way out (a Tor daemon's SOCKS port).
    Onion,
    /// Also to loopback addresses: regtest setups that run without Tor (joinmarket-clientserver's testing
    /// mode). Never outside regtest.
    Local,
}

/// What an [`OnionChannel`] connects to.
#[derive(Clone, Debug)]
pub struct OnionConfig {
    /// The directory nodes, at least one.
    pub directories: Vec<Directory>,
    /// The network name in handshakes (`mainnet`, `testnet`, `signet`, `regtest`); a directory refuses
    /// another network's peers.
    pub network: String,
    /// How long one attempt to reach a directory may take: the connection (or the tunnel's stream), the
    /// handshake and nick authentication. A tunnel with several ways to a directory gets this for each.
    pub timeout: Duration,
    /// Direct connections to makers.
    pub peers: PeerPolicy,
    /// Whether to serve, so that takers can connect directly.
    pub serve: Serve,
    /// Reach the directories through this instead of connections of our own (then `serve` must be
    /// [`Serve::None`] and `peers` [`PeerPolicy::Relay`]).
    pub tunnel: Option<Arc<dyn Tunnel>>,
}

/// What [`Tunnel::open`] returns.
pub type TunnelFuture<'a> = Pin<Box<dyn Future<Output = Result<BoxedStream, String>> + Send + 'a>>;

/// What [`Tunnel::finish`] returns.
pub type TunnelEnd<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Another way to a directory than a connection of our own: a stream that carries the onion channel's lines
/// unchanged, both ways, as a connection would.
pub trait Tunnel: Send + Sync + std::fmt::Debug + 'static {
    /// Open a stream to `directory` for `identity`'s nick on `network`, by way number `route` (taken modulo
    /// [`Tunnel::routes`]; a tunnel with one way ignores it).
    fn open<'a>(
        &'a self,
        directory: &'a Directory,
        identity: &'a NickIdentity,
        network: &'a str,
        route: usize,
    ) -> TunnelFuture<'a>;

    /// How many ways the tunnel has to `directory`. An attempt to reach it tries the whole connection (the
    /// stream, the handshake, nick authentication) by each way once, from one picked at random, each within
    /// the timeout, before it counts as failed.
    fn routes(&self, _directory: &Directory) -> usize {
        1
    }

    /// Wait until nothing is left to do for the streams opened so far. A channel that stops, or reaches no directory
    /// when it starts, drops its streams and waits for this a few seconds: the tunnel may have to tell its other end,
    /// and the program may end right after.
    fn finish(&self) -> TunnelEnd<'_> {
        Box::pin(std::future::ready(()))
    }
}

/// How long a channel that stops, or reaches no directory when it starts, waits for its tunnel ([`Tunnel::finish`]).
const TUNNEL_END: Duration = Duration::from_secs(5);
/// Most tries one attempt to reach a directory makes through a tunnel, however many ways it has.
const MAX_ROUTES: usize = 16;
/// How often an unlinked line waiting for room looks again.
const UNLINKED_WAIT_STEP: Duration = Duration::from_millis(250);

/// A place in each of `rooms`, or none: places taken before a refusal are given back unused.
fn places_in(rooms: &[SideTasks]) -> Result<Vec<SideSlot>, ChannelError> {
    rooms.iter().map(SideTasks::take).collect()
}

/// How many tries one attempt to reach `directory` makes: one per way through the tunnel, else one.
fn tries(tunnel: Option<&dyn Tunnel>, directory: &Directory) -> usize {
    tunnel.map_or(1, |tunnel| tunnel.routes(directory).clamp(1, MAX_ROUTES))
}

/// Whether, and how, a maker serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Serve {
    /// Not at all: `NOT-SERVING-ONION`.
    None,
    /// On a loopback port that is itself the location: regtest setups without Tor only.
    Loopback,
    /// On a loopback port published as an ephemeral onion through Tor's control port.
    Tor(control::TorControl),
    /// As the onion `host` (`<56 characters>.onion`) that the operator's Tor already forwards to
    /// `127.0.0.1:port` (`HiddenServicePort <port> 127.0.0.1:<port>`): listen there and say `host:port`.
    Onion {
        /// The onion name.
        host: String,
        /// The onion's port, and the loopback port it leads to.
        port: u16,
    },
}

/// Where a line came from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Via {
    Directory(usize),
    /// A connection we opened to this nick.
    Peer(String),
    /// A connection a peer opened to us, claiming this nick.
    Inbound(u64, String),
}

/// The directory or direct connection a line came through; an answer goes back the most direct way open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionRoute {
    via: Via,
}

/// Lines recently seen, to drop the copies other directories deliver.
#[derive(Default)]
struct Seen(HashMap<[u8; 32], Instant>);

impl Seen {
    /// Whether this line is new (and remember it).
    fn fresh(&mut self, kind: u64, line: &str) -> bool {
        let mut data = kind.to_be_bytes().to_vec();
        data.extend_from_slice(line.as_bytes());
        let key = sha256::Hash::hash(&data).to_byte_array();
        let now = Instant::now();
        if let Some(at) = self.0.get(&key)
            && now.duration_since(*at) < DEDUP_WINDOW
        {
            return false;
        }
        if self.0.len() >= DEDUP_CAP {
            self.0
                .retain(|_, at| now.duration_since(*at) < DEDUP_WINDOW);
            if self.0.len() >= DEDUP_CAP {
                // Under a flood, letting a copy through is better than refusing new lines.
                self.0.clear();
            }
        }
        self.0.insert(key, now);
        true
    }
}

/// What the tasks share.
struct Shared {
    identity: NickIdentity,
    config: OnionConfig,
    connector: NickConnector,
    /// Per directory, the writer while connected.
    writers: Vec<Mutex<Option<mpsc::Sender<String>>>>,
    inbox: mpsc::Sender<(Via, u64, String)>,
    stop: AtomicBool,
    /// Held while the channel stops ([`Shared::halt`]), and while something checks that it has not and starts: an
    /// unlinked line that waited for a place, or a direct connection. What has not started when the channel stops
    /// never does, and a connection that has is there to be closed.
    starting: Mutex<()>,
    /// Where peers serve, as each directory named them.
    locations: Mutex<Vec<Locations>>,
    /// Connections we opened: nick -> writer.
    links: Mutex<HashMap<String, mpsc::Sender<String>>>,
    /// Connections peers opened to us: the number of its place -> (claimed nick, writer).
    inbound: Mutex<HashMap<u64, (String, mpsc::Sender<String>)>>,
    /// The places of those connections.
    room: Arc<Room>,
    /// The tasks of the direct connections, also of those still being made.
    link_tasks: Mutex<Vec<AbortHandle>>,
    /// Where we serve, if we do.
    location: Option<String>,
}

/// Where peers serve, as one directory said: nick -> (host, port, when it said so).
type Locations = HashMap<String, (String, u16, Instant)>;

/// So many places for connections that anybody can open. Each is kept for a while. When all are taken, one that no
/// longer is, drawn at random, gives way to a new one: whoever holds many loses many, and nobody can tell which.
struct Room {
    max: usize,
    kept_for: Duration,
    places: Mutex<Places>,
}

#[derive(Default)]
struct Places {
    /// The number of the next place.
    next: u64,
    taken: HashMap<u64, Taken>,
}

struct Taken {
    kept_until: Instant,
    /// Dropped with the place: that tells its [`Place`].
    _held: oneshot::Sender<()>,
}

/// A place in a [`Room`], given back when dropped (a task that is aborted gives it back too).
struct Place {
    room: Arc<Room>,
    number: u64,
    lost: oneshot::Receiver<()>,
}

impl Room {
    fn new(max: usize, kept_for: Duration) -> Arc<Room> {
        Arc::new(Room {
            max,
            kept_for,
            places: Mutex::new(Places::default()),
        })
    }

    /// Take a place, if need be that of another one. None if all are kept.
    fn enter(self: &Arc<Self>) -> Option<Place> {
        let mut places = self.places.lock().ok()?;
        let now = Instant::now();
        if places.taken.len() >= self.max {
            let not_kept: Vec<u64> = places
                .taken
                .iter()
                .filter(|(_, taken)| taken.kept_until <= now)
                .map(|(number, _)| *number)
                .collect();
            let count = u64::try_from(not_kept.len()).ok()?;
            let drawn = random_u64().checked_rem(count)?;
            let gives_way = not_kept.get(usize::try_from(drawn).ok()?)?;
            places.taken.remove(gives_way);
        }
        let number = places.next;
        places.next += 1;
        let (held, lost) = oneshot::channel();
        let taken = Taken {
            kept_until: now + self.kept_for,
            _held: held,
        };
        places.taken.insert(number, taken);
        Some(Place {
            room: Arc::clone(self),
            number,
            lost,
        })
    }

    /// Whoever has place `number` keeps it for a while from now.
    fn keep(&self, number: u64) {
        if let Ok(mut places) = self.places.lock()
            && let Some(taken) = places.taken.get_mut(&number)
        {
            taken.kept_until = Instant::now() + self.kept_for;
        }
    }
}

impl Place {
    /// Do `work` for as long as the place is ours; `None` if it was lost before the work was done.
    async fn during<T>(&mut self, work: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            done = work => Some(done),
            _ = &mut self.lost => None,
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Ok(mut places) = self.room.places.lock() {
            places.taken.remove(&self.number);
        }
    }
}

impl Shared {
    /// Mark the channel stopped. Once this returns, no direct connection starts, nor does an unlinked line that is
    /// still waiting for a place.
    fn halt(&self) {
        let _starting = self.starting.lock();
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Take in directory `directory`'s peer list.
    fn learn(&self, directory: usize, line: &str) {
        if self.config.peers == PeerPolicy::Relay {
            return;
        }
        let entries = parse_peerlist(line, self.config.peers == PeerPolicy::Local);
        let Ok(mut all) = self.locations.lock() else {
            return;
        };
        let Some(locations) = all.get_mut(directory) else {
            return;
        };
        let now = Instant::now();
        for entry in entries {
            if entry.gone {
                locations.remove(&entry.nick);
                continue;
            }
            if locations.len() >= MAX_LOCATIONS && !locations.contains_key(&entry.nick) {
                locations.retain(|_, (_, _, at)| now.duration_since(*at) < LOCATION_TTL);
                if locations.len() >= MAX_LOCATIONS {
                    continue;
                }
            }
            locations.insert(entry.nick, (entry.host, entry.port, now));
        }
    }

    /// Where `nick` serves, if directory `directory` said so recently.
    fn location(&self, directory: usize, nick: &str) -> Option<(String, u16)> {
        let all = self.locations.lock().ok()?;
        let (host, port, at) = all.get(directory)?.get(nick)?;
        (at.elapsed() < LOCATION_TTL).then(|| (host.clone(), *port))
    }

    /// The writer of the inbound connection `id`, if it is open and claims `nick`.
    fn inbound_link(&self, id: u64, nick: &str) -> Option<mpsc::Sender<String>> {
        let inbound = self.inbound.lock().ok()?;
        let (claimed, writer) = inbound.get(&id)?;
        (claimed == nick && !writer.is_closed()).then(|| writer.clone())
    }

    /// The writer of the direct connection to `nick`, if one is open.
    fn link(&self, nick: &str) -> Option<mpsc::Sender<String>> {
        let links = self.links.lock().ok()?;
        links.get(nick).filter(|w| !w.is_closed()).cloned()
    }

    /// How many direct connections are open.
    fn link_count(&self) -> usize {
        let outbound = self.links.lock().map(|l| l.len()).unwrap_or(MAX_LINKS);
        let inbound = self.inbound.lock().map(|l| l.len()).unwrap_or(MAX_LINKS);
        outbound + inbound
    }

    /// `task` belongs to a direct connection: it ends when the channel stops.
    fn link_task(&self, task: AbortHandle) {
        if let Ok(mut tasks) = self.link_tasks.lock() {
            tasks.retain(|t| !t.is_finished());
            tasks.push(task);
        }
    }

    /// Close every direct connection.
    fn close_links(&self) {
        if let Ok(mut links) = self.links.lock() {
            links.clear();
        }
        if let Ok(mut inbound) = self.inbound.lock() {
            inbound.clear();
        }
        if let Ok(mut tasks) = self.link_tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
    }
}

/// One nick on JoinMarket's onion directories. See the crate documentation.
pub struct OnionChannel {
    shared: Arc<Shared>,
    outbound: Outbound,
    inbox: Mutex<mpsc::Receiver<(Via, u64, String)>>,
    seen: Mutex<Seen>,
    /// Bit 0: offers wanted; bit 1: public messages wanted.
    wants: AtomicU8,
    announced: Mutex<HashMap<Pit, Vec<u64>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Unlinked lines being published: room of its own for each directory (in `config.directories`' order),
    /// so that one slow to reach cannot leave the others none.
    unlinked: Vec<SideTasks>,
    /// Unlinked lines waiting for a place in every room of `unlinked`.
    waiting: SideTasks,
    /// The onion service, while we serve through Tor.
    _service: Option<control::OnionService>,
}

impl std::fmt::Debug for OnionChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnionChannel")
            .field("nick", &self.shared.identity.nick())
            .field("directories", &self.shared.config.directories.len())
            .finish_non_exhaustive()
    }
}

impl Drop for OnionChannel {
    fn drop(&mut self) {
        self.shared.halt();
        if let Ok(tasks) = self.tasks.get_mut() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        self.shared.close_links();
    }
}

type Reader = BufReader<tokio::io::ReadHalf<BoxedStream>>;
type Writer = tokio::io::WriteHalf<BoxedStream>;

/// Read one line: bounded in size, its terminator removed, decoded.
async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<(u64, String), String> {
    let mut buf = Vec::new();
    let limit = wire::MAX_RECEIVE_LINE as u64 + 2;
    let read = (&mut *reader)
        .take(limit)
        .read_until(b'\n', &mut buf)
        .await
        .map_err(|e| e.to_string())?;
    if read == 0 {
        return Err("closed".into());
    }
    if buf.last() != Some(&b'\n') {
        return Err("a line too long, or cut short".into());
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let text = String::from_utf8(buf).map_err(|_| "a line that is not UTF-8".to_string())?;
    wire::decode(&text).map_err(|e| e.to_string())
}

async fn write_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u64,
    line: &str,
) -> Result<(), String> {
    let encoded = encode(kind, line).map_err(|e| e.to_string())?;
    writer
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())
}

/// JMP-0005: answer the directory's challenge with a signature over the transcript, by the nick key.
async fn authenticate_nick(
    reader: &mut Reader,
    writer: &mut Writer,
    identity: &NickIdentity,
    directory_id: &str,
    handshake: &str,
) -> Result<(), String> {
    let (kind, line) = tokio::time::timeout(NICK_AUTH_TIMEOUT, read_line(reader))
        .await
        .map_err(|_| "no nick-authentication challenge".to_string())??;
    if kind != NICK_AUTH_CHALLENGE {
        return Err("expected a nick-authentication challenge".into());
    }
    let challenge: Value = serde_json::from_str(&line).map_err(|_| "challenge is not JSON")?;
    let nonce = challenge
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|c| c.len() == 64 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or("malformed challenge")?;
    if challenge.get("directory-id").and_then(Value::as_str) != Some(directory_id) {
        return Err("the challenge names another directory".into());
    }
    let pubkey = identity.public().serialize().to_lower_hex_string();
    let message = wire::nick_auth_message(nonce, directory_id, handshake, identity.nick(), &pubkey);
    let signature = sigmsg::sign(&Secp256k1::signing_only(), &message, identity.secret());
    let proof = json!({ "pubkey": pubkey, "signature": signature }).to_string();
    write_line(writer, NICK_AUTH_PROOF, &proof).await?;
    let (kind, line) = tokio::time::timeout(NICK_AUTH_TIMEOUT, read_line(reader))
        .await
        .map_err(|_| "no nick-authentication result".to_string())??;
    if kind != NICK_AUTH_RESULT {
        return Err("expected a nick-authentication result".into());
    }
    let result: Value = serde_json::from_str(&line).map_err(|_| "result is not JSON")?;
    if result.get("code").and_then(Value::as_str) != Some("ok")
        || result.get("verified").and_then(Value::as_bool) != Some(true)
    {
        return Err("the directory did not verify our nick".into());
    }
    Ok(())
}

/// Read and drop what `reader` brings until its stream closes (or fails).
async fn until_closed(reader: &mut Reader) {
    let mut sink = [0u8; 1024];
    while matches!(reader.read(&mut sink).await, Ok(n) if n > 0) {}
}

/// Reach `directory` as `identity` and complete the handshake: by a connection of our own, or through `tunnel`
/// by each of its ways in turn, from one picked at random, until one gets in. Each try gets `timeout`; a way
/// that fails anywhere before the directory accepts us (a bridge that never answers, a handshake that
/// stalls) leaves the next way its own time. `stopped` ends the tries early.
#[allow(clippy::too_many_arguments)]
async fn reach(
    connector: &NickConnector,
    tunnel: Option<&dyn Tunnel>,
    directory: &Directory,
    identity: &NickIdentity,
    network: &str,
    location: Option<&str>,
    timeout: Duration,
    stopped: &(dyn Fn() -> bool + Sync),
) -> Result<(Reader, Writer), String> {
    let count = tries(tunnel, directory);
    let first = random_u64() as usize % count;
    let mut why = "no attempt".to_string();
    for k in 0..count {
        let route = (first + k) % count;
        let tried = tokio::time::timeout(
            timeout,
            open(
                connector, tunnel, directory, identity, network, location, route,
            ),
        )
        .await
        .map_err(|_| "timed out".to_string())
        .and_then(|r| r);
        match tried {
            Ok(io) => return Ok(io),
            Err(wrong) => why = wrong,
        }
        if stopped() {
            break;
        }
    }
    Err(why)
}

/// Connect to `directory` as `identity` (through `tunnel`'s way `route` if there is one) and complete the
/// handshake.
async fn open(
    connector: &NickConnector,
    tunnel: Option<&dyn Tunnel>,
    directory: &Directory,
    identity: &NickIdentity,
    network: &str,
    location: Option<&str>,
    route: usize,
) -> Result<(Reader, Writer), String> {
    let stream = match tunnel {
        Some(tunnel) => tunnel.open(directory, identity, network, route).await?,
        None => connector
            .connect(&directory.host, directory.port)
            .await
            .map_err(|e| e.to_string())?,
    };
    let (read, mut write) = tokio::io::split(stream);
    let mut reader = BufReader::new(read);
    let mut features = vec!["ping"];
    if directory.id.is_some() {
        features.push("nick_auth");
    }
    let handshake = wire::client_handshake(identity.nick(), network, &features, location);
    write_line(&mut write, HANDSHAKE, &handshake).await?;
    let (kind, line) = read_line(&mut reader).await?;
    if kind != DN_HANDSHAKE && kind != HANDSHAKE {
        return Err("expected the directory's handshake".into());
    }
    let hello = read_directory_hello(&line, network).map_err(|e| e.to_string())?;
    if let Some(id) = &directory.id
        && hello.features.iter().any(|f| f == "nick_auth")
    {
        authenticate_nick(&mut reader, &mut write, identity, id, &handshake).await?;
    }
    Ok((reader, write))
}

/// One connection's life: connect, handshake, then read until it drops. `ready` hears of the first
/// handshake's outcome.
async fn session(
    shared: &Shared,
    index: usize,
    ready: &mut Option<mpsc::Sender<Result<(), String>>>,
) -> Result<(), String> {
    let directory = &shared.config.directories[index];
    let opened = reach(
        &shared.connector,
        shared.config.tunnel.as_deref(),
        directory,
        &shared.identity,
        &shared.config.network,
        shared.location.as_deref(),
        shared.config.timeout,
        &|| shared.stop.load(Ordering::SeqCst),
    )
    .await;
    let (mut reader, mut writer) = match opened {
        Ok(io) => io,
        Err(e) => {
            if let Some(ready) = ready.take() {
                let _ = ready.send(Err(e.clone())).await;
            }
            return Err(e);
        }
    };
    let (out_tx, mut out_rx) = mpsc::channel::<String>(OUTBOX);
    // A channel that stops says so first, then takes the writers away: one put here later would keep the stream open.
    if let Ok(mut slot) = shared.writers[index].lock()
        && !shared.stop.load(Ordering::SeqCst)
    {
        *slot = Some(out_tx.clone());
    }
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(())).await;
    }
    // Dropped with this session, also when the channel stops in the middle of it.
    let (_reading, read) = oneshot::channel::<()>();
    let write_task = tokio::spawn(async move {
        let write = async {
            while let Some(line) = out_rx.recv().await {
                if writer.write_all(line.as_bytes()).await.is_err() || writer.flush().await.is_err()
                {
                    break;
                }
            }
        };
        // A directory that takes nothing more must not hold the connection open after that.
        let cut_off = async {
            let _ = read.await;
            tokio::time::sleep(LINK_WRITE).await;
        };
        tokio::select! {
            () = write => {}
            () = cut_off => {}
        }
    });
    let result = loop {
        match read_line(&mut reader).await {
            Ok((kind @ (PRIVMSG | PUBMSG), line)) => {
                if shared
                    .inbox
                    .send((Via::Directory(index), kind, line))
                    .await
                    .is_err()
                {
                    break Ok(());
                }
            }
            Ok((PEERLIST, line)) => shared.learn(index, &line),
            Ok((PING, _)) => {
                if let Ok(pong) = encode(PONG, "") {
                    let _ = out_tx.try_send(pong);
                }
            }
            Ok((NICK_AUTH_CHALLENGE | NICK_AUTH_PROOF | NICK_AUTH_RESULT, _)) => {
                break Err("nick authentication after the handshake".into());
            }
            // Pongs and anything else.
            Ok(_) => {}
            Err(e) => break Err(e),
        }
    };
    if let Ok(mut slot) = shared.writers[index].lock() {
        *slot = None;
    }
    write_task.abort();
    result
}

/// Keep directory `index` connected until the channel stops.
async fn supervise(shared: Arc<Shared>, index: usize, ready: mpsc::Sender<Result<(), String>>) {
    let mut ready = Some(ready);
    let mut backoff = Duration::from_secs(5);
    while !shared.stop.load(Ordering::SeqCst) {
        let started = Instant::now();
        let _ = session(&shared, index, &mut ready).await;
        if started.elapsed() > Duration::from_secs(120) {
            backoff = Duration::from_secs(5);
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

impl OnionChannel {
    /// Connect `identity`'s nick to the directories in `config`, through its own way out from `outbound`.
    /// Returns once one directory has accepted it (the others keep trying in the background), or fails when
    /// none has within `config.timeout` for each way a tunnel has to it. A tunnel may take a few seconds more to end
    /// ([`Tunnel::finish`]).
    pub async fn connect(
        identity: NickIdentity,
        config: OnionConfig,
        outbound: &Outbound,
    ) -> Result<OnionChannel, ChannelError> {
        let count = config.directories.len();
        if count == 0 {
            return Err(ChannelError::Invalid("at least one directory"));
        }
        if config.tunnel.is_some()
            && (config.serve != Serve::None || config.peers != PeerPolicy::Relay)
        {
            return Err(ChannelError::Invalid(
                "a nick reaching the directories through a tunnel neither serves nor connects to peers",
            ));
        }
        let (inbox_tx, inbox_rx) = mpsc::channel(INBOX);
        let most_tries = config
            .directories
            .iter()
            .map(|directory| tries(config.tunnel.as_deref(), directory))
            .max()
            .unwrap_or(1);
        let timeout = config.timeout * most_tries as u32;
        // Serving: a loopback listener, and where takers find it.
        let (listener, location, service) = match &config.serve {
            Serve::None => (None, None, None),
            Serve::Onion { host, port } => {
                if !wire::is_v3_onion(host) || *port == 0 {
                    return Err(ChannelError::Invalid(
                        "an onion to serve: a v3 name and a port",
                    ));
                }
                let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, *port))
                    .await
                    .map_err(transport)?;
                (Some(listener), Some(format!("{host}:{port}")), None)
            }
            serve => {
                let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .await
                    .map_err(transport)?;
                let port = listener.local_addr().map_err(transport)?.port();
                match serve {
                    Serve::Tor(control) => {
                        let service = control::publish(control, port).await.map_err(transport)?;
                        let location = format!("{}:{}", service.host, control::ONION_PORT);
                        (Some(listener), Some(location), Some(service))
                    }
                    _ => (Some(listener), Some(format!("127.0.0.1:{port}")), None),
                }
            }
        };
        let shared = Arc::new(Shared {
            identity,
            writers: (0..count).map(|_| Mutex::new(None)).collect(),
            config,
            connector: outbound.connector(),
            inbox: inbox_tx,
            stop: AtomicBool::new(false),
            starting: Mutex::new(()),
            locations: Mutex::new((0..count).map(|_| HashMap::new()).collect()),
            links: Mutex::new(HashMap::new()),
            inbound: Mutex::new(HashMap::new()),
            room: Room::new(MAX_LINKS, LINK_KEPT),
            link_tasks: Mutex::new(Vec::new()),
            location,
        });
        let (ready_tx, mut ready_rx) = mpsc::channel(count);
        let mut tasks: Vec<JoinHandle<()>> = (0..count)
            .map(|i| tokio::spawn(supervise(Arc::clone(&shared), i, ready_tx.clone())))
            .collect();
        if let Some(listener) = listener {
            tasks.push(tokio::spawn(accept_peers(Arc::clone(&shared), listener)));
        }
        let unlinked = (0..shared.config.directories.len())
            .map(|_| SideTasks::new(MAX_UNLINKED))
            .collect();
        let waiting = SideTasks::new(MAX_UNLINKED);
        let channel = OnionChannel {
            shared,
            outbound: outbound.clone(),
            inbox: Mutex::new(inbox_rx),
            seen: Mutex::new(Seen::default()),
            wants: AtomicU8::new(0),
            announced: Mutex::new(HashMap::new()),
            tasks: Mutex::new(tasks),
            unlinked,
            waiting,
            _service: service,
        };
        let deadline = tokio::time::Instant::now() + timeout + Duration::from_secs(1);
        let mut failures = Vec::new();
        let why = loop {
            match tokio::time::timeout_at(deadline, ready_rx.recv()).await {
                Ok(Some(Ok(()))) => return Ok(channel),
                Ok(Some(Err(e))) => {
                    failures.push(e);
                    if failures.len() == count {
                        break format!("no directory accepted us: {}", failures.join("; "));
                    }
                }
                Ok(None) | Err(_) => break "no directory answered in time".to_string(),
            }
        };
        // The tunnel may still have to tell its other end, and the program may end right after.
        channel.shutdown().await;
        Err(transport(why))
    }

    /// Send one line to directory `index`.
    fn send_to(&self, index: usize, kind: u64, line: &str) -> Result<(), ChannelError> {
        let encoded = encode(kind, line).map_err(|e| ChannelError::Invalid(e.0))?;
        let writer = self
            .shared
            .writers
            .get(index)
            .and_then(|slot| slot.lock().ok().and_then(|w| w.clone()))
            .ok_or_else(|| transport("not connected to that directory"))?;
        writer
            .try_send(encoded)
            .map_err(|_| transport("that directory's send queue is full or closed"))
    }

    /// Send one line to every connected directory; `Ok` if one took it.
    fn send_all(&self, kind: u64, line: &str) -> Result<(), ChannelError> {
        let mut result = Err(transport("not connected to any directory"));
        for index in 0..self.shared.writers.len() {
            match self.send_to(index, kind, line) {
                Ok(()) => result = Ok(()),
                Err(e @ ChannelError::Invalid(_)) => return Err(e),
                Err(_) => {}
            }
        }
        result
    }

    /// Where this nick serves, if it does (`host:port`).
    pub fn location(&self) -> Option<&str> {
        self.shared.location.as_deref()
    }

    /// How many direct connections are open now.
    pub fn direct(&self) -> usize {
        self.shared.link_count()
    }

    /// How many directories are connected now.
    pub fn connected(&self) -> usize {
        self.shared
            .writers
            .iter()
            .filter(|slot| slot.lock().is_ok_and(|w| w.is_some()))
            .count()
    }

    /// What arrived through `via`, as a message for the drivers, if it is one. A direct connection carries
    /// only private lines from the peer it leads to.
    fn message(&self, via: Via, kind: u64, line: &str) -> Option<Incoming<OnionRoute>> {
        let nick = self.shared.identity.nick();
        let wants = self.wants.load(Ordering::SeqCst);
        if kind == PRIVMSG {
            let msg =
                verify_line(&Secp256k1::verification_only(), line, ONION_HOSTID, nick).ok()?;
            if let Via::Peer(peer) | Via::Inbound(_, peer) = &via
                && msg.from != *peer
            {
                return None;
            }
            return Some(Incoming::Private {
                msg,
                route: OnionRoute { via },
            });
        }
        if !matches!(via, Via::Directory(_)) {
            return None;
        }
        let route = OnionRoute { via };
        let (from, text) = read_public_line(line)?;
        if from == nick {
            return None;
        }
        let commands = parse_plaintext(text)?;
        let offers: Vec<Offer> = commands
            .iter()
            .filter_map(|c| match c {
                Command::Offer(offer) => Some(offer.clone()),
                _ => None,
            })
            .collect();
        if !offers.is_empty() {
            return (wants & 1 != 0).then(|| Incoming::Offers {
                nick: from.to_string(),
                offers,
                route,
            });
        }
        let commands: Vec<Command> = commands
            .into_iter()
            .filter(|c| matches!(c, Command::Orderbook | Command::Hp2(_) | Command::Cancel(_)))
            .collect();
        (wants & 2 != 0 && !commands.is_empty()).then(|| Incoming::Public {
            nick: from.to_string(),
            commands,
            route,
        })
    }
}

impl Channel for OnionChannel {
    type Route = OnionRoute;

    fn nick(&self) -> &str {
        self.shared.identity.nick()
    }

    // A directory forwards lines and need not check who sent them; any directory can deliver a line again. A
    // direct connection's peer location came from a directory too.
    fn authenticates(&self, _route: &OnionRoute) -> bool {
        false
    }

    // A connection to the peer itself carries only what the peer on the other end sends: no directory can add
    // a line to it. (That peer is where a directory said it was: see `authenticates`.)
    fn first_hand(&self, route: &OnionRoute) -> bool {
        matches!(route.via, Via::Peer(_) | Via::Inbound(..))
    }

    fn keep(&self, route: &OnionRoute) {
        if let Via::Inbound(number, _) = &route.via {
            self.shared.room.keep(*number);
        }
    }

    async fn listen(&self, offers: bool, public: bool) -> Result<(), ChannelError> {
        self.wants
            .store(u8::from(offers) | (u8::from(public) << 1), Ordering::SeqCst);
        Ok(())
    }

    async fn send_private(
        &self,
        route: &OnionRoute,
        to: &str,
        command: &str,
        body: &str,
    ) -> Result<(), ChannelError> {
        let line = sign_line(
            &Secp256k1::signing_only(),
            self.shared.identity.secret(),
            to,
            command,
            body,
            ONION_HOSTID,
        )
        .map_err(ChannelError::Line)?;
        // A direct connection first; then the directory the peer's line came through, which holds its
        // connection; then any other.
        let direct = match &route.via {
            // A connection someone opened to us is used only for the nick whose signed line came in on it.
            Via::Inbound(id, _) => self.shared.inbound_link(*id, to),
            _ => self.shared.link(to),
        };
        if let Some(link) = direct {
            let encoded = encode(PRIVMSG, &line).map_err(|e| ChannelError::Invalid(e.0))?;
            if link.try_send(encoded).is_ok() {
                return Ok(());
            }
        }
        let sent = match &route.via {
            Via::Directory(index) => self.send_to(*index, PRIVMSG, &line),
            _ => Err(transport("no directory named")),
        };
        match sent {
            Ok(()) => Ok(()),
            Err(e @ ChannelError::Invalid(_)) => Err(e),
            Err(_) => self.send_all(PRIVMSG, &line),
        }
    }

    async fn prepare(&self, peers: &[(String, OnionRoute)]) {
        if self.shared.config.peers == PeerPolicy::Relay {
            return;
        }
        // Each maker with the directory it answered through: the one believed about where it is.
        let wanted: Vec<(&str, usize)> = peers
            .iter()
            .filter_map(|(nick, route)| match route.via {
                Via::Directory(index) => Some((nick.as_str(), index)),
                _ => None,
            })
            .filter(|(nick, _)| self.shared.link(nick).is_none())
            .collect();
        if wanted.is_empty() {
            return;
        }
        // Ask those directories for peers they have not named yet (JoinMarket-NG's answer;
        // joinmarket-clientserver's ignore it, and name a peer when they relay its line).
        let unknown = |shared: &Shared| {
            wanted
                .iter()
                .any(|(nick, index)| shared.location(*index, nick).is_none())
        };
        if unknown(&self.shared) {
            let asked: std::collections::HashSet<usize> =
                wanted.iter().map(|(_, index)| *index).collect();
            for index in asked {
                let _ = self.send_to(index, GETPEERLIST, "");
            }
            let until = Instant::now() + LOCATION_WAIT;
            while Instant::now() < until && unknown(&self.shared) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        let limit = self.shared.config.timeout.min(PREPARE_LIMIT);
        let mut attempts = Vec::new();
        for (nick, index) in wanted {
            let Some((host, port)) = self.shared.location(index, nick) else {
                continue;
            };
            if self.shared.link_count() + attempts.len() >= MAX_LINKS {
                break;
            }
            let shared = Arc::clone(&self.shared);
            let connector = self.outbound.connector();
            let nick = nick.to_string();
            // As for a peer that connects to us ([`accept_peers`]).
            let _starting = self.shared.starting.lock();
            if self.shared.stop.load(Ordering::SeqCst) {
                break;
            }
            let attempt = tokio::spawn(async move {
                let opened = tokio::time::timeout(
                    limit,
                    open_peer(
                        &connector,
                        &host,
                        port,
                        &shared.identity,
                        &shared.config.network,
                        &nick,
                    ),
                )
                .await;
                match opened {
                    Ok(Ok((reader, writer, first))) => Some((nick, reader, writer, first)),
                    _ => None,
                }
            });
            self.shared.link_task(attempt.abort_handle());
            attempts.push(attempt);
        }
        for attempt in attempts {
            let Ok(Some((nick, reader, writer, first))) = attempt.await else {
                continue;
            };
            start_link(
                Arc::clone(&self.shared),
                Via::Peer(nick),
                reader,
                writer,
                first,
                None,
            );
        }
    }

    async fn ask_orderbook(&self) -> Result<(), ChannelError> {
        self.send_all(PUBMSG, &public_line(self.nick(), "!orderbook"))
    }

    async fn announce_offers(&self, pit: Pit, offers: &[Offer]) -> Result<(), ChannelError> {
        for offer in offers {
            self.send_all(PUBMSG, &public_line(self.nick(), &offer.to_command()))?;
        }
        if let Ok(mut announced) = self.announced.lock() {
            announced.insert(pit, offers.iter().map(|o| o.oid).collect());
        }
        Ok(())
    }

    async fn withdraw_offers(&self, pit: Pit) -> Result<(), ChannelError> {
        let oids = self
            .announced
            .lock()
            .ok()
            .and_then(|mut a| a.remove(&pit))
            .unwrap_or_default();
        for oid in oids {
            self.send_all(PUBMSG, &public_line(self.nick(), &format!("!cancel {oid}")))?;
        }
        Ok(())
    }

    // On the side: a directory that stalls the throwaway nick must not hold up the driver's loop. Each directory's
    // publication is a side task of its own, in that directory's room: every way to the directory gets its own
    // time, and the line goes within it (a direct connection, one way, connects and sends within one time); when
    // the task's time is up whatever it still does ends with it. The line takes a place in every directory's room
    // before it starts anywhere: it goes to every directory, or to none. While one room is full it waits, at most
    // MAX_UNLINKED lines at once, and past those it is refused: the caller hears that it went nowhere. `Ok` says
    // the line was taken, not that it arrived: as with any channel, a line taken that reaches no directory (or
    // waits out its time without a place) is not reported.
    // A publication under way when the channel stops still finishes within its time, if the runtime goes on: it
    // carries a commitment the other makers should learn of either way. A line still waiting then never starts.
    // Through a tunnel, the line written is only handed over: the tunnel's own task still carries it, and the
    // close, on (a bridge's to the relays). The place is kept until that task ends and closes the stream, within
    // one time more, so that a way that stalls after taking the line cannot let more than MAX_UNLINKED
    // publications be under way at once.
    async fn publish_unlinked(&self, line: &str) -> Result<(), ChannelError> {
        // A fresh nick on a way out of its own, for each directory; nothing about it leads back to ours.
        let throwaway = NickIdentity::generate();
        let connector = Arc::new(self.outbound.connector());
        let public = public_line(throwaway.nick(), line);
        // Through a tunnel, a session of its own (a new tunnel key and path); the bridge sees both sessions,
        // as a directory sees both connections.
        let tunnel = self.shared.config.tunnel.clone();
        let (network, timeout) = (
            self.shared.config.network.clone(),
            self.shared.config.timeout,
        );
        let directories = self.shared.config.directories.clone();
        // One time for each way to the directory, the line included, and one for a tunnel's task to finish.
        let tunneled = tunnel.is_some();
        let limits: Vec<Duration> = directories
            .iter()
            .map(|directory| {
                timeout * (tries(tunnel.as_deref(), directory) + usize::from(tunneled)) as u32
            })
            .collect();
        let longest = limits.iter().copied().max().unwrap_or_default();
        let start = move |places: Vec<SideSlot>| {
            for ((directory, limit), place) in directories.into_iter().zip(limits).zip(places) {
                let (connector, tunnel, throwaway, public, network) = (
                    Arc::clone(&connector),
                    tunnel.clone(),
                    throwaway.clone(),
                    public.clone(),
                    network.clone(),
                );
                let work = async move {
                    // Through each of the tunnel's ways in turn, as the channel's own connection goes.
                    let Ok((mut reader, mut writer)) = reach(
                        &connector,
                        tunnel.as_deref(),
                        &directory,
                        &throwaway,
                        &network,
                        None,
                        timeout,
                        &|| false,
                    )
                    .await
                    else {
                        return;
                    };
                    let sent = async {
                        write_line(&mut writer, PUBMSG, &public).await?;
                        let _ = writer.shutdown().await;
                        Ok::<(), String>(())
                    };
                    let _ = tokio::time::timeout(timeout, sent).await;
                    if tunneled {
                        let _ = tokio::time::timeout(timeout, until_closed(&mut reader)).await;
                    }
                };
                place.spawn_within(limit, work);
            }
        };
        match places_in(&self.unlinked) {
            Ok(places) => {
                start(places);
                Ok(())
            }
            // Every place taken (through a bridge, until each session's task ends): the line waits for a place in
            // every room, for at most one publication's longest time, by which every place taken before it has
            // been given back. A line still waiting then is dropped.
            Err(full) => {
                let rooms = self.unlinked.clone();
                let channel = Arc::downgrade(&self.shared);
                let deadline = tokio::time::Instant::now() + longest;
                self.waiting
                    .spawn_within(longest, async move {
                        loop {
                            // A line not under way yet never starts past its time, or once the channel has stopped:
                            // the check and the start are one step, which the channel's stop waits for.
                            if tokio::time::Instant::now() >= deadline {
                                return;
                            }
                            let Some(shared) = channel.upgrade() else {
                                return;
                            };
                            {
                                let _starting = shared.starting.lock();
                                if shared.stop.load(Ordering::SeqCst) {
                                    return;
                                }
                                if let Ok(places) = places_in(&rooms) {
                                    start(places);
                                    return;
                                }
                            }
                            drop(shared);
                            tokio::time::sleep(UNLINKED_WAIT_STEP).await;
                        }
                    })
                    .map_err(|_| full)
            }
        }
    }

    async fn receive(&mut self, wait: Duration) -> Next<OnionRoute> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let Ok(inbox) = self.inbox.get_mut() else {
                return Next::Closed;
            };
            let (via, kind, line) = match tokio::time::timeout_at(deadline, inbox.recv()).await {
                Ok(Some(item)) => item,
                Ok(None) => return Next::Closed,
                Err(_) => return Next::Timeout,
            };
            let fresh = self
                .seen
                .get_mut()
                .map(|seen| seen.fresh(kind, &line))
                .unwrap_or(true);
            if !fresh {
                continue;
            }
            if let Some(message) = self.message(via, kind, &line) {
                return Next::Message(message);
            }
        }
    }

    async fn shutdown(&self) {
        self.shared.halt();
        let tasks: Vec<JoinHandle<()>> = match self.tasks.lock() {
            Ok(mut tasks) => tasks.drain(..).collect(),
            Err(_) => Vec::new(),
        };
        for task in &tasks {
            task.abort();
        }
        for slot in &self.shared.writers {
            if let Ok(mut writer) = slot.lock() {
                *writer = None;
            }
        }
        self.shared.close_links();
        if let Some(tunnel) = &self.shared.config.tunnel {
            // An aborted task goes on until it next waits for something, and can open one more stream before that.
            let end = async {
                for task in tasks {
                    let _ = task.await;
                }
                tunnel.finish().await;
            };
            let _ = tokio::time::timeout(TUNNEL_END, end).await;
        }
    }
}

/// Take inbound direct connections until the channel stops.
async fn accept_peers(shared: Arc<Shared>, listener: TcpListener) {
    let in_handshake = Arc::new(Semaphore::new(MAX_PENDING_INBOUND));
    loop {
        let conn = match listener.accept().await {
            Ok((conn, _)) => conn,
            // Out of file descriptors, a connection reset before we took it: the listener stays.
            Err(_) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        // The check and the start are one step, which the channel's stop waits for: it closes what is in `link_tasks`.
        let _starting = shared.starting.lock();
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        // A peer that is turned away is to know it at once. After 2 s without a handshake of ours one may take the
        // connection for good (as [`open_peer`] does), and lose the line it sends on it.
        let Ok(waiting) = Arc::clone(&in_handshake).try_acquire_owned() else {
            continue;
        };
        let Some(place) = shared.room.enter() else {
            continue;
        };
        let task_shared = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let _waiting = waiting;
            greet_peer(task_shared, conn, place).await;
        });
        shared.link_task(task.abort_handle());
    }
}

/// Hear the handshake of a peer that connected to us and got `place`, and answer it. From then on the connection is a
/// direct one.
async fn greet_peer(shared: Arc<Shared>, conn: TcpStream, place: Place) {
    let stream: BoxedStream = Box::new(conn);
    let (read, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(read);
    let hello = tokio::time::timeout(INBOUND_HELLO, read_line(&mut reader)).await;
    let Ok(Ok((HANDSHAKE, line))) = hello else {
        return;
    };
    let Ok(nick) = read_client_hello(&line, &shared.config.network) else {
        return;
    };
    if nick == shared.identity.nick() {
        return;
    }
    let ours = wire::client_handshake(
        shared.identity.nick(),
        &shared.config.network,
        &[],
        shared.location.as_deref(),
    );
    let answered = tokio::time::timeout(INBOUND_HELLO, write_line(&mut writer, HANDSHAKE, &ours));
    if !matches!(answered.await, Ok(Ok(()))) {
        return;
    }
    let via = Via::Inbound(place.number, nick);
    start_link(shared, via, reader, writer, None, Some(place));
}

/// Connect to a peer that serves an onion and say our handshake. Returns the connection and, if the peer
/// sent a line other than a handshake straight away, that line.
async fn open_peer(
    connector: &NickConnector,
    host: &str,
    port: u16,
    identity: &NickIdentity,
    network: &str,
    expected: &str,
) -> Result<(Reader, Writer, Option<(u64, String)>), String> {
    let stream = connector
        .connect(host, port)
        .await
        .map_err(|e| e.to_string())?;
    let (read, mut write) = tokio::io::split(stream);
    let mut reader = BufReader::new(read);
    let handshake = wire::client_handshake(identity.nick(), network, &[], None);
    write_line(&mut write, HANDSHAKE, &handshake).await?;
    // JoinMarket-NG answers with a handshake of its own; joinmarket-clientserver accepts silently.
    let first = match tokio::time::timeout(PEER_HELLO_WAIT, read_line(&mut reader)).await {
        Err(_) => None,
        Ok(Err(e)) => return Err(e),
        Ok(Ok((HANDSHAKE, line))) => {
            read_peer_hello(&line, network, expected).map_err(|e| e.to_string())?;
            None
        }
        Ok(Ok(other)) => Some(other),
    };
    Ok((reader, write, first))
}

/// Keep a direct connection (`via`: [`Via::Peer`] or [`Via::Inbound`]): its writer is registered, its reader
/// hands that peer's private lines on, at most [`MAX_LINK_LINES_PER_MINUTE`], until it drops, stays silent
/// for [`LINK_IDLE`] or loses its `place`, which only an inbound one has.
fn start_link(
    shared: Arc<Shared>,
    via: Via,
    mut reader: Reader,
    mut writer: Writer,
    first: Option<(u64, String)>,
    place: Option<Place>,
) {
    // A handshake can end while the channel stops. Either that finds this connection and closes it, or there is none.
    let _starting = shared.starting.lock();
    if shared.stop.load(Ordering::SeqCst) {
        return;
    }
    let (out_tx, mut out_rx) = mpsc::channel::<String>(OUTBOX);
    match &via {
        Via::Peer(nick) => {
            if let Ok(mut links) = shared.links.lock() {
                links.insert(nick.clone(), out_tx.clone());
            }
        }
        Via::Inbound(id, nick) => {
            if let Ok(mut inbound) = shared.inbound.lock() {
                inbound.insert(*id, (nick.clone(), out_tx.clone()));
            }
        }
        Via::Directory(_) => return,
    }
    // Dropped when the read task ends.
    let (reading, read) = oneshot::channel::<()>();
    let write_task = tokio::spawn(async move {
        let write = async {
            while let Some(line) = out_rx.recv().await {
                let written = tokio::time::timeout(LINK_WRITE, async {
                    writer.write_all(line.as_bytes()).await?;
                    writer.flush().await
                });
                if !matches!(written.await, Ok(Ok(()))) {
                    break;
                }
            }
            let _ = tokio::time::timeout(LINK_WRITE, writer.shutdown()).await;
        };
        // A peer that takes one line after the other slowly must not hold the connection open once its place is gone.
        let cut_off = async {
            let _ = read.await;
            tokio::time::sleep(LINK_WRITE).await;
        };
        tokio::select! {
            () = write => {}
            () = cut_off => {}
        }
    });
    let task_shared = Arc::clone(&shared);
    let read_task = tokio::spawn(async move {
        let _reading = reading;
        let shared = task_shared;
        let hand_on = async {
            let mut next = first;
            let (mut window, mut lines) = (Instant::now(), 0u32);
            loop {
                let (kind, line) = match next.take() {
                    Some(item) => item,
                    None => match tokio::time::timeout(LINK_IDLE, read_line(&mut reader)).await {
                        Ok(Ok(item)) => item,
                        _ => break,
                    },
                };
                if window.elapsed() >= Duration::from_secs(60) {
                    (window, lines) = (Instant::now(), 0);
                }
                lines += 1;
                if lines > MAX_LINK_LINES_PER_MINUTE {
                    break;
                }
                match kind {
                    PRIVMSG => {
                        if shared.inbox.send((via.clone(), kind, line)).await.is_err() {
                            break;
                        }
                    }
                    PING => {
                        if let Ok(pong) = encode(PONG, "") {
                            let _ = out_tx.try_send(pong);
                        }
                    }
                    // A late handshake, or anything else a peer has no business sending here.
                    _ => {}
                }
            }
        };
        match place {
            Some(mut place) => {
                let _ = place.during(hand_on).await;
            }
            None => hand_on.await,
        }
        match &via {
            Via::Peer(nick) => {
                if let Ok(mut links) = shared.links.lock()
                    && links.get(nick).is_some_and(|w| w.same_channel(&out_tx))
                {
                    links.remove(nick);
                }
            }
            Via::Inbound(id, _) => {
                if let Ok(mut inbound) = shared.inbound.lock() {
                    inbound.remove(id);
                }
            }
            Via::Directory(_) => {}
        }
    });
    shared.link_task(write_task.abort_handle());
    shared.link_task(read_task.abort_handle());
}

#[cfg(test)]
mod tests;
