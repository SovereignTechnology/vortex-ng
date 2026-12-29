//! The client's end: a [`Tunnel`] for the onion channel that reaches a directory through a bridge.
//!
//! Each [`Tunnel::open`] is one session: a fresh tunnel key and session id, its own path to the bridge's
//! relays, `open` with the nick proof and the work or token the bridge asks, then `opened`. A task of its own does
//! that, and sends the bridge a `close` when the session does not come about, also when nobody waits for it any more.
//! It then carries the onion channel's lines both ways until either end closes; the onion channel reads the end of
//! the session as a dropped connection and opens a new one.

use std::collections::{HashSet, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::{Stream, StreamExt};
use nostr::nips::nip13::SingleThreadPow;
use nostr::prelude::{EventId, Filter, Keys, Kind, RelayUrl, Timestamp};
use nostr_sdk::prelude::{Client, ClientNotification};
use tokio::io::{AsyncWriteExt, BufReader, DuplexStream};
use tokio::sync::{mpsc, oneshot, watch};
use vortex_ng_channel::socks::{BoxedStream, Outbound};
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_nostr::client::{relay_client, unix_now};
use vortex_ng_onion::{Directory, Tunnel, TunnelEnd, TunnelFuture};

use crate::admit::{OpenTerms, prove};
use crate::announce::{Announcement, BridgeAddress, read_announcement};
use crate::frame::{Admission, Body, Close, Frame, KIND_ANNOUNCE, pieces};
use crate::link::{
    Joiner, Reorder, Unsent, frame_rumor, offer, open_frame, random_hex, read_wire_line,
    wrap_frame, write_wire_line,
};
use crate::token::Token;
use crate::{CONNECT_WAIT, GAP_WAIT, KEEPALIVE, MAX_SESSION};
use vortex_ng_onion::wire;

/// The stream between the onion channel and the session task, bytes buffered each way.
const DUPLEX: usize = 256 * 1024;
/// Event ids remembered to drop copies of a wrap from several relays, before the set is reset.
const SEEN_CAP: usize = 10_000;
/// How long a line may take to go into the onion channel before the session ends: a channel that stops reading
/// must not hold the session past its limits.
const WRITE_WAIT: Duration = Duration::from_secs(30);
/// How long whoever waits for a session that did not come about waits for its `close` to be sent.
const CLOSE_FIRST: Duration = Duration::from_secs(2);

/// How a client reaches one bridge.
#[derive(Clone, Debug)]
pub struct BridgeTunnel {
    bridge: nostr::key::PublicKey,
    relays: Vec<String>,
    admission: Admission,
    max_pow: u8,
    /// The token for this bridge, if it was given one: it pays every session, and links them at the bridge.
    token: Option<Token>,
    outbound: Outbound,
    /// How long the bridge's relays may take.
    step: Duration,
    /// How long `opened` may take.
    pub(crate) opened_within: Duration,
    /// How many sessions have a task running.
    running: Arc<watch::Sender<usize>>,
}

/// One of the sessions counted in [`BridgeTunnel::running`], until it is dropped.
struct Counted(Arc<watch::Sender<usize>>);

impl Counted {
    fn among(running: &Arc<watch::Sender<usize>>) -> Counted {
        running.send_modify(|n| *n += 1);
        Counted(Arc::clone(running))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl BridgeTunnel {
    /// Through the bridge that made `announcement`, on its relays, at the price it announced, reached by
    /// `outbound` (each session by a connector of its own). The bridge may ask for up to `max_pow` bits of work per
    /// session. Its relays may take up to `step`, and its answer that much longer than it may take to reach the
    /// directory ([`CONNECT_WAIT`]).
    pub fn new(
        announcement: &Announcement,
        outbound: Outbound,
        max_pow: u8,
        step: Duration,
    ) -> BridgeTunnel {
        BridgeTunnel {
            bridge: announcement.bridge,
            relays: announcement.relays.clone(),
            admission: announcement.admission,
            max_pow,
            token: None,
            outbound,
            step,
            opened_within: CONNECT_WAIT + step,
            running: Arc::default(),
        }
    }

    /// The same, paying with `token` where the bridge asks for one. A token goes only to the bridge it is
    /// given for: any bridge it reaches could spend it.
    pub fn with_token(mut self, token: Token) -> BridgeTunnel {
        self.token = Some(token);
        self
    }

    async fn session(
        &self,
        directory: &Directory,
        identity: &NickIdentity,
        network: &str,
    ) -> Result<BoxedStream, String> {
        // Nothing goes out for a bridge that asks for a token not given, or for more work than allowed.
        let (bits, paid) = match self.admission {
            Admission::Pow(bits) if bits <= self.max_pow => (bits, "pow"),
            Admission::Pow(bits) => {
                return Err(format!(
                    "the bridge asks for {bits} bits of work, more than the {} allowed",
                    self.max_pow
                ));
            }
            Admission::Token => match &self.token {
                Some(token) => (0, token.as_str()),
                None => return Err("the bridge asks for a token, and none was given for it".into()),
            },
            Admission::None => (0, "none"),
        };
        let location = format!("{}:{}", directory.host, directory.port);
        let tunnel = Keys::generate();
        // AUTH with the tunnel key, which the subscription names anyway.
        let client = relay_client(self.outbound.connector(), Some(&tunnel));
        let notifications = client.notifications();
        for relay in &self.relays {
            client
                .add_relay(relay.as_str())
                .await
                .map_err(|e| e.to_string())?;
        }
        client.connect().and_wait(self.step).await;
        client
            .subscribe(vec![
                Filter::new()
                    .kind(Kind::GiftWrap)
                    .pubkey(tunnel.public_key()),
            ])
            .await
            .map_err(|e| e.to_string())?;
        let session = random_hex(16);
        let dated = unix_now();
        let public = tunnel.public_key();
        let terms = OpenTerms {
            tunnel: &public,
            session: &session,
            dated,
            bridge: &self.bridge,
            directory: &location,
            network,
        };
        let (pubkey, proof) = prove(identity, &terms);
        let asking = Asking {
            open: Body::Open {
                relays: self.relays.clone(),
                directory: location,
                network: network.to_string(),
                nick: identity.nick().to_string(),
                pubkey,
                proof,
                admission: paid.to_string(),
            },
            bits,
            dated,
            within: self.opened_within,
            by_token: self.admission == Admission::Token,
        };
        let link = Link {
            out: Out {
                client,
                relays: self.relays.clone(),
                tunnel: tunnel.clone(),
                bridge: self.bridge,
                session: session.clone(),
                n: 0,
            },
            inbox: Inbox {
                notifications,
                tunnel,
                bridge: self.bridge,
                session,
                reorder: Reorder::new(0),
                seen: HashSet::new(),
                ready: VecDeque::new(),
            },
            closed: false,
        };
        // In a task of its own: whoever stops waiting for this leaves the bridge a `close`.
        let (answer, opened) = oneshot::channel();
        let counted = Counted::among(&self.running);
        tokio::spawn(async move {
            let _counted = counted;
            link.run(asking, answer).await;
        });
        opened
            .await
            .unwrap_or_else(|_| Err("the session's task ended".into()))
    }
}

impl Tunnel for BridgeTunnel {
    fn open<'a>(
        &'a self,
        directory: &'a Directory,
        identity: &'a NickIdentity,
        network: &'a str,
        _route: usize,
    ) -> TunnelFuture<'a> {
        Box::pin(self.session(directory, identity, network))
    }

    /// Every session has told the bridge that it is over, or could not.
    fn finish(&self) -> TunnelEnd<'_> {
        let mut running = self.running.subscribe();
        Box::pin(async move {
            let _ = running.wait_for(|n| *n == 0).await;
        })
    }
}

/// How many announcements a client asks each relay for: an addressable event has one current version, so a
/// few cover relays that keep older ones too.
const ANNOUNCEMENTS_ASKED: usize = 8;

/// The announcement `address`'s bridge made for `network`, the newest that reads as valid now, fetched from the
/// relays `address` names by a connector of its own from `outbound`. Each step waits up to `wait`. Its relays are
/// narrowed to those `address` names, so whoever gave the address chooses who sees the client's sessions,
/// whatever else the bridge announces; none in common is an error.
pub async fn find_announcement(
    address: &BridgeAddress,
    network: &str,
    outbound: &Outbound,
    wait: Duration,
) -> Result<Announcement, String> {
    let client = relay_client(outbound.connector(), None);
    for relay in &address.relays {
        client
            .add_relay(relay.as_str())
            .await
            .map_err(|e| e.to_string())?;
    }
    client.connect().and_wait(wait).await;
    let filter = Filter::new()
        .kind(Kind::Custom(KIND_ANNOUNCE))
        .author(address.bridge)
        .identifier(network)
        .limit(ANNOUNCEMENTS_ASKED);
    let fetched = client.fetch_events(filter).timeout(wait).await;
    client.shutdown().await;
    let events = fetched.map_err(|e| e.to_string())?;
    let now = unix_now();
    let mut newest: Option<(Timestamp, Announcement)> = None;
    let mut why = "no announcement for this network";
    for event in events.into_iter() {
        if event.pubkey != address.bridge {
            continue;
        }
        match read_announcement(&event, network, now) {
            Ok(found) => {
                if newest.as_ref().is_none_or(|(at, _)| event.created_at > *at) {
                    newest = Some((event.created_at, found));
                }
            }
            Err(wrong) => why = wrong,
        }
    }
    let (_, mut announcement) = newest.ok_or_else(|| why.to_string())?;
    let given: Vec<RelayUrl> = address
        .relays
        .iter()
        .filter_map(|relay| RelayUrl::parse(relay).ok())
        .collect();
    let named = |relay: &String| RelayUrl::parse(relay).is_ok_and(|url| given.contains(&url));
    announcement.relays.retain(named);
    if announcement.relays.is_empty() {
        return Err("its announcement names none of the relays its address gives".into());
    }
    Ok(announcement)
}

/// Several bridges as one way to the directories: each directory goes through one of the bridges that announce
/// it, the one the onion channel's route names (it starts each attempt at a random one and tries the next when
/// one fails), so that no one bridge carries every directory a client uses (the draft's "Choosing bridges").
#[derive(Debug)]
pub struct Bridges {
    /// Each bridge, and the locations it is used for.
    pub(crate) ways: Vec<(BridgeTunnel, Vec<String>)>,
    directories: Vec<Directory>,
    conflicts: Vec<Conflict>,
}

/// A bridge not used for a directory because it announces another identity (JMP-0005) for it than the one used
/// (its first `directory` tag for that location, in any of its announcements; any later one is not read).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// The bridge.
    pub bridge: nostr::key::PublicKey,
    /// The directory's location.
    pub location: String,
    /// The identity that bridge announces for it.
    pub announced: Option<String>,
    /// The identity used for it.
    pub used: Option<String>,
    /// Whether the one used was given ([`Bridges::pinned`]) rather than announced by an earlier bridge.
    pub pinned: bool,
}

impl Bridges {
    /// Through the bridges that made `announcements`, as [`BridgeTunnel::new`] says for each. A directory's
    /// identity (JMP-0005) is the one the first announcement naming it gives; a bridge that announces another
    /// identity for the same location is not used for it ([`Bridges::conflicts`]), so the route and the
    /// identity always go together.
    pub fn new(
        announcements: &[Announcement],
        outbound: Outbound,
        max_pow: u8,
        step: Duration,
    ) -> Bridges {
        Bridges::pinned(announcements, &[], outbound, max_pow, step)
    }

    /// The same, except that a directory `pins` gives an identity for goes by that one, whichever bridge comes
    /// first: only the bridges that announce it are used for it, and none if no bridge does. (An onion's identity
    /// follows from its name, so pinning one changes nothing.) Only the first `directory` tag a bridge gives for
    /// a location counts, in whichever of its announcements it comes.
    pub fn pinned(
        announcements: &[Announcement],
        pins: &[Directory],
        outbound: Outbound,
        max_pow: u8,
        step: Duration,
    ) -> Bridges {
        let mut ways = Vec::new();
        let mut directories: Vec<Directory> = Vec::new();
        let mut conflicts = Vec::new();
        // Only the first `directory` tag a bridge gives for a location counts, in whichever of its announcements
        // it comes, so each bridge is either used for a directory or left out of it, never both.
        let mut decided: Vec<(nostr::key::PublicKey, &str)> = Vec::new();
        for announcement in announcements {
            let mut locations = Vec::new();
            for announced in &announcement.directories {
                let pair = (announcement.bridge, announced.location.as_str());
                if decided.contains(&pair) {
                    continue;
                }
                decided.push(pair);
                let Some(mut directory) = Directory::parse(&announced.location)
                    .filter(|d| format!("{}:{}", d.host, d.port) == announced.location)
                else {
                    continue;
                };
                // An onion's identity follows from its name, so nothing can pin another; any other's is the one
                // announced.
                let onion = directory.id.is_some();
                if !onion {
                    directory.id = announced.id.clone();
                }
                let here = |d: &&Directory| d.host == directory.host && d.port == directory.port;
                // The first identity given for the location, wherever it was given.
                let pin = pins
                    .iter()
                    .filter(here)
                    .find_map(|p| p.id.clone())
                    .filter(|_| !onion);
                let known = directories.iter().find(here).map(|d| d.id.clone());
                let expected = match (pin, &known) {
                    (Some(pin), _) => Some((Some(pin), true)),
                    (None, Some(id)) => Some((id.clone(), false)),
                    (None, None) => None,
                };
                if let Some((used, pinned)) = expected
                    && used != directory.id
                {
                    conflicts.push(Conflict {
                        bridge: announcement.bridge,
                        location: announced.location.clone(),
                        announced: directory.id,
                        used,
                        pinned,
                    });
                    continue;
                }
                if known.is_none() {
                    directories.push(directory);
                }
                if !locations.contains(&announced.location) {
                    locations.push(announced.location.clone());
                }
            }
            ways.push((
                BridgeTunnel::new(announcement, outbound.clone(), max_pow, step),
                locations,
            ));
        }
        Bridges {
            ways,
            directories,
            conflicts,
        }
    }

    /// The bridges left out for a directory because they announce another identity for it, in the order met.
    pub fn conflicts(&self) -> &[Conflict] {
        &self.conflicts
    }

    /// The same, each bridge `tokens` names paying with its token where it asks for one. A token goes only to
    /// the bridge it is named for.
    pub fn with_tokens(mut self, tokens: &[(nostr::key::PublicKey, Token)]) -> Bridges {
        for (tunnel, _) in &mut self.ways {
            if let Some((_, token)) = tokens.iter().find(|(bridge, _)| *bridge == tunnel.bridge) {
                tunnel.token = Some(token.clone());
            }
        }
        self
    }

    /// The bridges used for `location`.
    fn reaching(&self, location: &str) -> Vec<&BridgeTunnel> {
        self.ways
            .iter()
            .filter(|(_, locations)| locations.iter().any(|l| l == location))
            .map(|(tunnel, _)| tunnel)
            .collect()
    }

    /// The directories the bridges reach, each once, in the order they were first announced.
    pub fn directories(&self) -> &[Directory] {
        &self.directories
    }
}

impl Tunnel for Bridges {
    fn open<'a>(
        &'a self,
        directory: &'a Directory,
        identity: &'a NickIdentity,
        network: &'a str,
        route: usize,
    ) -> TunnelFuture<'a> {
        Box::pin(async move {
            let location = format!("{}:{}", directory.host, directory.port);
            let reaching = self.reaching(&location);
            if reaching.is_empty() {
                return Err(format!("no bridge reaches {location}"));
            }
            // One bridge per session: the onion channel names which, and tries the next when this one fails
            // before the directory accepts the nick (see `routes`).
            reaching[route % reaching.len()]
                .session(directory, identity, network)
                .await
        })
    }

    fn routes(&self, directory: &Directory) -> usize {
        self.reaching(&format!("{}:{}", directory.host, directory.port))
            .len()
    }

    fn finish(&self) -> TunnelEnd<'_> {
        let all = self.ways.iter().map(|(tunnel, _)| tunnel.finish());
        let all = futures::future::join_all(all);
        Box::pin(async move {
            all.await;
        })
    }
}

/// What a client asks for, and how long the answer may take.
struct Asking {
    /// The `open`.
    open: Body,
    /// The work it needs.
    bits: u8,
    /// Its date, which the nick proof names.
    dated: u64,
    within: Duration,
    /// It pays with a token.
    by_token: bool,
}

/// The sending half of a session.
struct Out {
    client: Client,
    relays: Vec<String>,
    tunnel: Keys,
    bridge: nostr::key::PublicKey,
    session: String,
    /// The next frame's number: how many the bridge may have.
    n: u64,
}

impl Out {
    /// Send `body` as the next frame.
    async fn send(&mut self, body: Body) -> Result<(), String> {
        self.send_dated(body, 0, unix_now()).await
    }

    /// Send `body` as the next frame, its rumor dated `now` and carrying `bits` of work. Mining stops when this
    /// future is dropped (the onion channel gives up on a session that takes too long).
    async fn send_dated(&mut self, body: Body, bits: u8, now: u64) -> Result<(), String> {
        let frame = Frame::new(&self.session, self.n, body);
        let mut rumor = frame_rumor(&self.tunnel, &self.bridge, &frame, now);
        if let Some(bits) = std::num::NonZeroU8::new(bits) {
            rumor = match rumor.mine_async(&SingleThreadPow, bits).await {
                Ok(mined) => mined,
                Err(never) => match never {},
            };
        }
        let wrap = wrap_frame(&self.tunnel, &self.bridge, &rumor, now)?;
        // Counted before it goes: this future may be dropped while the relays have it.
        self.n += 1;
        offer(&self.client, &self.relays, wrap)
            .await
            .map_err(|unsent| {
                if unsent == Unsent::Nowhere {
                    self.n -= 1;
                }
                "no relay took the frame".to_string()
            })
    }
}

/// The receiving half of a session.
struct Inbox {
    notifications: Pin<Box<dyn Stream<Item = ClientNotification> + Send>>,
    tunnel: Keys,
    bridge: nostr::key::PublicKey,
    session: String,
    reorder: Reorder,
    seen: HashSet<EventId>,
    ready: VecDeque<Frame>,
}

impl Inbox {
    /// The bridge's next frame of this session, in order. `Err` when a frame went missing; `Ok(None)` when the
    /// relay client stopped.
    async fn next(&mut self) -> Result<Option<Frame>, Close> {
        loop {
            if let Some(frame) = self.ready.pop_front() {
                return Ok(Some(frame));
            }
            let event = match self.notifications.next().await {
                None | Some(ClientNotification::Shutdown) => return Ok(None),
                Some(ClientNotification::Event { event, .. }) => event,
                Some(_) => continue,
            };
            if event.kind != Kind::GiftWrap {
                continue;
            }
            if self.seen.len() >= SEEN_CAP {
                self.seen.clear();
            }
            if !self.seen.insert(event.id) {
                continue;
            }
            let Ok(received) = open_frame(&self.tunnel, &event) else {
                continue;
            };
            if received.sender != self.bridge || received.frame.session != self.session {
                continue;
            }
            self.ready.extend(self.reorder.push(received.frame)?);
        }
    }

    /// The next frame within `wait`.
    async fn expect(&mut self, wait: Duration) -> Result<Frame, String> {
        match tokio::time::timeout(wait, self.next()).await {
            Ok(Ok(Some(frame))) => Ok(frame),
            Ok(Ok(None)) => Err("the relay connection ended".into()),
            Ok(Err(close)) => Err(format!("a frame went missing ({})", close.code())),
            Err(_) => Err("the bridge did not answer in time".into()),
        }
    }
}

/// A session, asked for or open.
struct Link {
    out: Out,
    inbox: Inbox,
    /// The bridge has closed it.
    closed: bool,
}

impl Link {
    /// Ask the bridge for the session, say in `answer` how that went, and carry its lines. When it does not come about,
    /// the bridge hears a `close`: it may still be connecting, for a session that would cost a token and hold the
    /// nick's place on the directory.
    async fn run(
        mut self,
        asking: Asking,
        mut answer: oneshot::Sender<Result<BoxedStream, String>>,
    ) {
        let asked = tokio::select! {
            biased;
            asked = self.ask(asking) => asked,
            // The onion channel gave up.
            () = answer.closed() => Err("nobody waits for the session".into()),
        };
        let Err(why) = asked else {
            let (ours, theirs) = tokio::io::duplex(DUPLEX);
            // One that nobody takes is dropped here, and `carry` closes the session.
            let _ = answer.send(Ok(Box::new(ours)));
            return self.carry(theirs).await;
        };
        if self.out.n > 0 && !self.closed {
            // The next try may be at this bridge again, with the same nick, and goes better once it has the `close`.
            // But a relay that is away holds nobody up.
            let close = self.out.send(Body::Close(Close::Done));
            tokio::pin!(close);
            let sent = tokio::time::timeout(CLOSE_FIRST, &mut close).await.is_ok();
            let _ = answer.send(Err(why));
            if !sent {
                let _ = close.await;
            }
        } else {
            let _ = answer.send(Err(why));
        }
        self.out.client.shutdown().await;
    }

    async fn ask(&mut self, asking: Asking) -> Result<(), String> {
        self.out
            .send_dated(asking.open, asking.bits, asking.dated)
            .await?;
        let answer = self.inbox.expect(asking.within).await.map_err(|e| {
            if asking.by_token {
                format!("{e} (a bridge does not answer a token it did not issue or has spent)")
            } else {
                e
            }
        })?;
        match answer.body {
            Body::Opened => Ok(()),
            Body::Close(close) => {
                self.closed = true;
                Err(format!("the bridge closed the session: {}", close.code()))
            }
            _ => Err("the bridge did not open the session".into()),
        }
    }

    /// Carry lines between the onion channel (`stream`) and the bridge until either ends.
    async fn carry(mut self, stream: DuplexStream) {
        let (read, mut write) = tokio::io::split(stream);
        // Lines from the onion channel, read by a task of their own (reading a line is not cancel-safe).
        let (lines_tx, mut lines) = mpsc::channel::<(u64, String)>(64);
        let reader = tokio::spawn(async move {
            let mut read = BufReader::new(read);
            while let Ok(line) = read_wire_line(&mut read).await {
                if lines_tx.send(line).await.is_err() {
                    break;
                }
            }
        });
        let mut joiner = Joiner::default();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let started = Instant::now();
        let mut last_sent = Instant::now();
        let close = loop {
            tokio::select! {
                line = lines.recv() => {
                    let Some((kind, line)) = line else { break Some(Close::Done) };
                    let mut failed = false;
                    for body in pieces(kind, &line) {
                        if self.out.send(body).await.is_err() {
                            failed = true;
                            break;
                        }
                    }
                    if failed {
                        break None;
                    }
                    last_sent = Instant::now();
                }
                frame = self.inbox.next() => match frame {
                    Err(close) => break Some(close),
                    Ok(None) => break None,
                    Ok(Some(frame)) => match frame.body {
                        Body::Wire { kind, line, more } => match joiner.push(kind, &line, more) {
                            Err(close) => break Some(close),
                            Ok(None) => {}
                            Ok(Some((kind, line))) => {
                                // A line too long for the onion channel once encoded is dropped, as a
                                // directory would drop it. A write that fails or stalls ends the session; the
                                // stream may hold part of a line, so nothing more is written to it.
                                if wire::encode(kind, &line).is_ok() {
                                    let written = tokio::time::timeout(
                                        WRITE_WAIT,
                                        write_wire_line(&mut write, kind, &line),
                                    )
                                    .await;
                                    if !matches!(written, Ok(Ok(()))) {
                                        break Some(Close::Done);
                                    }
                                }
                            }
                        },
                        Body::Close(_) => break None,
                        _ => break Some(Close::Invalid),
                    },
                },
                _ = tick.tick() => {
                    if self.inbox.reorder.stalled(GAP_WAIT) {
                        break Some(Close::Gap);
                    }
                    if started.elapsed() >= MAX_SESSION {
                        break Some(Close::Done);
                    }
                    if last_sent.elapsed() >= KEEPALIVE {
                        if self.out.send(Body::Keepalive).await.is_err() {
                            break None;
                        }
                        last_sent = Instant::now();
                    }
                }
            }
        };
        if let Some(close) = close {
            let _ = self.out.send(Body::Close(close)).await;
        }
        reader.abort();
        let _ = write.shutdown().await;
        self.out.client.shutdown().await;
    }
}
