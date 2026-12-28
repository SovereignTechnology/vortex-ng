//! The bridge: reads frames addressed to its key, opens sessions, and holds one directory connection per
//! session, passing through only what the draft allows.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::{Stream, StreamExt};
use nostr::prelude::{
    Event, EventId, Filter, Keys, Kind, RelayMessage, RelayUrl, SubscriptionId, Timestamp,
};
use nostr_sdk::prelude::{Client, ClientNotification};
use serde_json::Value;
use tokio::io::{AsyncWrite, BufReader};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use vortex_ng_channel::socks::{BoxedStream, Outbound};
use vortex_ng_nostr::client::{relay_client, unix_now};
use vortex_ng_onion::Directory;
use vortex_ng_onion::wire::{
    self, DN_HANDSHAKE, HANDSHAKE, NICK_AUTH_CHALLENGE, NICK_AUTH_PROOF, NICK_AUTH_RESULT,
    NOT_SERVING_ONION, PING, PONG, PRIVMSG, PUBMSG, read_client_hello, read_public_line,
};

use crate::Limits;
use crate::admit::{OpenTerms, check_proof, work};
use crate::announce::{AnnouncedDirectory, Announcement, MAX_ANNOUNCE_RELAYS, announcement_event};
use crate::frame::{Admission, Body, Close, Frame, pieces};
use crate::link::{
    Bucket, Joiner, Received, Reorder, Unsent, frame_rumor, offer, open_frame, read_wire_line,
    wrap_frame, write_wire_line,
};
use crate::token::{Held, Spent, TokenBook};

/// Frames waiting for one session's task (at most 20,000 bytes each).
const SESSION_INBOX: usize = 64;
/// Event ids remembered to drop copies of a wrap from several relays, before the set is reset.
const SEEN_CAP: usize = 100_000;
/// How far an `open`'s rumor may be dated from the bridge's clock, seconds. Those within are remembered until
/// they leave the window, so none is taken twice.
const OPEN_SKEW: u64 = 300;
/// How long after it starts a bridge sets aside the wraps its relays held for it when it subscribed: until no
/// `open` an earlier run of it could have taken (dated at most [`OPEN_SKEW`] past that run's clock) is within
/// [`OPEN_SKEW`] of its own.
const HELD_FOR: u64 = 2 * OPEN_SKEW;
/// `open`s set aside at most ([`HeldBack`]); past them the bridge takes no `open` until the end of [`HELD_FOR`].
const HELD_CAP: usize = 100_000;
/// Paid `open`s remembered; while this many are, the bridge takes no new one.
const OPENS_CAP: usize = 100_000;
/// With token admission, the `open`s one token may make in a window of twice [`OPEN_SKEW`] that starts with the
/// first of them, whatever their answers: a refusal costs a token nothing, so this keeps one token from filling the
/// `open`s remembered. The window is fixed, not rolling: around its end a token may make twice as many.
const OPENS_PER_TOKEN: u32 = 16;
/// Answers to `open` that no relay has taken yet; past this many, one is dropped.
const REPLIES_IN_FLIGHT: usize = 32;
/// How long one write to the directory may take.
const WRITE_WAIT: Duration = Duration::from_secs(30);
/// The fields a client handshake may have: one with any other is refused (it is forwarded byte for byte, so
/// nothing in it can be removed).
const HANDSHAKE_FIELDS: [&str; 7] = [
    "app-name",
    "directory",
    "location-string",
    "proto-ver",
    "features",
    "nick",
    "network",
];

/// How long the bridge waits for things.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    /// For its relays, and for a directory connection: no longer than [`crate::CONNECT_WAIT`], as clients expect.
    pub connect: Duration,
    /// For the client's handshake after `opened`.
    pub handshake: Duration,
    /// For a frame from a client before closing its session (`idle`).
    pub idle: Duration,
    /// For a missing frame (`gap`).
    pub gap: Duration,
    /// The longest a session lasts.
    pub session: Duration,
    /// How long each announcement stays valid; it is published again at half that.
    pub announce: Duration,
}

impl Default for Timeouts {
    fn default() -> Timeouts {
        Timeouts {
            connect: crate::CONNECT_WAIT,
            handshake: Duration::from_secs(30),
            idle: crate::IDLE,
            gap: crate::GAP_WAIT,
            session: crate::MAX_SESSION,
            announce: Duration::from_secs(24 * 3_600),
        }
    }
}

/// What a bridge serves.
#[derive(Clone, Debug)]
pub struct BridgeConfig {
    /// The bridge key.
    pub keys: Keys,
    /// The network, as directories expect it.
    pub network: String,
    /// Where the bridge reads frames (one to five).
    pub relays: Vec<String>,
    /// The directories it reaches, and only those.
    pub directories: Vec<AnnouncedDirectory>,
    /// What a session costs.
    pub admission: Admission,
    /// With [`Admission::Token`], the tokens file ([`crate::token`]); otherwise none.
    pub tokens: Option<std::path::PathBuf>,
    /// What it enforces.
    pub limits: Limits,
    /// How it reaches its relays.
    pub relay_outbound: Outbound,
    /// How it reaches directories, by a connector of its own for each session: through a proxy that isolates
    /// streams (a Tor daemon's SOCKS port) or in-process Tor; directly only on regtest.
    pub directory_outbound: Outbound,
    /// How long it waits.
    pub timeouts: Timeouts,
}

/// A running bridge. Dropping it stops it.
pub struct Bridge {
    task: JoinHandle<()>,
    live: Arc<AtomicUsize>,
    announcement: Announcement,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge")
            .field("bridge", &self.announcement.bridge)
            .finish_non_exhaustive()
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Bridge {
    /// Connect to the relays, publish the announcement and start serving.
    pub async fn start(config: BridgeConfig) -> Result<Bridge, String> {
        if config.relays.is_empty()
            || config.relays.len() > MAX_ANNOUNCE_RELAYS
            || !config
                .relays
                .iter()
                .all(|r| vortex_ng_nostr::valid_relay_url(r))
        {
            return Err("one to five relays, each a ws:// or wss:// URL".into());
        }
        let mut directories = Vec::new();
        for announced in &config.directories {
            let directory = Directory::parse(&announced.location)
                .filter(|d| format!("{}:{}", d.host, d.port) == announced.location)
                .ok_or("a directory location is `host:port`")?;
            directories.push(directory);
        }
        if directories.is_empty() {
            return Err("at least one directory".into());
        }
        // Before anything is announced: a bridge that cannot spend tokens must not ask for them.
        // The `open`s spent on that could still be taken count as seen: a relay hands the restarted bridge the
        // wraps of the last [`OPEN_SKEW`] again.
        let mut tokens = match (config.admission, &config.tokens) {
            (Admission::Token, Some(path)) => {
                Some(TokenBook::open(path, unix_now().saturating_sub(OPEN_SKEW))?)
            }
            (Admission::Token, None) => return Err("token admission needs a tokens file".into()),
            (_, Some(_)) => return Err("a tokens file is for token admission only".into()),
            (_, None) => None,
        };
        // From one address for all sessions, a directory could link every nick the bridge carries.
        if config.directory_outbound.is_direct() && config.network != "regtest" {
            return Err("directories are reached through a proxy that isolates each session (directly only on regtest)".into());
        }
        let client = relay_client(config.relay_outbound.connector(), Some(&config.keys));
        let notifications = client.notifications();
        for relay in &config.relays {
            client
                .add_relay(relay.as_str())
                .await
                .map_err(|e| e.to_string())?;
        }
        client.connect().and_wait(config.timeouts.connect).await;
        let started = unix_now();
        let subscription = client
            .subscribe(vec![
                Filter::new()
                    .kind(Kind::GiftWrap)
                    .pubkey(config.keys.public_key())
                    .since(Timestamp::from_secs(started.saturating_sub(OPEN_SKEW))),
            ])
            .await
            .map_err(|e| e.to_string())?
            .value;
        let announcement = Announcement {
            bridge: config.keys.public_key(),
            network: config.network.clone(),
            directories: config.directories.clone(),
            relays: config.relays.clone(),
            admission: config.admission,
            limits: config.limits,
            expires: started + config.timeouts.announce.as_secs(),
        };
        let event = announcement_event(&config.keys, &announcement, started)?;
        let out = client.send_event(&event).await.map_err(|e| e.to_string())?;
        if out.success.is_empty() {
            return Err("no relay took the announcement".into());
        }
        let live = Arc::new(AtomicUsize::new(0));
        let (reports_tx, reports) = mpsc::channel(64);
        let public_per_min = config.limits.public_per_min;
        let mut opens = HashSet::new();
        let mut opens_by_expiry = BTreeSet::new();
        for (id, dated) in tokens.as_mut().map(TokenBook::recent).unwrap_or_default() {
            let id = EventId::from_byte_array(id);
            if opens.insert(id) {
                opens_by_expiry.insert((dated + OPEN_SKEW, id));
            }
        }
        let hub = Hub {
            config,
            tokens,
            directories,
            client,
            notifications,
            sessions: HashMap::new(),
            nicks: HashSet::new(),
            per_directory: HashMap::new(),
            seen: HashSet::new(),
            subscription,
            held_back: HeldBack::new(started + HELD_FOR, HELD_CAP),
            opens,
            opens_by_expiry,
            replies: Arc::new(Semaphore::new(REPLIES_IN_FLIGHT)),
            public: Arc::new(Mutex::new(Bucket::new(public_per_min))),
            live: Arc::clone(&live),
            reports_tx,
            serial: 0,
            asked: HashMap::new(),
            announcement: announcement.clone(),
            announced_at: Instant::now(),
        };
        let task = tokio::spawn(hub.run(reports));
        Ok(Bridge {
            task,
            live,
            announcement,
        })
    }

    /// What the bridge announced.
    pub fn announcement(&self) -> &Announcement {
        &self.announcement
    }

    /// How many sessions are open.
    pub fn sessions(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }
}

type SessionKey = (nostr::key::PublicKey, String);

/// An open session: its frames go to its task.
struct Live {
    frames: mpsc::Sender<Frame>,
    nick: String,
    directory: usize,
    /// Told apart from any later session under the same key.
    serial: u64,
    /// With token admission, the session held for it until the directory is reached: the hold, and the id and
    /// date of the `open` to spend it on.
    held: Option<(Held, [u8; 32], u64)>,
    /// What it was charged, until it ends.
    spent: Option<Spent>,
}

/// What a session's task tells the hub, on one queue, so in the order it happened.
enum Report {
    /// It reached its directory: spend what it holds. The answer is `true` once that is on disk.
    Reached(SessionKey, u64, oneshot::Sender<bool>),
    /// It ended; `false` if the client was surely never told it was open.
    Ended(SessionKey, u64, bool),
}

/// The bridge's main task: one relay connection, every session's state.
struct Hub {
    config: BridgeConfig,
    /// With token admission, the tokens it accepts.
    tokens: Option<TokenBook>,
    directories: Vec<Directory>,
    client: Client,
    notifications: Pin<Box<dyn Stream<Item = ClientNotification> + Send>>,
    sessions: HashMap<SessionKey, Live>,
    /// (directory, nick) with an open session.
    nicks: HashSet<(usize, String)>,
    /// Sessions per directory.
    per_directory: HashMap<usize, usize>,
    seen: HashSet<EventId>,
    /// The bridge's subscription to the wraps for it.
    subscription: SubscriptionId,
    /// The `open`s the relays held for the bridge when it subscribed, set aside.
    held_back: HeldBack,
    /// The rumor ids of paid `open`s still within [`OPEN_SKEW`], and when each leaves it.
    opens: HashSet<EventId>,
    /// The same, ordered by when each leaves the window (dates may arrive out of order).
    opens_by_expiry: BTreeSet<(u64, EventId)>,
    /// Answers to `open` on their way.
    replies: Arc<Semaphore>,
    /// Public lines passed to all sessions together.
    public: Arc<Mutex<Bucket>>,
    live: Arc<AtomicUsize>,
    reports_tx: mpsc::Sender<Report>,
    /// The serial of the last session opened.
    serial: u64,
    /// With token admission, per token (by its hash): when its window of `open`s ends, and how many it made.
    asked: HashMap<[u8; 32], (u64, u32)>,
    announcement: Announcement,
    announced_at: Instant,
}

/// The `open`s a bridge started again sets aside. A relay hands it the wraps it held for it, and nothing says
/// which `open`s among them the bridge took before it stopped: each would make a session again for a client that
/// has gone, holding that client's nick. So for its first minutes (until `until`), an `open` a relay sends before it
/// says it has sent all it held (EOSE) is set aside, and not heard from any relay again until its date leaves
/// [`OPEN_SKEW`]: by then its client has given up on it. (No `open` from a relay that never says so is taken until
/// `until`.) It is set aside by its rumor, so however many wraps carry one `open` it takes one place. Past `cap` set
/// aside, none more is remembered: then no `open` from any relay is taken until `until`.
pub(crate) struct HeldBack {
    until: u64,
    cap: usize,
    caught_up: HashSet<RelayUrl>,
    /// Rumor ids, each with when its date leaves [`OPEN_SKEW`].
    set_aside: HashMap<EventId, u64>,
    /// The same, in that order.
    leaving: BTreeSet<(u64, EventId)>,
    full: bool,
}

impl HeldBack {
    /// Set aside until `until` (inclusive), at most `cap`.
    pub(crate) fn new(until: u64, cap: usize) -> HeldBack {
        HeldBack {
            until,
            cap,
            caught_up: HashSet::new(),
            set_aside: HashMap::new(),
            leaving: BTreeSet::new(),
            full: false,
        }
    }

    /// `relay` said it has sent all it held.
    pub(crate) fn caught_up(&mut self, relay: RelayUrl, now: u64) {
        if now <= self.until {
            self.caught_up.insert(relay);
        }
    }

    /// Whether the rumor `rumor` was set aside: not heard, from any relay.
    pub(crate) fn holds(&self, rumor: &EventId, now: u64) -> bool {
        self.set_aside.get(rumor).is_some_and(|&gone| now <= gone)
    }

    /// Whether the `open` with rumor id `rumor`, from `relay`, may be taken. When not, it is set aside until `gone`
    /// (inclusive; when its date leaves [`OPEN_SKEW`]), if there is room and `pays(true)` pays for it: one whose
    /// payer cannot pay takes no place. `pays(charge)` says whether its payer can pay for one more, paying only with
    /// `charge`; it is asked only for an `open` that would be set aside.
    pub(crate) fn may_open(
        &mut self,
        relay: &RelayUrl,
        rumor: EventId,
        gone: u64,
        now: u64,
        mut pays: impl FnMut(bool) -> bool,
    ) -> bool {
        if self.holds(&rumor, now) {
            return false;
        }
        if now > self.until {
            return true;
        }
        if self.full {
            return false;
        }
        if self.caught_up.contains(relay) {
            return true;
        }
        if self.set_aside.len() >= self.cap {
            // A place whose `open` has left the window is free, though upkeep has not come round to it yet.
            self.prune(now);
        }
        if self.set_aside.len() >= self.cap {
            // Only an `open` that could take a place shuts every relay, and it pays nothing.
            if pays(false) {
                self.full = true;
            }
            return false;
        }
        if pays(true) {
            self.set_aside.insert(rumor, gone);
            self.leaving.insert((gone, rumor));
        }
        false
    }

    /// Forget each `open` set aside once its date has left [`OPEN_SKEW`], and the rest once the time is up.
    pub(crate) fn forget(&mut self, now: u64) {
        self.prune(now);
        if now > self.until && (self.full || !self.caught_up.is_empty()) {
            (self.caught_up, self.full) = (HashSet::new(), false);
        }
    }

    /// Forget each `open` set aside whose date has left [`OPEN_SKEW`] by `now`.
    fn prune(&mut self, now: u64) {
        while let Some(&(gone, rumor)) = self.leaving.first() {
            if gone >= now {
                break;
            }
            self.leaving.pop_first();
            if self.set_aside.get(&rumor) == Some(&gone) {
                self.set_aside.remove(&rumor);
            }
        }
    }
}

/// Whether the token whose hash is `hash` has an attempt left at `now`, for one more `open`; with `charge`, it
/// spends it, and without, nothing changes. Refusals cost a token nothing, so each token makes only so many `open`s
/// at a time: [`OPENS_PER_TOKEN`] in a window of twice [`OPEN_SKEW`] from the first it is charged for. (A window
/// begun while a bridge starts lasts past its hold.)
pub(crate) fn attempt(
    asked: &mut HashMap<[u8; 32], (u64, u32)>,
    hash: [u8; 32],
    now: u64,
    charge: bool,
) -> bool {
    if !charge {
        return asked
            .get(&hash)
            .is_none_or(|&(until, made)| now > until || made < OPENS_PER_TOKEN);
    }
    let (until, made) = asked.entry(hash).or_insert((0, 0));
    if now > *until {
        (*until, *made) = (now + 2 * OPEN_SKEW, 0);
    }
    if *made >= OPENS_PER_TOKEN {
        return false;
    }
    *made += 1;
    true
}

/// Send `body` as frame `n` of `session` from the bridge to `to` on `relays`, as [`offer`] does.
async fn send_frame(
    client: &Client,
    keys: &Keys,
    to: &nostr::key::PublicKey,
    relays: &[String],
    session: &str,
    n: u64,
    body: Body,
) -> Result<(), Unsent> {
    let now = unix_now();
    let frame = Frame::new(session, n, body);
    let rumor = frame_rumor(keys, to, &frame, now);
    let wrap = wrap_frame(keys, to, &rumor, now).map_err(|_| Unsent::Nowhere)?;
    offer(client, relays, wrap).await
}

impl Hub {
    async fn run(mut self, mut reports: mpsc::Receiver<Report>) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                notification = self.notifications.next() => match notification {
                    None | Some(ClientNotification::Shutdown) => break,
                    // Every relay's copy, in the order that relay sent it, with its end of stored events.
                    Some(ClientNotification::Message { relay_url, message }) => match *message {
                        RelayMessage::Event { subscription_id, event }
                            if *subscription_id == self.subscription =>
                        {
                            self.take(&relay_url, &event)
                        }
                        RelayMessage::EndOfStoredEvents(id) if *id == self.subscription => {
                            self.held_back.caught_up(relay_url, unix_now());
                        }
                        _ => {}
                    },
                    Some(_) => {}
                },
                report = reports.recv() => match report {
                    // A session that stopped waiting is not charged; its `Ended` follows.
                    Some(Report::Reached(key, serial, answer)) if !answer.is_closed() => {
                        let _ = answer.send(self.charge(&key, serial));
                    }
                    Some(Report::Ended(key, serial, opened)) => self.end(&key, serial, opened),
                    _ => {}
                },
                _ = tick.tick() => self.upkeep().await,
            }
        }
    }

    /// Answer an `open` with `body` (frame 0) without waiting for the relays. Dropped when too many answers
    /// are on their way already.
    fn reply(&self, to: nostr::key::PublicKey, relays: Vec<String>, session: String, body: Body) {
        let Ok(permit) = Arc::clone(&self.replies).try_acquire_owned() else {
            return;
        };
        let (client, keys) = (self.client.clone(), self.config.keys.clone());
        tokio::spawn(async move {
            let _ = send_frame(&client, &keys, &to, &relays, &session, 0, body).await;
            drop(permit);
        });
    }

    fn take(&mut self, relay: &RelayUrl, event: &Event) {
        if event.kind != Kind::GiftWrap {
            return;
        }
        let now = unix_now();
        if self.seen.len() >= SEEN_CAP {
            self.seen.clear();
        }
        if !self.seen.insert(event.id) {
            return;
        }
        let Ok(received) = open_frame(&self.config.keys, event) else {
            return;
        };
        let rumor = received.rumor.compute_id();
        if self.held_back.holds(&rumor, now) {
            return;
        }
        let key = (received.sender, received.frame.session.clone());
        // A full queue drops the frame: the session then closes with `gap`. (A session's frames are taken from
        // every relay: it opened since the bridge started, so none of them can be a replay.)
        if let Some(live) = self.sessions.get(&key) {
            let _ = live.frames.try_send(received.frame);
            return;
        }
        // An `open` already handled, or spent on before a restart (the tokens log), is not heard again: neither set
        // aside nor paid for again.
        if self.opens.contains(&rumor) {
            return;
        }
        // Only an `open` the bridge's terms admit is set aside: one they refuse could not open a session anyway,
        // and must not take a place among those set aside.
        let Some(holder) = self.admitted(&received) else {
            return;
        };
        // One set aside stays out until its date leaves the window.
        let gone = received
            .rumor
            .created_at
            .as_secs()
            .saturating_add(OPEN_SKEW);
        // A token pays for an `open` set aside from its attempts, as for one taken: so it fills only so many places.
        let asked = &mut self.asked;
        let pays = |charge| holder.is_none_or(|hash| attempt(asked, hash, now, charge));
        if self.held_back.may_open(relay, rumor, gone, now, pays) {
            self.open(key, &received, rumor, holder);
        }
    }

    /// Whether `received` is an `open` the bridge's terms admit: dated within [`OPEN_SKEW`], naming only the
    /// bridge's relays, and paid; with token admission, the token's hash ([`TokenBook::holder`]). It only checks:
    /// nothing is held or spent.
    fn admitted(&mut self, received: &Received) -> Option<Option<[u8; 32]>> {
        let Body::Open {
            relays, admission, ..
        } = &received.frame.body
        else {
            return None;
        };
        if received.frame.n != 0 {
            return None;
        }
        let dated = received.rumor.created_at.as_secs();
        // Answers go only to the bridge's own relays: it never connects where a client points it.
        if unix_now().abs_diff(dated) > OPEN_SKEW
            || !relays.iter().all(|r| self.config.relays.contains(r))
        {
            return None;
        }
        match self.config.admission {
            Admission::Pow(bits) => {
                (admission == "pow" && work(&received.rumor) >= bits).then_some(None)
            }
            Admission::None => Some(None),
            Admission::Token => self
                .tokens
                .as_mut()
                .and_then(|book| book.holder(admission))
                .map(Some),
        }
    }

    /// A new session's `open`, with rumor id `rumor`, [`admitted`](Hub::admitted) (`holder` is what that gave).
    /// Until it is also new, the bridge keeps nothing and sends nothing: answering for free would let anyone make it
    /// work.
    fn open(
        &mut self,
        key: SessionKey,
        received: &Received,
        rumor: EventId,
        holder: Option<[u8; 32]>,
    ) {
        let Body::Open {
            relays,
            directory,
            network,
            nick,
            pubkey,
            proof,
            admission,
        } = &received.frame.body
        else {
            return;
        };
        let dated = received.rumor.created_at.as_secs();
        if self.opens.len() >= OPENS_CAP {
            return;
        }
        // A token is spent only on a session that opens.
        if self.opens.contains(&rumor) {
            return;
        }
        if let Some(hash) = holder
            && !attempt(&mut self.asked, hash, unix_now(), true)
        {
            return;
        }
        self.opens.insert(rumor);
        self.opens_by_expiry.insert((dated + OPEN_SKEW, rumor));
        let mut set = relays.clone();
        set.sort();
        set.dedup();
        let index = self
            .config
            .directories
            .iter()
            .position(|d| &d.location == directory)
            .filter(|_| *network == self.config.network);
        let Some(index) = index else {
            self.reply(key.0, set, key.1, Body::Close(Close::Refused));
            return;
        };
        let limits = &self.config.limits;
        let full = self.sessions.len() >= limits.sessions
            || self.per_directory.get(&index).copied().unwrap_or(0) >= limits.per_directory;
        let bridge = self.config.keys.public_key();
        let terms = OpenTerms {
            tunnel: &key.0,
            session: &key.1,
            dated,
            bridge: &bridge,
            directory,
            network,
        };
        let close = if full {
            Some(Close::Refused)
        } else if !check_proof(&terms, nick, pubkey, proof) {
            Some(Close::Invalid)
        } else if self.nicks.contains(&(index, nick.clone())) {
            Some(Close::Refused)
        } else {
            None
        };
        if let Some(close) = close {
            self.reply(key.0, set, key.1, Body::Close(close));
            return;
        }
        // A refusal costs a token nothing (the bridge holds nothing for it, and the client may try again). The
        // session holds one of its sessions, spent on disk once the directory is reached and before `opened`,
        // and given back if it is not.
        let held = match self.tokens.as_mut() {
            Some(book) => match book.reserve(admission) {
                Some(held) => Some((held, *rumor.as_bytes(), dated)),
                None => return,
            },
            None => None,
        };
        let pays = held.is_some();
        self.serial += 1;
        let serial = self.serial;
        let (frames_tx, frames) = mpsc::channel(SESSION_INBOX);
        self.nicks.insert((index, nick.clone()));
        *self.per_directory.entry(index).or_default() += 1;
        self.sessions.insert(
            key.clone(),
            Live {
                frames: frames_tx,
                nick: nick.clone(),
                directory: index,
                serial,
                held,
                spent: None,
            },
        );
        self.live.fetch_add(1, Ordering::SeqCst);
        let session = Session {
            client: self.client.clone(),
            keys: self.config.keys.clone(),
            to: key.0,
            id: key.1.clone(),
            relays: set,
            nick: nick.clone(),
            network: self.config.network.clone(),
            directory: self.directories[index].clone(),
            connector: self.config.directory_outbound.clone(),
            limits: self.config.limits,
            timeouts: self.config.timeouts,
            public: Arc::clone(&self.public),
            reports: self.reports_tx.clone(),
            serial,
            pays,
            opened: true,
            n: 0,
            handshaken: false,
            directory_shook: false,
            challenged: false,
            verdict: false,
            proved: false,
        };
        let reports = self.reports_tx.clone();
        tokio::spawn(async move {
            let opened = session.run(frames).await;
            let _ = reports.send(Report::Ended(key, serial, opened)).await;
        });
    }

    /// Spend what the session `key` numbered `serial` holds, now that it reached its directory: `true` once that
    /// is on disk.
    fn charge(&mut self, key: &SessionKey, serial: u64) -> bool {
        let Some(live) = self
            .sessions
            .get_mut(key)
            .filter(|live| live.serial == serial)
        else {
            return false;
        };
        let (Some((held, open, dated)), Some(book)) = (live.held.take(), self.tokens.as_mut())
        else {
            return false;
        };
        live.spent = book.charge(held, &open, dated);
        live.spent.is_some()
    }

    /// Forget the session `key` numbered `serial` and give back its places; what it held if it never reached its
    /// directory, and what it was charged if the client was surely never told it was open.
    fn end(&mut self, key: &SessionKey, serial: u64, opened: bool) {
        if self.sessions.get(key).map(|live| live.serial) != Some(serial) {
            return;
        }
        let Some(live) = self.sessions.remove(key) else {
            return;
        };
        if let Some(book) = self.tokens.as_mut() {
            if let Some((held, ..)) = live.held {
                book.release(held);
            }
            if let (Some(spent), false) = (live.spent, opened) {
                book.refund(spent);
            }
        }
        self.nicks.remove(&(live.directory, live.nick));
        self.live.fetch_sub(1, Ordering::SeqCst);
        if let Some(count) = self.per_directory.get_mut(&live.directory) {
            *count = count.saturating_sub(1);
        }
    }

    /// Forget the `open`s that left the window, and publish the announcement again when due.
    async fn upkeep(&mut self) {
        let now = unix_now();
        self.held_back.forget(now);
        // Kept while its date can still be taken: until `dated + OPEN_SKEW` inclusive.
        while let Some(&(until, rumor)) = self.opens_by_expiry.first() {
            if until >= now {
                break;
            }
            self.opens_by_expiry.pop_first();
            self.opens.remove(&rumor);
        }
        self.asked.retain(|_, (until, _)| *until >= now);
        if let Some(book) = self.tokens.as_mut() {
            book.retry();
        }
        if self.announced_at.elapsed() >= self.config.timeouts.announce / 2 {
            self.announced_at = Instant::now();
            self.announcement.expires = now + self.config.timeouts.announce.as_secs();
            if let Ok(event) = announcement_event(&self.config.keys, &self.announcement, now) {
                let client = self.client.clone();
                tokio::spawn(async move {
                    let _ = client.send_event(&event).await;
                });
            }
        }
    }
}

/// One session's task: its directory connection, and what may pass through it.
struct Session {
    client: Client,
    keys: Keys,
    to: nostr::key::PublicKey,
    id: String,
    relays: Vec<String>,
    nick: String,
    network: String,
    directory: Directory,
    connector: Outbound,
    limits: Limits,
    timeouts: Timeouts,
    /// Public lines passed to all sessions together.
    public: Arc<Mutex<Bucket>>,
    /// Where to tell the hub the session reached its directory, and that it ended.
    reports: mpsc::Sender<Report>,
    /// Which session under its key this is.
    serial: u64,
    /// It holds a session of a token, to be spent once the directory is reached.
    pays: bool,
    /// The client may have been told the session is open (or the session cost nothing): `false` only while it was
    /// charged and `opened` surely reached no relay.
    opened: bool,
    /// The next frame number to the client.
    n: u64,
    handshaken: bool,
    /// The directory's handshake, its nick-authentication challenge and its verdict have passed.
    directory_shook: bool,
    challenged: bool,
    verdict: bool,
    proved: bool,
}

/// What happens to a line from the directory.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// The handshake or nick authentication: passed once, outside the budget.
    Control,
    /// A private or public line: passed within the budget.
    Line,
    Drop,
}

/// A task stopped when this is dropped.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What to do with a line from the client.
enum Verdict {
    Forward,
    Drop,
    Close(Close),
}

/// The client's next frame: first those in `early`, kept from before the session opened. None is lost when this is
/// dropped.
async fn next_frame(
    early: &mut VecDeque<Frame>,
    frames: &mut mpsc::Receiver<Frame>,
) -> Option<Frame> {
    match early.pop_front() {
        Some(frame) => Some(frame),
        None => frames.recv().await,
    }
}

/// Write one line to the directory, giving up if it stops reading.
async fn write_line<W: AsyncWrite + Unpin>(
    write: &mut W,
    kind: u64,
    line: &str,
) -> Result<(), String> {
    tokio::time::timeout(WRITE_WAIT, write_wire_line(write, kind, line))
        .await
        .map_err(|_| "the directory stopped reading".to_string())?
}

impl Session {
    async fn send(&mut self, body: Body) -> Result<(), Unsent> {
        let n = self.n;
        self.n += 1;
        send_frame(
            &self.client,
            &self.keys,
            &self.to,
            &self.relays,
            &self.id,
            n,
            body,
        )
        .await
    }

    /// Serve the session, then close it; `false` if the client was surely never told it was open.
    async fn run(mut self, mut frames: mpsc::Receiver<Frame>) -> bool {
        // A bound on the whole session, whatever it waits on.
        let longest = self.timeouts.session + self.timeouts.connect + WRITE_WAIT;
        let close = tokio::time::timeout(longest, self.serve(&mut frames))
            .await
            .unwrap_or(Some(Close::Done));
        if let Some(close) = close {
            let _ = self.send(Body::Close(close)).await;
        }
        self.opened
    }

    /// Connect to the directory, or say with which `close` to end, if the client should be told. A client that sends
    /// `close` meanwhile has given up: nothing is opened for it. Its other frames wait in `early`.
    async fn reach(
        &self,
        frames: &mut mpsc::Receiver<Frame>,
        early: &mut VecDeque<Frame>,
    ) -> Result<BoxedStream, Option<Close>> {
        // Each session by a connector of its own, so the directory cannot link the bridge's sessions by circuit.
        let connector = self.connector.connector();
        let connecting = tokio::time::timeout(
            self.timeouts.connect,
            connector.connect(&self.directory.host, self.directory.port),
        );
        tokio::pin!(connecting);
        loop {
            tokio::select! {
                // A `close` that came first counts, though the directory has answered too.
                biased;
                frame = frames.recv() => match frame {
                    None => return Err(Some(Close::Done)),
                    Some(frame) if matches!(frame.body, Body::Close(_)) => return Err(None),
                    // Past this it is dropped, as from a full queue: the session then closes with `gap`.
                    Some(frame) => if early.len() < SESSION_INBOX {
                        early.push_back(frame);
                    },
                },
                connected = &mut connecting => {
                    return match connected {
                        Ok(Ok(stream)) => Ok(stream),
                        _ => Err(Some(Close::Directory)),
                    };
                }
            }
        }
    }

    /// Serve until the session ends; the `close` to send, if the client should be told.
    async fn serve(&mut self, frames: &mut mpsc::Receiver<Frame>) -> Option<Close> {
        let mut early = VecDeque::new();
        let stream = match self.reach(frames, &mut early).await {
            Ok(stream) => stream,
            Err(close) => return close,
        };
        // Paid for only now that it can open: on disk before the client hears so. A token taken out meanwhile, or
        // a spend that cannot be written, gets no answer, as an unknown token does.
        if self.pays {
            let (answer, spent) = oneshot::channel();
            self.opened = false;
            let reached = Report::Reached((self.to, self.id.clone()), self.serial, answer);
            if self.reports.send(reached).await.is_err() || spent.await != Ok(true) {
                return None;
            }
        }
        // From here the client may hear it, even if the session is cut short while it is sent. Surely sent
        // nowhere: the session it paid for is given back. Not known to be sent: it stays paid for.
        self.opened = true;
        match self.send(Body::Opened).await {
            Ok(()) => {}
            Err(Unsent::Nowhere) => {
                self.opened = false;
                return None;
            }
            Err(Unsent::Unknown) => return None,
        }
        let (read, mut write) = tokio::io::split(stream);
        // The directory's lines, read by a task of their own (reading a line is not cancel-safe).
        let (lines_tx, mut lines) = mpsc::channel::<Result<(u64, String), String>>(64);
        // Stopped however `serve` ends, dropped by the session's timeout included.
        let _reader = AbortOnDrop(tokio::spawn(async move {
            let mut read = BufReader::new(read);
            loop {
                let line = read_wire_line(&mut read).await;
                let end = line.is_err();
                if lines_tx.send(line).await.is_err() || end {
                    break;
                }
            }
        }));
        // The client's `open` was frame 0.
        let mut reorder = Reorder::new(1);
        let mut joiner = Joiner::default();
        let mut line_bucket = Bucket::new(self.limits.lines_per_min);
        let mut byte_bucket = Bucket::new(self.limits.bytes_per_min);
        // What the directory sends the client, bounded the same way.
        let mut out_lines = Bucket::new(self.limits.lines_per_min);
        let mut out_bytes = Bucket::new(self.limits.bytes_per_min);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let started = Instant::now();
        let mut heard = Instant::now();
        'session: loop {
            tokio::select! {
                frame = next_frame(&mut early, frames) => {
                    let Some(frame) = frame else { break Some(Close::Done) };
                    let ready = match reorder.push(frame) {
                        Ok(ready) => ready,
                        Err(close) => break Some(close),
                    };
                    for frame in ready {
                        heard = Instant::now();
                        match frame.body {
                            Body::Keepalive => {}
                            Body::Close(_) => break 'session None,
                            Body::Wire { kind, line, more } => {
                                if !byte_bucket.take(line.len() as f64) {
                                    break 'session Some(Close::Limit);
                                }
                                let (kind, line) = match joiner.push(kind, &line, more) {
                                    Err(close) => break 'session Some(close),
                                    Ok(None) => continue,
                                    Ok(Some(whole)) => whole,
                                };
                                if !line_bucket.take(1.0) {
                                    break 'session Some(Close::Limit);
                                }
                                // A line too long for the onion channel once encoded is dropped, as a
                                // directory would drop it.
                                if wire::encode(kind, &line).is_err() {
                                    continue;
                                }
                                // The handshake's deadline holds between ticks too.
                                if !self.handshaken && started.elapsed() > self.timeouts.handshake {
                                    break 'session Some(Close::Invalid);
                                }
                                match self.judge_client_line(kind, &line) {
                                    Verdict::Forward => {
                                        if write_line(&mut write, kind, &line).await.is_err() {
                                            break 'session Some(Close::Directory);
                                        }
                                    }
                                    Verdict::Drop => {}
                                    Verdict::Close(close) => break 'session Some(close),
                                }
                            }
                            _ => break 'session Some(Close::Invalid),
                        }
                    }
                }
                line = lines.recv() => match line {
                    None | Some(Err(_)) => break Some(Close::Directory),
                    Some(Ok((PING, _))) => {
                        if write_line(&mut write, PONG, "").await.is_err() {
                            break Some(Close::Directory);
                        }
                    }
                    Some(Ok((kind, line))) => {
                        // A line too long for the onion channel once encoded is dropped, before it can use up
                        // the once-only passage of a handshake or nick-authentication line.
                        if wire::encode(kind, &line).is_err() {
                            continue;
                        }
                        let pass = self.passes_from_directory(kind);
                        if pass == Pass::Drop {
                            continue;
                        }
                        // Lines are bounded per session, public ones dropped first; and public lines, which go
                        // to every session on the directory, bounded for all sessions together (each copy
                        // counts: it is what the relays carry). Every budget is checked before any is spent.
                        // The handshake and nick authentication, once each, are not counted.
                        if pass == Pass::Line {
                            let public = kind == PUBMSG;
                            let keep = if public { 0.5 } else { 0.0 };
                            let bytes = line.len() as f64;
                            let within = out_bytes.can_take(bytes, keep)
                                && out_lines.can_take(1.0, keep)
                                && (!public
                                    || self.public.lock().map(|mut b| b.take(1.0)).unwrap_or(false));
                            if !within {
                                continue;
                            }
                            out_bytes.take_keeping(bytes, keep);
                            out_lines.take_keeping(1.0, keep);
                        }
                        for body in pieces(kind, &line) {
                            if self.send(body).await.is_err() {
                                break 'session None;
                            }
                        }
                    }
                },
                _ = tick.tick() => {
                    if heard.elapsed() > self.timeouts.idle {
                        break Some(Close::Idle);
                    }
                    if started.elapsed() > self.timeouts.session {
                        break Some(Close::Done);
                    }
                    if reorder.stalled(self.timeouts.gap) {
                        break Some(Close::Gap);
                    }
                    // A session holds a directory connection only for a client that uses it.
                    if !self.handshaken && started.elapsed() > self.timeouts.handshake {
                        break Some(Close::Invalid);
                    }
                }
            }
        }
    }

    /// The draft's rules for a line from the client.
    fn judge_client_line(&mut self, kind: u64, line: &str) -> Verdict {
        if kind == HANDSHAKE {
            if self.handshaken {
                return Verdict::Drop;
            }
            if !self.client_handshake(line) {
                return Verdict::Close(Close::Invalid);
            }
            self.handshaken = true;
            return Verdict::Forward;
        }
        if !self.handshaken {
            return Verdict::Close(Close::Invalid);
        }
        match kind {
            NICK_AUTH_PROOF if self.challenged && !self.proved => {
                self.proved = true;
                Verdict::Forward
            }
            PRIVMSG
                if line
                    .split_once('!')
                    .is_some_and(|(from, _)| from == self.nick) =>
            {
                Verdict::Forward
            }
            PUBMSG if read_public_line(line).is_some_and(|(from, _)| from == self.nick) => {
                Verdict::Forward
            }
            _ => Verdict::Drop,
        }
    }

    /// A client handshake for this session's nick on this network, serving no onion, with no field but those
    /// a handshake has.
    fn client_handshake(&self, line: &str) -> bool {
        if read_client_hello(line, &self.network).ok().as_deref() != Some(self.nick.as_str()) {
            return false;
        }
        let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        fields
            .keys()
            .all(|key| HANDSHAKE_FIELDS.contains(&key.as_str()))
            && fields.get("location-string").and_then(Value::as_str) == Some(NOT_SERVING_ONION)
            && fields.get("features").is_none_or(|features| {
                features
                    .as_object()
                    .is_some_and(|f| f.values().all(Value::is_boolean))
            })
    }

    /// Whether, and how, a line of type `kind` from the directory goes to the client: its handshake and the
    /// nick authentication once each, outside the session's budget; private and public lines within it.
    fn passes_from_directory(&mut self, kind: u64) -> Pass {
        match kind {
            DN_HANDSHAKE if !self.directory_shook => {
                self.directory_shook = true;
                Pass::Control
            }
            NICK_AUTH_CHALLENGE if !self.challenged => {
                self.challenged = true;
                Pass::Control
            }
            NICK_AUTH_RESULT if self.challenged && !self.verdict => {
                self.verdict = true;
                Pass::Control
            }
            PRIVMSG | PUBMSG => Pass::Line,
            _ => Pass::Drop,
        }
    }
}
