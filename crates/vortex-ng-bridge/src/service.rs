//! The bridge: reads frames addressed to its key, opens sessions, and holds one directory connection per
//! session, passing through only what the draft allows.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures::{Stream, StreamExt};
use nostr::prelude::{Event, EventId, Filter, Keys, Kind, Timestamp};
use nostr_sdk::prelude::{Client, ClientNotification};
use serde_json::Value;
use tokio::io::BufReader;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use vortex_ng_channel::socks::{NickPath, Outbound};
use vortex_ng_nostr::client::{relay_client, unix_now};
use vortex_ng_onion::Directory;
use vortex_ng_onion::wire::{
    DN_HANDSHAKE, HANDSHAKE, NICK_AUTH_CHALLENGE, NICK_AUTH_PROOF, NICK_AUTH_RESULT,
    NOT_SERVING_ONION, PING, PONG, PRIVMSG, PUBMSG, read_client_hello, read_public_line,
};

use crate::Limits;
use crate::admit::{check_proof, work};
use crate::announce::{AnnouncedDirectory, Announcement, MAX_ANNOUNCE_RELAYS, announcement_event};
use crate::frame::{Admission, Body, Close, Frame, pieces};
use crate::link::{
    Bucket, Joiner, Received, Reorder, frame_rumor, open_frame, random_hex, read_wire_line,
    wrap_frame, write_wire_line,
};

/// Frames waiting for one session's task (at most 20,000 bytes each).
const SESSION_INBOX: usize = 64;
/// Event ids remembered to drop copies of a wrap from several relays, before the set is reset.
const SEEN_CAP: usize = 100_000;
/// How far a `hello`'s rumor may be dated from the bridge's clock, seconds: older ones are replays.
const HELLO_SKEW: u64 = 300;

/// How long the bridge waits for things.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    /// For its relays, and for a directory connection.
    pub connect: Duration,
    /// For `open` after its `challenge`.
    pub pending: Duration,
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
            connect: Duration::from_secs(60),
            pending: Duration::from_secs(60),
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
    /// What it enforces.
    pub limits: Limits,
    /// How it reaches its relays.
    pub relay_outbound: Outbound,
    /// How it reaches directories (a Tor daemon), one path per session.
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
        let path = config
            .relay_outbound
            .path()
            .await
            .map_err(|e| e.to_string())?;
        let client = relay_client(&path, Some(&config.keys));
        let notifications = client.notifications();
        for relay in &config.relays {
            client
                .add_relay(relay.as_str())
                .await
                .map_err(|e| e.to_string())?;
        }
        client.connect().and_wait(config.timeouts.connect).await;
        let started = unix_now();
        client
            .subscribe(vec![
                Filter::new()
                    .kind(Kind::GiftWrap)
                    .pubkey(config.keys.public_key())
                    .since(Timestamp::from_secs(started.saturating_sub(HELLO_SKEW))),
            ])
            .await
            .map_err(|e| e.to_string())?;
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
        let (ended_tx, ended) = mpsc::channel(64);
        let hub = Hub {
            config,
            directories,
            client,
            _path: path,
            notifications,
            sessions: HashMap::new(),
            nicks: HashSet::new(),
            per_directory: HashMap::new(),
            seen: HashSet::new(),
            live: Arc::clone(&live),
            ended_tx,
            announcement: announcement.clone(),
            announced_at: Instant::now(),
        };
        let task = tokio::spawn(hub.run(ended));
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

enum Entry {
    /// `challenge` sent, waiting for `open`.
    Pending {
        nonce: String,
        directory: usize,
        relays: Vec<String>,
        since: Instant,
    },
    /// Opened: frames go to its task.
    Live {
        frames: mpsc::Sender<Frame>,
        nick: String,
        directory: usize,
    },
}

/// The bridge's main task: one relay connection, every session's state.
struct Hub {
    config: BridgeConfig,
    directories: Vec<Directory>,
    client: Client,
    _path: NickPath,
    notifications: Pin<Box<dyn Stream<Item = ClientNotification> + Send>>,
    sessions: HashMap<SessionKey, Entry>,
    /// (directory, nick) with an open session.
    nicks: HashSet<(usize, String)>,
    /// Sessions per directory.
    per_directory: HashMap<usize, usize>,
    seen: HashSet<EventId>,
    live: Arc<AtomicUsize>,
    ended_tx: mpsc::Sender<SessionKey>,
    announcement: Announcement,
    announced_at: Instant,
}

/// Send `body` as frame `n` of `session` from the bridge to `to` on `relays`.
async fn send_frame(
    client: &Client,
    keys: &Keys,
    to: &nostr::key::PublicKey,
    relays: &[String],
    session: &str,
    n: u64,
    body: Body,
) -> Result<(), String> {
    let now = unix_now();
    let frame = Frame::new(session, n, body);
    let rumor = frame_rumor(keys, to, &frame, now);
    let wrap = wrap_frame(keys, to, &rumor, now)?;
    let out = client
        .send_event(&wrap)
        .to(relays.iter().map(String::as_str))
        .await
        .map_err(|e| e.to_string())?;
    if out.success.is_empty() {
        return Err("no relay took the frame".into());
    }
    Ok(())
}

impl Hub {
    async fn run(mut self, mut ended: mpsc::Receiver<SessionKey>) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                notification = self.notifications.next() => match notification {
                    None | Some(ClientNotification::Shutdown) => break,
                    Some(ClientNotification::Event { event, .. }) => self.take(&event),
                    Some(_) => {}
                },
                key = ended.recv() => {
                    if let Some(key) = key {
                        self.end(&key);
                    }
                }
                _ = tick.tick() => self.upkeep().await,
            }
        }
    }

    /// Answer `body` as frame `n` without waiting for the relays.
    fn reply(
        &self,
        to: nostr::key::PublicKey,
        relays: Vec<String>,
        session: String,
        n: u64,
        body: Body,
    ) {
        let (client, keys) = (self.client.clone(), self.config.keys.clone());
        tokio::spawn(async move {
            let _ = send_frame(&client, &keys, &to, &relays, &session, n, body).await;
        });
    }

    fn take(&mut self, event: &Event) {
        if event.kind != Kind::GiftWrap {
            return;
        }
        if self.seen.len() >= SEEN_CAP {
            self.seen.clear();
        }
        if !self.seen.insert(event.id) {
            return;
        }
        let Ok(received) = open_frame(&self.config.keys, event) else {
            return;
        };
        let key = (received.sender, received.frame.session.clone());
        match self.sessions.get(&key) {
            None => self.hello(key, &received),
            Some(Entry::Pending { .. }) => self.open(key, &received),
            Some(Entry::Live { frames, .. }) => {
                // A full queue drops the frame: the session then closes with `gap`.
                let _ = frames.try_send(received.frame);
            }
        }
    }

    /// A new session's `hello`.
    fn hello(&mut self, key: SessionKey, received: &Received) {
        let Body::Hello {
            relays,
            directory,
            network,
        } = &received.frame.body
        else {
            return;
        };
        let now = unix_now();
        let dated = received.rumor.created_at.as_secs();
        if received.frame.n != 0 || dated + HELLO_SKEW < now || dated > now + HELLO_SKEW {
            return;
        }
        // Answers go only to the bridge's own relays: it never connects where a client points it.
        if !relays.iter().all(|r| self.config.relays.contains(r)) {
            return;
        }
        let mut set = relays.clone();
        set.sort();
        set.dedup();
        let index = self
            .config
            .directories
            .iter()
            .position(|d| &d.location == directory);
        let limits = &self.config.limits;
        let pending = self
            .sessions
            .values()
            .filter(|e| matches!(e, Entry::Pending { .. }))
            .count();
        let refused = index.is_none()
            || *network != self.config.network
            || self.sessions.len() >= limits.sessions
            || pending >= limits.pending
            || index.is_some_and(|i| {
                self.per_directory.get(&i).copied().unwrap_or(0) >= limits.per_directory
            });
        match index {
            Some(index) if !refused => {
                let nonce = random_hex(32);
                *self.per_directory.entry(index).or_default() += 1;
                self.sessions.insert(
                    key.clone(),
                    Entry::Pending {
                        nonce: nonce.clone(),
                        directory: index,
                        relays: set.clone(),
                        since: Instant::now(),
                    },
                );
                let admission = self.config.admission;
                self.reply(key.0, set, key.1, 0, Body::Challenge { nonce, admission });
            }
            _ => self.reply(key.0, set, key.1, 0, Body::Close(Close::Refused)),
        }
    }

    /// A pending session's `open`.
    fn open(&mut self, key: SessionKey, received: &Received) {
        let Body::Open {
            nick,
            pubkey,
            proof,
            admission,
        } = &received.frame.body
        else {
            return;
        };
        if received.frame.n != 1 {
            return;
        }
        let Some(Entry::Pending {
            nonce,
            directory,
            relays,
            ..
        }) = self.sessions.get(&key)
        else {
            return;
        };
        let (directory, relays) = (*directory, relays.clone());
        let location = self.config.directories[directory].location.clone();
        let paid = match self.config.admission {
            Admission::Pow(bits) => admission == "pow" && work(&received.rumor) >= bits,
            Admission::None => true,
            // No token is accepted yet.
            Admission::Token => false,
        };
        let close = if !paid {
            Some(Close::Admission)
        } else if !check_proof(
            nonce,
            &self.config.keys.public_key(),
            &location,
            &self.config.network,
            nick,
            pubkey,
            proof,
        ) {
            Some(Close::Invalid)
        } else if self.nicks.contains(&(directory, nick.clone())) {
            Some(Close::Refused)
        } else {
            None
        };
        if let Some(close) = close {
            self.end(&key);
            self.reply(key.0, relays, key.1, 1, Body::Close(close));
            return;
        }
        let (frames_tx, frames) = mpsc::channel(SESSION_INBOX);
        self.nicks.insert((directory, nick.clone()));
        self.sessions.insert(
            key.clone(),
            Entry::Live {
                frames: frames_tx,
                nick: nick.clone(),
                directory,
            },
        );
        self.live.fetch_add(1, Ordering::SeqCst);
        let session = Session {
            client: self.client.clone(),
            keys: self.config.keys.clone(),
            to: key.0,
            id: key.1.clone(),
            relays,
            nick: nick.clone(),
            network: self.config.network.clone(),
            directory: self.directories[directory].clone(),
            connector: self.config.directory_outbound.clone(),
            limits: self.config.limits,
            timeouts: self.config.timeouts,
            n: 1,
            handshaken: false,
            challenged: false,
            proved: false,
        };
        let ended = self.ended_tx.clone();
        tokio::spawn(async move {
            session.run(frames).await;
            let _ = ended.send(key).await;
        });
    }

    /// Forget a session and give back its places.
    fn end(&mut self, key: &SessionKey) {
        let Some(entry) = self.sessions.remove(key) else {
            return;
        };
        let directory = match entry {
            Entry::Pending { directory, .. } => directory,
            Entry::Live {
                nick, directory, ..
            } => {
                self.nicks.remove(&(directory, nick));
                self.live.fetch_sub(1, Ordering::SeqCst);
                directory
            }
        };
        if let Some(count) = self.per_directory.get_mut(&directory) {
            *count = count.saturating_sub(1);
        }
    }

    /// Drop pending sessions whose `open` did not come, and publish the announcement again when due.
    async fn upkeep(&mut self) {
        let wait = self.config.timeouts.pending;
        let stale: Vec<SessionKey> = self
            .sessions
            .iter()
            .filter(|(_, e)| matches!(e, Entry::Pending { since, .. } if since.elapsed() > wait))
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            self.end(&key);
        }
        if self.announced_at.elapsed() >= self.config.timeouts.announce / 2 {
            self.announced_at = Instant::now();
            let now = unix_now();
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
    /// The next frame number to the client.
    n: u64,
    handshaken: bool,
    challenged: bool,
    proved: bool,
}

/// What to do with a line from the client.
enum Verdict {
    Forward,
    Drop,
    Close(Close),
}

impl Session {
    async fn send(&mut self, body: Body) -> Result<(), String> {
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

    async fn run(mut self, mut frames: mpsc::Receiver<Frame>) {
        if let Some(close) = self.serve(&mut frames).await {
            let _ = self.send(Body::Close(close)).await;
        }
    }

    /// Serve until the session ends; the `close` to send, if the client should be told.
    async fn serve(&mut self, frames: &mut mpsc::Receiver<Frame>) -> Option<Close> {
        // Each session on a path of its own, so the directory cannot link the bridge's sessions by circuit.
        let connector = self.connector.connector();
        let connected = tokio::time::timeout(
            self.timeouts.connect,
            connector.connect(&self.directory.host, self.directory.port),
        )
        .await;
        let Ok(Ok(stream)) = connected else {
            return Some(Close::Directory);
        };
        if self.send(Body::Opened).await.is_err() {
            return None;
        }
        let (read, mut write) = tokio::io::split(stream);
        // The directory's lines, read by a task of their own (reading a line is not cancel-safe).
        let (lines_tx, mut lines) = mpsc::channel::<Result<(u64, String), String>>(64);
        let reader = tokio::spawn(async move {
            let mut read = BufReader::new(read);
            loop {
                let line = read_wire_line(&mut read).await;
                let end = line.is_err();
                if lines_tx.send(line).await.is_err() || end {
                    break;
                }
            }
        });
        let mut reorder = Reorder::new(2);
        let mut joiner = Joiner::default();
        let mut line_bucket = Bucket::new(self.limits.lines_per_min);
        let mut byte_bucket = Bucket::new(self.limits.bytes_per_min);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let started = Instant::now();
        let mut heard = Instant::now();
        let close = 'session: loop {
            tokio::select! {
                frame = frames.recv() => {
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
                                match self.judge_client_line(kind, &line) {
                                    Verdict::Forward => {
                                        if write_wire_line(&mut write, kind, &line).await.is_err() {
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
                        if write_wire_line(&mut write, PONG, "").await.is_err() {
                            break Some(Close::Directory);
                        }
                    }
                    Some(Ok((kind, line))) => {
                        // A line too long for the onion channel is dropped.
                        if self.passes_from_directory(kind) && line.len() <= vortex_ng_onion::wire::MAX_SEND_LINE {
                            for body in pieces(kind, &line) {
                                if self.send(body).await.is_err() {
                                    break 'session None;
                                }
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
                }
            }
        };
        reader.abort();
        close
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

    /// A client handshake for this session's nick on this network, serving no onion.
    fn client_handshake(&self, line: &str) -> bool {
        if read_client_hello(line, &self.network).ok().as_deref() != Some(self.nick.as_str()) {
            return false;
        }
        serde_json::from_str::<Value>(line)
            .ok()
            .and_then(|v| {
                v.get("location-string")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .is_some_and(|location| location == NOT_SERVING_ONION)
    }

    /// Whether a line of type `kind` from the directory goes to the client.
    fn passes_from_directory(&mut self, kind: u64) -> bool {
        match kind {
            NICK_AUTH_CHALLENGE => {
                self.challenged = true;
                true
            }
            PRIVMSG | PUBMSG | DN_HANDSHAKE | NICK_AUTH_RESULT => true,
            _ => false,
        }
    }
}
