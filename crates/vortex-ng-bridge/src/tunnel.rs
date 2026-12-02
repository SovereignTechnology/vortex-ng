//! The client's end: a [`Tunnel`] for the onion channel that reaches a directory through a bridge.
//!
//! Each [`Tunnel::open`] is one session: a fresh tunnel key and session id, its own path to the bridge's
//! relays, `open` with the nick proof and the work the bridge announced, then `opened`. From there a task
//! carries the onion channel's lines both ways until either end closes; the onion channel reads the end of the
//! session as a dropped connection and opens a new one.

use std::collections::{HashSet, VecDeque};
use std::pin::Pin;
use std::time::{Duration, Instant};

use futures::{Stream, StreamExt};
use nostr::nips::nip13::SingleThreadPow;
use nostr::prelude::{EventId, Filter, Keys, Kind};
use nostr_sdk::prelude::{Client, ClientNotification};
use tokio::io::{AsyncWriteExt, BufReader, DuplexStream};
use tokio::sync::mpsc;
use vortex_ng_channel::socks::{BoxedStream, NickPath, Outbound};
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_nostr::client::{relay_client, unix_now};
use vortex_ng_onion::{Directory, Tunnel, TunnelFuture};

use crate::admit::{OpenTerms, prove};
use crate::announce::Announcement;
use crate::frame::{Admission, Body, Close, Frame, pieces};
use crate::link::{
    Joiner, Reorder, frame_rumor, open_frame, random_hex, read_wire_line, wrap_frame,
    write_wire_line,
};
use crate::{GAP_WAIT, KEEPALIVE, MAX_SESSION};
use vortex_ng_onion::wire;

/// The stream between the onion channel and the session task, bytes buffered each way.
const DUPLEX: usize = 256 * 1024;
/// Event ids remembered to drop copies of a wrap from several relays, before the set is reset.
const SEEN_CAP: usize = 10_000;
/// How long a line may take to go into the onion channel before the session ends: a channel that stops reading
/// must not hold the session past its limits.
const WRITE_WAIT: Duration = Duration::from_secs(30);

/// How a client reaches one bridge.
#[derive(Clone, Debug)]
pub struct BridgeTunnel {
    bridge: nostr::key::PublicKey,
    relays: Vec<String>,
    admission: Admission,
    max_pow: u8,
    outbound: Outbound,
    step: Duration,
}

impl BridgeTunnel {
    /// Through the bridge that made `announcement`, on its relays, at the price it announced, reached by
    /// `outbound` (each session on a path of its own). The bridge may ask for up to `max_pow` bits of work per
    /// session; each answer may take up to `step`.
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
            outbound,
            step,
        }
    }

    async fn session(
        &self,
        directory: &Directory,
        identity: &NickIdentity,
        network: &str,
    ) -> Result<BoxedStream, String> {
        let location = format!("{}:{}", directory.host, directory.port);
        let tunnel = Keys::generate();
        let path = self.outbound.path().await.map_err(|e| e.to_string())?;
        // AUTH with the tunnel key, which the subscription names anyway.
        let client = relay_client(&path, Some(&tunnel));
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
        let mut link = Link {
            out: Out {
                client,
                tunnel: tunnel.clone(),
                bridge: self.bridge,
                session: random_hex(16),
                n: 0,
            },
            inbox: Inbox {
                notifications,
                tunnel,
                bridge: self.bridge,
                session: String::new(),
                reorder: Reorder::new(0),
                seen: HashSet::new(),
                ready: VecDeque::new(),
            },
            _path: path,
        };
        link.inbox.session = link.out.session.clone();
        let result = self
            .handshake(&mut link, &location, identity, network)
            .await;
        match result {
            Ok(()) => {
                let (ours, theirs) = tokio::io::duplex(DUPLEX);
                tokio::spawn(link.carry(theirs));
                Ok(Box::new(ours))
            }
            Err(e) => {
                link.out.client.shutdown().await;
                Err(e)
            }
        }
    }

    async fn handshake(
        &self,
        link: &mut Link,
        location: &str,
        identity: &NickIdentity,
        network: &str,
    ) -> Result<(), String> {
        let (bits, paid) = match self.admission {
            Admission::Pow(bits) if bits <= self.max_pow => (bits, "pow"),
            Admission::Pow(bits) => {
                return Err(format!(
                    "the bridge asks for {bits} bits of work, more than the {} allowed",
                    self.max_pow
                ));
            }
            Admission::Token => {
                return Err("the bridge asks for a token, which is not offered".into());
            }
            Admission::None => (0, "none"),
        };
        let dated = unix_now();
        let tunnel = link.out.tunnel.public_key();
        let terms = OpenTerms {
            tunnel: &tunnel,
            session: &link.out.session,
            dated,
            bridge: &self.bridge,
            directory: location,
            network,
        };
        let (pubkey, proof) = prove(identity, &terms);
        let open = Body::Open {
            relays: self.relays.clone(),
            directory: location.to_string(),
            network: network.to_string(),
            nick: identity.nick().to_string(),
            pubkey,
            proof,
            admission: paid.to_string(),
        };
        link.out.send_dated(open, bits, dated).await?;
        match link.inbox.expect(self.step).await?.body {
            Body::Opened => Ok(()),
            Body::Close(close) => Err(format!("the bridge closed the session: {}", close.code())),
            _ => Err("the bridge did not open the session".into()),
        }
    }
}

impl Tunnel for BridgeTunnel {
    fn open<'a>(
        &'a self,
        directory: &'a Directory,
        identity: &'a NickIdentity,
        network: &'a str,
    ) -> TunnelFuture<'a> {
        Box::pin(self.session(directory, identity, network))
    }
}

/// The sending half of a session.
struct Out {
    client: Client,
    tunnel: Keys,
    bridge: nostr::key::PublicKey,
    session: String,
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
        self.n += 1;
        let mut rumor = frame_rumor(&self.tunnel, &self.bridge, &frame, now);
        if let Some(bits) = std::num::NonZeroU8::new(bits) {
            rumor = match rumor.mine_async(&SingleThreadPow, bits).await {
                Ok(mined) => mined,
                Err(never) => match never {},
            };
        }
        let wrap = wrap_frame(&self.tunnel, &self.bridge, &rumor, now)?;
        let out = self
            .client
            .send_event(&wrap)
            .await
            .map_err(|e| e.to_string())?;
        if out.success.is_empty() {
            return Err("no relay took the frame".into());
        }
        Ok(())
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

/// An open session.
struct Link {
    out: Out,
    inbox: Inbox,
    _path: NickPath,
}

impl Link {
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
