//! The tunnel and the bridge against a relay and a directory node in memory.

// Tests: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use futures::StreamExt;
use nostr::prelude::{Event, EventId, Filter, Keys, Kind, Tag, UnsignedEvent};
use nostr_sdk::prelude::{
    Client, ClientNotification, LocalRelay, LocalRelayBuilder, MachineReadablePrefix, WritePolicy,
    WritePolicyResult,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use vortex_ng_channel::socks::Outbound;
use vortex_ng_channel::{Channel, Incoming, Next};
use vortex_ng_core::command::Command;
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_nostr::client::unix_now;
use vortex_ng_nostr::testing::{AuthSocks, local_relay, mock_relay};
use vortex_ng_onion::testing::TestDirectory;
use vortex_ng_onion::wire::{self, HANDSHAKE, PRIVMSG, PUBMSG};
use vortex_ng_onion::{OnionChannel, OnionConfig, PeerPolicy, Serve, Tunnel};

use crate::Limits;
use crate::admit::{OpenTerms, check_proof, mine, prove, work};
use crate::announce::{AnnouncedDirectory, BridgeAddress, announcement_event, read_announcement};
use crate::frame::{Admission, Body, Close, Frame, MAX_PIECE_COST, pieces};
use crate::link::{
    Joiner, Reorder, Unsent, frame_rumor, offer, open_frame, random_hex, wrap_frame,
};
use crate::service::{Bridge, BridgeConfig, HeldBack, Timeouts, attempt};
use crate::token;
use crate::tunnel::{BridgeTunnel, Bridges, Conflict, find_announcement};

const WAIT: Duration = Duration::from_secs(10);
const NETWORK: &str = "regtest";

fn location(directory: &TestDirectory) -> String {
    let d = directory.directory();
    format!("{}:{}", d.host, d.port)
}

async fn bridge(
    relay: &str,
    directory: &TestDirectory,
    admission: Admission,
    timeouts: Timeouts,
) -> Bridge {
    bridge_with(relay, directory, admission, timeouts, Limits::default()).await
}

async fn bridge_with(
    relay: &str,
    directory: &TestDirectory,
    admission: Admission,
    timeouts: Timeouts,
    limits: Limits,
) -> Bridge {
    bridge_for(relay, &[directory], admission, timeouts, limits).await
}

async fn bridge_for(
    relay: &str,
    directories: &[&TestDirectory],
    admission: Admission,
    timeouts: Timeouts,
    limits: Limits,
) -> Bridge {
    Bridge::start(BridgeConfig {
        keys: Keys::generate(),
        network: NETWORK.into(),
        relays: vec![relay.to_string()],
        directories: directories
            .iter()
            .map(|directory| AnnouncedDirectory {
                location: location(directory),
                id: directory.directory().id,
            })
            .collect(),
        admission,
        tokens: None,
        limits,
        relay_outbound: Outbound::Direct,
        directory_outbound: Outbound::Direct,
        timeouts,
    })
    .await
    .unwrap()
}

fn onion_config(directory: &TestDirectory, tunnel: Option<BridgeTunnel>) -> OnionConfig {
    OnionConfig {
        directories: vec![directory.directory()],
        network: NETWORK.into(),
        timeout: Duration::from_secs(30),
        peers: PeerPolicy::Relay,
        serve: Serve::None,
        tunnel: tunnel.map(|t| Arc::new(t) as Arc<dyn vortex_ng_onion::Tunnel>),
    }
}

/// Wait until `check` holds.
async fn until(what: &str, check: impl Fn() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{what}");
}

#[test]
fn every_frame_reads_back_as_written() {
    let session = random_hex(16);
    let bodies = [
        Body::Open {
            relays: vec!["wss://relay.example".into()],
            directory: "abc.onion:5222".into(),
            network: "signet".into(),
            nick: "J5abcdefghijklmn".into(),
            pubkey: "02".repeat(33),
            proof: "c2lnbmF0dXJl".into(),
            admission: "pow".into(),
        },
        Body::Opened,
        Body::Wire {
            kind: PRIVMSG,
            line: "a \"quoted\" line\n".into(),
            more: true,
        },
        Body::Keepalive,
        Body::Close(Close::Directory),
    ];
    for (n, body) in bodies.into_iter().enumerate() {
        let frame = Frame::new(&session, n as u64, body);
        assert_eq!(Frame::decode(&frame.encode()), Ok(frame));
    }
}

#[test]
fn malformed_frames_are_invalid() {
    let s = random_hex(16);
    for raw in [
        "not json".to_string(),
        format!(r#"{{"frame":"opened","s":"{s}"}}"#),
        format!(r#"{{"frame":"opened","s":"{}","n":0}}"#, &s[..30]),
        format!(r#"{{"frame":"teleport","s":"{s}","n":0}}"#),
        format!(r#"{{"frame":"close","s":"{s}","n":0,"code":"bored"}}"#),
        format!(r#"{{"frame":"wire","s":"{s}","n":0,"type":"685","line":"x"}}"#),
        format!(r#"{{"frame":"wire","s":"{s}","n":0,"type":685,"line":"x","more":1}}"#),
        format!(
            r#"{{"frame":"open","s":"{s}","n":0,"relays":["wss://a","wss://b","wss://c","wss://d","wss://e","wss://f"],"directory":"x:1","network":"regtest","nick":"J5a","pubkey":"{key}","proof":"p","admission":"pow"}}"#,
            key = "02".repeat(33)
        ),
        format!(
            r#"{{"frame":"open","s":"{s}","n":0,"relays":["https://a"],"directory":"x:1","network":"regtest","nick":"J5a","pubkey":"{key}","proof":"p","admission":"pow"}}"#,
            key = "02".repeat(33)
        ),
        format!(
            r#"{{"frame":"open","s":"{s}","n":0,"relays":["wss://a"],"directory":"x:1","network":"regtest","nick":"J5-a","pubkey":"{key}","proof":"p","admission":"pow"}}"#,
            key = "02".repeat(33)
        ),
        format!(r#"{{"frame":"hello","s":"{s}","n":0}}"#),
    ] {
        assert_eq!(Frame::decode(&raw), Err(Close::Invalid), "{raw}");
    }
    // Unknown fields are ignored.
    let raw = format!(r#"{{"frame":"opened","s":"{s}","n":3,"color":"blue"}}"#);
    assert_eq!(Frame::decode(&raw).unwrap().body, Body::Opened);
}

#[test]
fn a_long_line_is_split_into_frames_relays_take_and_joined_again() {
    // The worst case: every character escaped twice on its way into a rumor.
    let line = "\"".repeat(wire::MAX_SEND_LINE);
    let bodies = pieces(PRIVMSG, &line);
    assert!(bodies.len() > 1);
    let (from, to) = (Keys::generate(), Keys::generate());
    let mut joiner = Joiner::default();
    let mut joined = None;
    for (n, body) in bodies.into_iter().enumerate() {
        let Body::Wire { kind, line, more } = body.clone() else {
            panic!("a wire frame")
        };
        assert!(line.chars().map(|_| 4).sum::<usize>() <= MAX_PIECE_COST);
        let frame = Frame::new(&random_hex(16), n as u64, body);
        let rumor = frame_rumor(&from, &to.public_key(), &frame, unix_now());
        // Each wrap fits the relays' floor (wrap_frame refuses one that does not).
        let wrap = wrap_frame(&from, &to.public_key(), &rumor, unix_now()).unwrap();
        let received = open_frame(&to, &wrap).unwrap();
        assert_eq!(
            (received.sender, received.frame),
            (from.public_key(), frame)
        );
        if let Some(whole) = joiner.push(kind, &line, more).unwrap() {
            joined = Some(whole);
        }
    }
    assert_eq!(joined, Some((PRIVMSG, line)));
    // A piece of another type than the line it continues ends the session.
    let mut joiner = Joiner::default();
    assert_eq!(joiner.push(PRIVMSG, "a", true), Ok(None));
    assert_eq!(joiner.push(HANDSHAKE, "b", false), Err(Close::Invalid));
}

#[test]
fn frames_come_out_in_order_once_and_a_lasting_gap_shows() {
    let s = random_hex(16);
    let frame = |n| Frame::new(&s, n, Body::Keepalive);
    let mut reorder = Reorder::new(2);
    assert!(reorder.push(frame(3)).unwrap().is_empty());
    assert!(reorder.push(frame(3)).unwrap().is_empty());
    let ready: Vec<u64> = reorder
        .push(frame(2))
        .unwrap()
        .iter()
        .map(|f| f.n)
        .collect();
    assert_eq!(ready, [2, 3]);
    assert!(reorder.push(frame(1)).unwrap().is_empty());
    assert!(!reorder.stalled(Duration::ZERO));
    assert!(reorder.push(frame(5)).unwrap().is_empty());
    std::thread::sleep(Duration::from_millis(5));
    assert!(reorder.stalled(Duration::from_millis(1)));
    // Frames that keep coming in order do not hide one held back behind a gap.
    assert_eq!(reorder.push(frame(4)).unwrap().len(), 2);
    assert!(!reorder.stalled(Duration::ZERO));
    assert!(reorder.push(frame(8)).unwrap().is_empty());
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(reorder.push(frame(6)).unwrap().len(), 1);
    assert!(reorder.stalled(Duration::from_millis(1)));
    // Nothing is held further ahead than the frames that can be held.
    assert_eq!(reorder.push(frame(7 + 65)), Err(Close::Gap));
}

#[test]
fn the_nick_proof_binds_the_session_its_date_the_bridge_and_the_directory() {
    let identity = NickIdentity::generate();
    let (tunnel, bridge) = (Keys::generate().public_key(), Keys::generate().public_key());
    let (session, other_key) = (random_hex(16), Keys::generate().public_key());
    let terms = OpenTerms {
        tunnel: &tunnel,
        session: &session,
        dated: 1_800_000_000,
        bridge: &bridge,
        directory: "dir:5222",
        network: NETWORK,
    };
    let (pubkey, proof) = prove(&identity, &terms);
    let check = |terms: &OpenTerms<'_>, nick: &str| check_proof(terms, nick, &pubkey, &proof);
    assert!(check(&terms, identity.nick()));
    let other_session = random_hex(16);
    for changed in [
        OpenTerms {
            tunnel: &other_key,
            ..terms
        },
        OpenTerms {
            session: &other_session,
            ..terms
        },
        OpenTerms {
            dated: terms.dated + 1,
            ..terms
        },
        OpenTerms {
            bridge: &other_key,
            ..terms
        },
        OpenTerms {
            directory: "other:5222",
            ..terms
        },
        OpenTerms {
            network: "signet",
            ..terms
        },
    ] {
        assert!(!check(&changed, identity.nick()), "{changed:?}");
    }
    assert!(!check(&terms, NickIdentity::generate().nick()));
}

#[test]
fn mined_rumors_carry_the_work_and_announcements_read_back() {
    let keys = Keys::generate();
    let frame = Frame::new(&random_hex(16), 1, Body::Keepalive);
    let rumor = mine(
        frame_rumor(&keys, &keys.public_key(), &frame, unix_now()),
        10,
    );
    assert!(work(&rumor) >= 10);

    let now = unix_now();
    let announcement = crate::announce::Announcement {
        bridge: keys.public_key(),
        network: "signet".into(),
        directories: vec![AnnouncedDirectory {
            location: "abc.onion:5222".into(),
            id: Some("abc.onion:5222".into()),
        }],
        relays: vec!["wss://relay.example".into()],
        admission: Admission::Pow(20),
        limits: Limits::default(),
        expires: now + 3_600,
    };
    let event = announcement_event(&keys, &announcement, now).unwrap();
    let mut read = read_announcement(&event, "signet", now).unwrap();
    // Not announced.
    read.limits.public_per_min = announcement.limits.public_per_min;
    assert_eq!(read, announcement);
    assert!(read_announcement(&event, "mainnet", now).is_err());
    assert!(read_announcement(&event, "signet", now + 3_600).is_err());
}

#[tokio::test]
async fn a_bridged_nick_and_a_direct_one_talk_through_the_directory() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, Some("test-directory:5222")).await;
    let bridge = bridge(&url, &directory, Admission::Pow(8), Timeouts::default()).await;
    let tunnel = BridgeTunnel::new(bridge.announcement(), Outbound::Direct, 8, WAIT);
    let mut bridged = OnionChannel::connect(
        NickIdentity::generate(),
        onion_config(&directory, Some(tunnel)),
        &Outbound::Direct,
    )
    .await
    .unwrap();
    let mut direct = OnionChannel::connect(
        NickIdentity::generate(),
        onion_config(&directory, None),
        &Outbound::Direct,
    )
    .await
    .unwrap();
    until("both nicks on the directory", || {
        directory.nicks().len() == 2
    })
    .await;
    // The bridged nick answered the directory's nick authentication itself, through the tunnel.
    assert!(directory.verified().contains(&bridged.nick().to_string()));
    assert_eq!(bridge.sessions(), 1);
    bridged.listen(false, false).await.unwrap();
    direct.listen(false, true).await.unwrap();

    // A public request from the bridged nick reaches the direct one.
    bridged.ask_orderbook().await.unwrap();
    let Next::Message(Incoming::Public {
        nick,
        commands,
        route,
    }) = direct.receive(WAIT).await
    else {
        panic!("the request")
    };
    assert_eq!(
        (nick.as_str(), commands),
        (bridged.nick(), vec![Command::Orderbook])
    );
    // Private lines both ways, one long enough to cross in pieces.
    let long = "A".repeat(30_000);
    direct
        .send_private(
            &route,
            bridged.nick(),
            "sw0absoffer",
            "0 10000 100000 0 500",
        )
        .await
        .unwrap();
    direct
        .send_private(&route, bridged.nick(), "tx", &long)
        .await
        .unwrap();
    let mut got = Vec::new();
    while got.len() < 2 {
        let Next::Message(Incoming::Private { msg, route }) = bridged.receive(WAIT).await else {
            panic!("the answers")
        };
        assert_eq!(msg.from, direct.nick());
        got.push((msg.command.clone(), msg.body.len(), route));
    }
    assert_eq!(
        got.iter()
            .map(|(c, l, _)| (c.as_str(), *l))
            .collect::<Vec<_>>(),
        [("sw0absoffer", 20), ("tx", 30_000)]
    );
    bridged
        .send_private(&got[0].2, direct.nick(), "tx", &long)
        .await
        .unwrap();
    let Next::Message(Incoming::Private { msg, .. }) = direct.receive(WAIT).await else {
        panic!("the long line from the bridged nick")
    };
    assert_eq!(
        (msg.from.as_str(), msg.body.len()),
        (bridged.nick(), 30_000)
    );

    // The bridge answers the directory's pings itself.
    let pongs = directory.pongs();
    directory.ping_all();
    until("both pongs", || directory.pongs() >= pongs + 2).await;
    drop(bridged);
    until("the session closed", || bridge.sessions() == 0).await;
}

/// A client written by hand, to send what the tunnel never would.
struct Raw {
    client: Client,
    keys: Keys,
    bridge: nostr::key::PublicKey,
    relay: String,
    session: String,
    n: u64,
    notifications: std::pin::Pin<Box<dyn futures::Stream<Item = ClientNotification> + Send>>,
    seen: HashSet<EventId>,
    ready: VecDeque<Frame>,
    reorder: Reorder,
    /// The last rumor sent, to send it again in a new wrap.
    last: Option<UnsignedEvent>,
    /// What `open` says it pays with: `pow` unless a test sets a token.
    admission: String,
}

impl Raw {
    async fn connect(relay: &str, bridge: nostr::key::PublicKey) -> Raw {
        let keys = Keys::generate();
        let client = Client::default();
        let notifications = client.notifications();
        client.add_relay(relay).await.unwrap();
        client.connect().and_wait(WAIT).await;
        client
            .subscribe(vec![
                Filter::new().kind(Kind::GiftWrap).pubkey(keys.public_key()),
            ])
            .await
            .unwrap();
        Raw {
            client,
            keys,
            bridge,
            relay: relay.to_string(),
            session: random_hex(16),
            n: 0,
            notifications,
            seen: HashSet::new(),
            ready: VecDeque::new(),
            reorder: Reorder::new(0),
            last: None,
            admission: "pow".into(),
        }
    }

    /// Send `body` as the next frame, dated `dated`, with exactly `bits` of work or, with `below`, less.
    async fn send_dated(&mut self, body: Body, bits: u8, below: bool, dated: u64) {
        let frame = Frame::new(&self.session, self.n, body);
        self.n += 1;
        let mut rumor = frame_rumor(&self.keys, &self.bridge, &frame, dated);
        if below {
            // A tag the bridge ignores, changed until the id falls short.
            let mut i = 0u32;
            while work(&rumor) >= bits {
                i += 1;
                rumor = frame_rumor(&self.keys, &self.bridge, &frame, dated);
                rumor.tags.push(Tag::parse(["x", &i.to_string()]).unwrap());
            }
        } else {
            rumor = mine(rumor, bits);
        }
        self.last = Some(rumor);
        self.resend().await;
    }

    async fn send(&mut self, body: Body) {
        self.send_dated(body, 0, false, unix_now()).await;
    }

    /// The last rumor again, in a new gift wrap.
    async fn resend(&mut self) {
        let rumor = self.last.clone().unwrap();
        let wrap = wrap_frame(&self.keys, &self.bridge, &rumor, unix_now()).unwrap();
        self.client.send_event(&wrap).await.unwrap();
    }

    /// The bridge's next frame within `wait`, if any.
    async fn within(&mut self, wait: Duration) -> Option<Body> {
        tokio::time::timeout(wait, async {
            loop {
                if let Some(frame) = self.ready.pop_front() {
                    return frame.body;
                }
                let Some(ClientNotification::Event { event, .. }) = self.notifications.next().await
                else {
                    continue;
                };
                if !self.seen.insert(event.id) {
                    continue;
                }
                if let Ok(received) = open_frame(&self.keys, &event)
                    && received.sender == self.bridge
                    && received.frame.session == self.session
                {
                    self.ready
                        .extend(self.reorder.push(received.frame).unwrap());
                }
            }
        })
        .await
        .ok()
    }

    async fn next(&mut self) -> Body {
        self.within(WAIT).await.expect("a frame from the bridge")
    }

    /// No frame of this session from the bridge for a few seconds, whatever its number: seen before putting
    /// frames in order, which would drop a second frame 0.
    async fn silence(&mut self) -> bool {
        self.quiet(|_| true).await
    }

    /// No new answer to this session's `open` (a frame 0) for a few seconds. Later frames of a session the bridge
    /// opened before are let by.
    async fn unanswered(&mut self) -> bool {
        self.quiet(|frame| frame.n == 0).await
    }

    /// No new frame of this session from the bridge for a few seconds that `which` picks.
    async fn quiet(&mut self, which: impl Fn(&Frame) -> bool) -> bool {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let Some(ClientNotification::Event { event, .. }) = self.notifications.next().await
                else {
                    continue;
                };
                if !self.seen.insert(event.id) {
                    continue;
                }
                if let Ok(received) = open_frame(&self.keys, &event)
                    && received.sender == self.bridge
                    && received.frame.session == self.session
                    && which(&received.frame)
                {
                    return;
                }
            }
        })
        .await
        .is_err()
    }

    /// Send `open` for `identity`, as `as_nick`, dated `dated`, with `bits` of work (less, with `below`).
    async fn send_open(
        &mut self,
        directory: &str,
        identity: &NickIdentity,
        as_nick: &str,
        bits: u8,
        below: bool,
        dated: u64,
    ) {
        let tunnel = self.keys.public_key();
        let terms = OpenTerms {
            tunnel: &tunnel,
            session: &self.session,
            dated,
            bridge: &self.bridge,
            directory,
            network: NETWORK,
        };
        let (pubkey, proof) = prove(identity, &terms);
        let open = Body::Open {
            relays: vec![self.relay.clone()],
            directory: directory.into(),
            network: NETWORK.into(),
            nick: as_nick.into(),
            pubkey,
            proof,
            admission: self.admission.clone(),
        };
        self.send_dated(open, bits, below, dated).await;
    }

    /// `open` for `identity` with `bits` of work, now: what the bridge answered.
    async fn open(&mut self, directory: &str, identity: &NickIdentity, bits: u8) -> Body {
        self.send_open(
            directory,
            identity,
            identity.nick(),
            bits,
            false,
            unix_now(),
        )
        .await;
        self.next().await
    }

    async fn wire(&mut self, kind: u64, line: &str) {
        self.send(Body::Wire {
            kind,
            line: line.into(),
            more: false,
        })
        .await;
    }

    /// Open a session for `identity` on `directory` (which asks no nick authentication) and shake hands, until
    /// the directory has the nick connected.
    async fn start(&mut self, directory: &TestDirectory, identity: &NickIdentity) {
        assert_eq!(
            self.open(&location(directory), identity, 0).await,
            Body::Opened
        );
        self.wire(
            HANDSHAKE,
            &wire::client_handshake(identity.nick(), NETWORK, &["ping"], None),
        )
        .await;
        let Body::Wire { kind, .. } = self.next().await else {
            panic!("the directory's handshake")
        };
        assert_eq!(kind, wire::DN_HANDSHAKE);
        until("the directory has the nick", || {
            directory.nicks().iter().any(|n| n == identity.nick())
        })
        .await;
    }

    /// The lines the bridge passes until it has been quiet for a few seconds.
    async fn lines(&mut self) -> Vec<(u64, String)> {
        let mut lines = Vec::new();
        while let Some(body) = self.within(Duration::from_secs(3)).await {
            match body {
                Body::Wire { kind, line, .. } => lines.push((kind, line)),
                other => panic!("a line, not {other:?}"),
            }
        }
        lines
    }
}

#[tokio::test]
async fn the_bridge_refuses_what_the_draft_forbids() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let bridge = bridge(&url, &directory, Admission::Pow(12), Timeouts::default()).await;
    let key = bridge.announcement().bridge;
    let here = location(&directory);
    let identity = NickIdentity::generate();

    // A directory it did not announce, paid for: refused. The same `open` again, in a new wrap, is not
    // answered at all.
    let mut raw = Raw::connect(&url, key).await;
    assert_eq!(
        raw.open("elsewhere.onion:5222", &identity, 12).await,
        Body::Close(Close::Refused)
    );
    raw.resend().await;
    assert!(raw.silence().await, "a replayed open was answered");

    // Too little work, or a date outside the window: no answer, nothing kept.
    let mut raw = Raw::connect(&url, key).await;
    raw.send_open(&here, &identity, identity.nick(), 12, true, unix_now())
        .await;
    assert!(raw.silence().await, "an unpaid open was answered");
    let mut raw = Raw::connect(&url, key).await;
    raw.send_open(
        &here,
        &identity,
        identity.nick(),
        12,
        false,
        unix_now() - 400,
    )
    .await;
    assert!(raw.silence().await, "a stale open was answered");
    assert_eq!(bridge.sessions(), 0);

    // A proof for another nick than the one named.
    let mut raw = Raw::connect(&url, key).await;
    let other = NickIdentity::generate();
    raw.send_open(&here, &identity, other.nick(), 12, false, unix_now())
        .await;
    assert_eq!(raw.next().await, Body::Close(Close::Invalid));

    // A session opens; a second one for the same nick does not.
    let mut first = Raw::connect(&url, key).await;
    assert_eq!(first.open(&here, &identity, 12).await, Body::Opened);
    let mut second = Raw::connect(&url, key).await;
    assert_eq!(
        second.open(&here, &identity, 12).await,
        Body::Close(Close::Refused)
    );

    // The handshake must be the client's, for its nick, serving no onion.
    let serving =
        wire::client_handshake(identity.nick(), NETWORK, &["ping"], Some("abc.onion:5222"));
    first.wire(HANDSHAKE, &serving).await;
    assert_eq!(first.next().await, Body::Close(Close::Invalid));
    until("the refused session closed", || bridge.sessions() == 0).await;

    // ... with no field a handshake does not have.
    let mut raw = Raw::connect(&url, key).await;
    assert_eq!(raw.open(&here, &identity, 12).await, Body::Opened);
    let mut extra: serde_json::Value = serde_json::from_str(&wire::client_handshake(
        identity.nick(),
        NETWORK,
        &["ping"],
        None,
    ))
    .unwrap();
    extra["onion-location"] = "abc.onion:5222".into();
    raw.wire(HANDSHAKE, &extra.to_string()).await;
    assert_eq!(raw.next().await, Body::Close(Close::Invalid));
    until("the session closed", || bridge.sessions() == 0).await;

    // A line in another nick's name never reaches the directory; one in the session's own does.
    let mut raw = Raw::connect(&url, key).await;
    assert_eq!(raw.open(&here, &identity, 12).await, Body::Opened);
    raw.wire(
        HANDSHAKE,
        &wire::client_handshake(identity.nick(), NETWORK, &["ping"], None),
    )
    .await;
    let Body::Wire { kind, .. } = raw.next().await else {
        panic!("the directory's handshake")
    };
    assert_eq!(kind, wire::DN_HANDSHAKE);
    let forged = format!("{}!{}!orderbook", other.nick(), identity.nick());
    let forged_public = format!("{}!PUBLIC!orderbook", other.nick());
    let own = format!("{}!{}!orderbook", identity.nick(), other.nick());
    raw.wire(PRIVMSG, &forged).await;
    raw.wire(wire::PUBMSG, &forged_public).await;
    raw.wire(PRIVMSG, &own).await;
    until("the session's own line", || {
        directory.received().iter().any(|(_, _, line)| *line == own)
    })
    .await;
    assert!(
        !directory
            .received()
            .iter()
            .any(|(_, _, line)| *line == forged || *line == forged_public)
    );
}

#[tokio::test]
async fn nick_authentication_fits_the_smallest_budget() {
    // One line a minute: the directory's handshake and the nick authentication still pass.
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, Some("test-directory:5222")).await;
    let limits = Limits {
        lines_per_min: 1,
        ..Limits::default()
    };
    let bridge = bridge_with(
        &url,
        &directory,
        Admission::None,
        Timeouts::default(),
        limits,
    )
    .await;
    let tunnel = BridgeTunnel::new(bridge.announcement(), Outbound::Direct, 0, WAIT);
    let bridged = OnionChannel::connect(
        NickIdentity::generate(),
        onion_config(&directory, Some(tunnel)),
        &Outbound::Direct,
    )
    .await
    .unwrap();
    until("the bridged nick verified", || {
        directory.verified().contains(&bridged.nick().to_string())
    })
    .await;
}

#[test]
fn a_budget_can_be_checked_without_spending_it() {
    let mut bucket = crate::link::Bucket::new(60);
    assert!(bucket.can_take(120.0, 0.0));
    assert!(bucket.can_take(120.0, 0.0), "checking spent nothing");
    assert!(!bucket.can_take(61.0, 0.5), "half is kept");
    assert!(bucket.take_keeping(60.0, 0.5));
    assert!(!bucket.take(61.0));
}

#[tokio::test]
async fn a_silent_client_is_closed() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let timeouts = Timeouts {
        idle: Duration::from_secs(2),
        ..Timeouts::default()
    };
    let bridge = bridge(&url, &directory, Admission::None, timeouts).await;
    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    assert_eq!(
        raw.open(&location(&directory), &NickIdentity::generate(), 0)
            .await,
        Body::Opened
    );
    assert_eq!(bridge.sessions(), 1);
    assert_eq!(raw.next().await, Body::Close(Close::Idle));
    until("the idle session closed", || bridge.sessions() == 0).await;
}

#[tokio::test]
async fn a_client_that_never_shakes_hands_is_closed() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let timeouts = Timeouts {
        handshake: Duration::from_secs(2),
        ..Timeouts::default()
    };
    let bridge = bridge(&url, &directory, Admission::None, timeouts).await;
    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    assert_eq!(
        raw.open(&location(&directory), &NickIdentity::generate(), 0)
            .await,
        Body::Opened
    );
    // Alive, but never a handshake: the directory connection is not held for it.
    raw.send(Body::Keepalive).await;
    assert_eq!(raw.next().await, Body::Close(Close::Invalid));
    until("the session closed", || bridge.sessions() == 0).await;
}

// Each limit the draft sets, tripped. Those not here are tripped above: one session per nick per directory,
// the work and the date an `open` must carry, `idle`, and the handshake's deadline.

/// A nick that is no session's, as the other end of a line.
const SOMEONE: &str = "J5someoneelseOOO";

#[tokio::test]
async fn sessions_past_the_total_or_a_directorys_share_are_refused() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let a = TestDirectory::start(NETWORK, None).await;
    let b = TestDirectory::start(NETWORK, None).await;
    async fn open(raw: &mut Raw, directory: &TestDirectory) -> Body {
        raw.open(&location(directory), &NickIdentity::generate(), 0)
            .await
    }

    // One session in all: a second is refused, on the other directory too, until the first closes.
    let limits = Limits {
        sessions: 1,
        ..Limits::default()
    };
    let bridge = bridge_for(
        &url,
        &[&a, &b],
        Admission::None,
        Timeouts::default(),
        limits,
    )
    .await;
    let key = bridge.announcement().bridge;
    let mut first = Raw::connect(&url, key).await;
    assert_eq!(open(&mut first, &a).await, Body::Opened);
    let mut second = Raw::connect(&url, key).await;
    assert_eq!(open(&mut second, &b).await, Body::Close(Close::Refused));
    first.send(Body::Close(Close::Done)).await;
    until("the first session closed", || bridge.sessions() == 0).await;
    let mut third = Raw::connect(&url, key).await;
    assert_eq!(open(&mut third, &b).await, Body::Opened);
    third.send(Body::Close(Close::Done)).await;
    drop(bridge);

    // One session per directory: a second on the same one is refused, one on the other opens.
    let limits = Limits {
        per_directory: 1,
        ..Limits::default()
    };
    let bridge = bridge_for(
        &url,
        &[&a, &b],
        Admission::None,
        Timeouts::default(),
        limits,
    )
    .await;
    let key = bridge.announcement().bridge;
    let mut first = Raw::connect(&url, key).await;
    assert_eq!(open(&mut first, &a).await, Body::Opened);
    let mut second = Raw::connect(&url, key).await;
    assert_eq!(open(&mut second, &a).await, Body::Close(Close::Refused));
    let mut third = Raw::connect(&url, key).await;
    assert_eq!(open(&mut third, &b).await, Body::Opened);
    assert_eq!(bridge.sessions(), 2);
}

#[tokio::test]
async fn a_client_past_its_line_or_byte_budget_is_closed() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();

    // The budgets refill on the clock, so each is small enough that a minute would pass before the refill
    // changed what is tested.
    // One line a minute, bursts of two, the handshake among them: the third line closes the session, and never
    // reaches the directory.
    let directory = TestDirectory::start(NETWORK, None).await;
    let limits = Limits {
        lines_per_min: 1,
        ..Limits::default()
    };
    let bridge = bridge_with(
        &url,
        &directory,
        Admission::None,
        Timeouts::default(),
        limits,
    )
    .await;
    let identity = NickIdentity::generate();
    let line = |i: usize| format!("{}!{SOMEONE}!orderbook {i}", identity.nick());
    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    raw.start(&directory, &identity).await;
    for i in 0..2 {
        raw.wire(PRIVMSG, &line(i)).await;
    }
    assert_eq!(raw.next().await, Body::Close(Close::Limit));
    until("the session closed", || bridge.sessions() == 0).await;
    let passed = gone(&directory, &identity).await;
    assert_eq!(passed, vec![line(0)]);

    // 100 bytes a minute, bursts of 200, the handshake (166 bytes) among them: a line of 200, which alone would
    // fit, closes the session.
    let directory = TestDirectory::start(NETWORK, None).await;
    let limits = Limits {
        bytes_per_min: 100,
        ..Limits::default()
    };
    let bridge = bridge_with(
        &url,
        &directory,
        Admission::None,
        Timeouts::default(),
        limits,
    )
    .await;
    let identity = NickIdentity::generate();
    let handshake = wire::client_handshake(identity.nick(), NETWORK, &["ping"], None);
    assert!(handshake.len() <= 200, "the handshake fits the burst");
    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    raw.start(&directory, &identity).await;
    let to = format!("{}!{SOMEONE}!", identity.nick());
    let long = format!("{to}{}", "x".repeat(200 - to.len()));
    raw.wire(PRIVMSG, &long).await;
    assert_eq!(raw.next().await, Body::Close(Close::Limit));
    until("the session closed", || bridge.sessions() == 0).await;
    assert!(gone(&directory, &identity).await.is_empty());
}

/// What the directory received, once it has let `identity`'s nick go: its connection is closed and every line
/// on it read.
async fn gone(directory: &TestDirectory, identity: &NickIdentity) -> Vec<String> {
    until("the directory let the nick go", || {
        !directory.nicks().iter().any(|n| n == identity.nick())
    })
    .await;
    directory.received().into_iter().map(|r| r.2).collect()
}

#[tokio::test]
async fn what_the_directory_sends_past_a_sessions_budget_is_dropped_public_lines_first() {
    // One line a minute, bursts of two: public lines may use only half of it, private lines the rest. (Small, so
    // that the refill, on the clock, would change nothing for a minute.)
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let limits = Limits {
        lines_per_min: 1,
        ..Limits::default()
    };
    let bridge = bridge_with(
        &url,
        &directory,
        Admission::None,
        Timeouts::default(),
        limits,
    )
    .await;
    let identity = NickIdentity::generate();
    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    raw.start(&directory, &identity).await;
    let public = |i: usize| format!("{SOMEONE}!PUBLIC!orderbook {i}");
    let private = |i: usize| format!("{SOMEONE}!{}!pubkey {i}", identity.nick());
    for i in 0..3 {
        assert!(directory.send(identity.nick(), wire::PUBMSG, &public(i)));
    }
    for i in 0..3 {
        assert!(directory.send(identity.nick(), PRIVMSG, &private(i)));
    }
    assert_eq!(
        raw.lines().await,
        vec![(wire::PUBMSG, public(0)), (PRIVMSG, private(0))]
    );
    // Dropped, not closed.
    assert_eq!(bridge.sessions(), 1);
}

#[tokio::test]
async fn public_lines_for_all_sessions_together_are_bounded() {
    // One copy a minute for every session together, bursts of two (small, so that the refill would change nothing
    // for a minute); each session's own budget is far above.
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let limits = Limits {
        public_per_min: 1,
        ..Limits::default()
    };
    let bridge = bridge_with(
        &url,
        &directory,
        Admission::None,
        Timeouts::default(),
        limits,
    )
    .await;
    let key = bridge.announcement().bridge;
    let (x, y) = (NickIdentity::generate(), NickIdentity::generate());
    let (mut rx, mut ry) = (Raw::connect(&url, key).await, Raw::connect(&url, key).await);
    rx.start(&directory, &x).await;
    ry.start(&directory, &y).await;
    // Three public lines, each to both sessions, as a directory passes them on: six copies.
    for i in 0..3 {
        for nick in [x.nick(), y.nick()] {
            assert!(directory.send(
                nick,
                wire::PUBMSG,
                &format!("{SOMEONE}!PUBLIC!orderbook {i}")
            ));
        }
    }
    let passed = rx.lines().await.len() + ry.lines().await.len();
    assert_eq!(passed, 2);
    assert_eq!(bridge.sessions(), 2);
}

#[tokio::test]
async fn a_line_too_long_for_the_onion_channel_is_dropped_both_ways() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let bridge = bridge(&url, &directory, Admission::None, Timeouts::default()).await;
    let identity = NickIdentity::generate();
    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    raw.start(&directory, &identity).await;
    let filler = "x".repeat(wire::MAX_SEND_LINE);

    // From the client, in pieces: joined, then dropped; the line after it passes.
    for body in pieces(PRIVMSG, &format!("{}!{SOMEONE}!{filler}", identity.nick())) {
        raw.send(body).await;
    }
    let short = format!("{}!{SOMEONE}!orderbook", identity.nick());
    raw.wire(PRIVMSG, &short).await;
    until("the short line", || {
        directory.received().iter().any(|r| r.2 == short)
    })
    .await;
    assert_eq!(directory.received().len(), 1);

    // From the directory, one the channel reads but does not send: dropped too.
    let long = format!("{SOMEONE}!{}!{filler}", identity.nick());
    assert!(directory.send_unbounded(identity.nick(), PRIVMSG, &long));
    let short = format!("{SOMEONE}!{}!pubkey", identity.nick());
    assert!(directory.send(identity.nick(), PRIVMSG, &short));
    assert_eq!(raw.lines().await, vec![(PRIVMSG, short)]);
    assert_eq!(bridge.sessions(), 1);
}

#[tokio::test]
async fn a_session_ends_at_its_longest_however_alive() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let timeouts = Timeouts {
        session: Duration::from_secs(3),
        ..Timeouts::default()
    };
    let bridge = bridge(&url, &directory, Admission::None, timeouts).await;
    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    // The bridge starts the session's clock after the first and before the second.
    let asked = std::time::Instant::now();
    raw.start(&directory, &NickIdentity::generate()).await;
    let opened = std::time::Instant::now();
    let ended = tokio::time::timeout(WAIT, async {
        loop {
            raw.send(Body::Keepalive).await;
            if let Some(body) = raw.within(Duration::from_secs(1)).await {
                return body;
            }
        }
    })
    .await
    .expect("the session ended");
    assert_eq!(ended, Body::Close(Close::Done));
    // Not before its three seconds, and within a tick of the bridge's (one second) and a relay's delivery after.
    assert!(
        asked.elapsed() >= Duration::from_secs(3),
        "{:?}",
        asked.elapsed()
    );
    assert!(
        opened.elapsed() <= Duration::from_secs(6),
        "{:?}",
        opened.elapsed()
    );
    until("the session closed", || bridge.sessions() == 0).await;
}

#[tokio::test]
async fn a_frame_that_stays_missing_closes_the_session() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let timeouts = Timeouts {
        gap: Duration::from_secs(2),
        ..Timeouts::default()
    };
    let bridge = bridge(&url, &directory, Admission::None, timeouts).await;
    let key = bridge.announcement().bridge;

    // Frame 1 never comes: frame 2 waits for it, then the session closes.
    let mut raw = Raw::connect(&url, key).await;
    assert_eq!(
        raw.open(&location(&directory), &NickIdentity::generate(), 0)
            .await,
        Body::Opened
    );
    raw.n += 1;
    raw.send(Body::Keepalive).await;
    assert_eq!(raw.next().await, Body::Close(Close::Gap));
    until("the session closed", || bridge.sessions() == 0).await;

    // A frame further ahead than the bridge holds closes it at once: on a bridge that waits 30 seconds for a
    // missing frame, so that nothing else can close it in time.
    let bridge = bridge_with(
        &url,
        &directory,
        Admission::None,
        Timeouts::default(),
        Limits::default(),
    )
    .await;
    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    assert_eq!(
        raw.open(&location(&directory), &NickIdentity::generate(), 0)
            .await,
        Body::Opened
    );
    raw.n += crate::link::MAX_HELD as u64 + 1;
    raw.send(Body::Keepalive).await;
    assert_eq!(raw.next().await, Body::Close(Close::Gap));
    until("the session closed", || bridge.sessions() == 0).await;
}

#[tokio::test]
async fn directories_are_reached_directly_on_regtest_only() {
    let config = |network: &str| BridgeConfig {
        keys: Keys::generate(),
        network: network.into(),
        relays: vec!["wss://relay.example".into()],
        directories: vec![AnnouncedDirectory {
            location: "abc.onion:5222".into(),
            id: None,
        }],
        admission: Admission::Pow(8),
        tokens: None,
        limits: Limits::default(),
        relay_outbound: Outbound::Direct,
        directory_outbound: Outbound::Direct,
        timeouts: Timeouts::default(),
    };
    for network in ["signet", "mainnet"] {
        let why = Bridge::start(config(network)).await.unwrap_err();
        assert!(why.contains("isolates"), "{why}");
    }
}

#[test]
fn a_bridge_address_reads_back_and_names_what_a_client_can_use() {
    let keys = Keys::generate();
    let address = BridgeAddress {
        bridge: keys.public_key(),
        relays: vec!["wss://relay.example".into(), "ws://relay.test:7000".into()],
    };
    let nprofile = address.to_nprofile().unwrap();
    assert!(nprofile.starts_with("nprofile1"), "{nprofile}");
    assert_eq!(BridgeAddress::parse(&nprofile), Some(address.clone()));
    assert_eq!(
        BridgeAddress::parse(&format!("  {nprofile}\n")),
        Some(address)
    );
    // A key alone does not say where to find the announcement.
    let npub = nostr::nips::nip19::ToBech32::to_bech32(&keys.public_key()).unwrap();
    assert_eq!(BridgeAddress::parse(&npub), None);
    let with = |relays: Vec<&str>| {
        let relays = relays
            .into_iter()
            .map(|r| nostr::prelude::RelayUrl::parse(r).unwrap());
        let profile = nostr::nips::nip19::Nip19Profile::new(keys.public_key(), relays);
        nostr::nips::nip19::ToBech32::to_bech32(&profile).unwrap()
    };
    assert_eq!(BridgeAddress::parse(&with(vec![])), None);
    let six: Vec<String> = (0..6).map(|i| format!("wss://relay{i}.example")).collect();
    assert_eq!(
        BridgeAddress::parse(&with(six.iter().map(String::as_str).collect())),
        None
    );
    assert!(BridgeAddress::parse(&with(six[..5].iter().map(String::as_str).collect())).is_some());
    for wrong in [
        "",
        "nprofile1",
        "not an address",
        &nprofile[..nprofile.len() - 1],
    ] {
        assert_eq!(BridgeAddress::parse(wrong), None, "{wrong}");
    }
    // Nor is one written that it would not read back.
    for relays in [
        vec![],
        six.clone(),
        vec!["https://relay.example".to_string()],
    ] {
        let address = BridgeAddress {
            bridge: keys.public_key(),
            relays,
        };
        assert!(address.to_nprofile().is_err(), "{address:?}");
    }
}

#[tokio::test]
async fn a_client_finds_each_bridge_and_reaches_each_directory_through_one_that_announces_it() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let first = TestDirectory::start(NETWORK, None).await;
    let second = TestDirectory::start(NETWORK, None).await;
    let one = bridge(&url, &first, Admission::Pow(8), Timeouts::default()).await;
    let other = bridge(&url, &second, Admission::Pow(8), Timeouts::default()).await;
    let address = |bridge: &Bridge| BridgeAddress {
        bridge: bridge.announcement().bridge,
        relays: vec![url.clone()],
    };
    let mut found = Vec::new();
    for bridge in [&one, &other] {
        let announcement = find_announcement(&address(bridge), NETWORK, &Outbound::Direct, WAIT)
            .await
            .unwrap();
        assert_eq!(&announcement, bridge.announcement());
        found.push(announcement);
    }
    // Not for another network, and not from a key that announced nothing.
    assert!(
        find_announcement(&address(&one), "signet", &Outbound::Direct, WAIT)
            .await
            .is_err()
    );
    let nobody = BridgeAddress {
        bridge: Keys::generate().public_key(),
        relays: vec![url.clone()],
    };
    assert!(
        find_announcement(&nobody, NETWORK, &Outbound::Direct, WAIT)
            .await
            .is_err()
    );

    let bridges = Bridges::new(&found, Outbound::Direct, 8, WAIT);
    assert_eq!(
        bridges.directories(),
        &[first.directory(), second.directory()][..]
    );
    let config = OnionConfig {
        directories: bridges.directories().to_vec(),
        network: NETWORK.into(),
        timeout: Duration::from_secs(30),
        peers: PeerPolicy::Relay,
        serve: Serve::None,
        tunnel: Some(Arc::new(bridges)),
    };
    let channel = OnionChannel::connect(NickIdentity::generate(), config, &Outbound::Direct)
        .await
        .unwrap();
    let nick = channel.nick().to_string();
    until("the nick on both directories", || {
        first.nicks().contains(&nick) && second.nicks().contains(&nick)
    })
    .await;
    // Each directory through the one bridge that reaches it.
    assert_eq!((one.sessions(), other.sessions()), (1, 1));

    // A directory no bridge announced is refused before anything is sent.
    let third = TestDirectory::start(NETWORK, None).await;
    let bridges = Bridges::new(&found, Outbound::Direct, 8, WAIT);
    let why = match vortex_ng_onion::Tunnel::open(
        &bridges,
        &third.directory(),
        &NickIdentity::generate(),
        NETWORK,
        0,
    )
    .await
    {
        Ok(_) => panic!("a directory no bridge announced was opened"),
        Err(why) => why,
    };
    assert!(why.contains("no bridge reaches"), "{why}");
    assert_eq!((one.sessions(), other.sessions()), (1, 1));
}

/// A bridge that stopped while its announcement still stands costs a client one try, not the directory: the
/// onion channel goes on through the next bridge, each in its own time. A directory keeps the identity the
/// first bridge naming it gave, and only bridges that agree carry it. A client uses only the relays its
/// address names, whatever else the bridge announces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_bridge_leaves_the_directory_to_the_next_and_routes_keep_their_identity() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let dead = bridge(&url, &directory, Admission::Pow(8), Timeouts::default()).await;
    let stopped = dead.announcement().clone();
    drop(dead);
    let live = bridge(&url, &directory, Admission::Pow(8), Timeouts::default()).await;
    let step = Duration::from_secs(3);
    let both = [stopped.clone(), live.announcement().clone()];
    let mut bridges = Bridges::new(&both, Outbound::Direct, 8, step);
    for (tunnel, _) in &mut bridges.ways {
        tunnel.opened_within = step;
    }
    let bridges = Arc::new(bridges);
    assert_eq!(
        vortex_ng_onion::Tunnel::routes(&*bridges, &directory.directory()),
        2
    );
    // Whichever bridge a connection starts at, it gets in.
    let mut channels = Vec::new();
    for _ in 0..2 {
        let config = OnionConfig {
            directories: vec![directory.directory()],
            network: NETWORK.into(),
            timeout: Duration::from_secs(20),
            peers: PeerPolicy::Relay,
            serve: Serve::None,
            tunnel: Some(Arc::clone(&bridges) as Arc<dyn vortex_ng_onion::Tunnel>),
        };
        let channel = OnionChannel::connect(NickIdentity::generate(), config, &Outbound::Direct)
            .await
            .unwrap();
        let nick = channel.nick().to_string();
        until("the nick on the directory", || {
            directory.nicks().contains(&nick)
        })
        .await;
        channels.push(channel);
    }
    assert_eq!(live.sessions(), 2);
    // Way 0 is the stopped bridge, way 1 the live one.
    let identity = NickIdentity::generate();
    let tunnel = &*bridges as &dyn vortex_ng_onion::Tunnel;
    assert!(
        tunnel
            .open(&directory.directory(), &identity, NETWORK, 0)
            .await
            .is_err()
    );
    let through_live = tunnel
        .open(&directory.directory(), &identity, NETWORK, 1)
        .await;
    assert!(through_live.is_ok());
    drop(through_live);

    // Another bridge naming another identity for the same location is not a way to it.
    let mut odd = live.announcement().clone();
    odd.bridge = Keys::generate().public_key();
    odd.directories[0].id = Some("elsewhere.test:5222".into());
    let first = Bridges::new(
        &[live.announcement().clone(), odd.clone()],
        Outbound::Direct,
        8,
        step,
    );
    assert_eq!(first.directories(), &[directory.directory()][..]);
    assert_eq!(
        vortex_ng_onion::Tunnel::routes(&first, &directory.directory()),
        1
    );
    // It is said, not left out silently.
    assert_eq!(
        first.conflicts(),
        &[Conflict {
            bridge: odd.bridge,
            location: location(&directory),
            announced: Some("elsewhere.test:5222".into()),
            used: None,
            pinned: false,
        }][..]
    );
    // Given with the directory, the identity decides which bridges are used, whatever their order.
    let mut pin = directory.directory();
    pin.id = Some("elsewhere.test:5222".into());
    let pinned = Bridges::pinned(
        &[live.announcement().clone(), odd.clone()],
        std::slice::from_ref(&pin),
        Outbound::Direct,
        8,
        step,
    );
    assert_eq!(pinned.directories(), std::slice::from_ref(&pin));
    assert_eq!(vortex_ng_onion::Tunnel::routes(&pinned, &pin), 1);
    assert_eq!(pinned.conflicts().len(), 1);
    assert_eq!(pinned.conflicts()[0].bridge, live.announcement().bridge);
    assert!(pinned.conflicts()[0].pinned);
    // One no bridge announces leaves the directory unreached.
    pin.id = Some("nowhere.test:5222".into());
    let unreached = Bridges::pinned(
        &[live.announcement().clone(), odd.clone()],
        std::slice::from_ref(&pin),
        Outbound::Direct,
        8,
        step,
    );
    assert!(unreached.directories().is_empty());
    assert_eq!(unreached.conflicts().len(), 2);
    // A bridge naming a location twice is read by its first tag: used for it, and not also reported as left out.
    let mut twice = live.announcement().clone();
    twice.directories.push(AnnouncedDirectory {
        location: location(&directory),
        id: Some("elsewhere.test:5222".into()),
    });
    let read_once = Bridges::new(&[twice], Outbound::Direct, 8, step);
    assert_eq!(read_once.directories(), &[directory.directory()][..]);
    assert_eq!(
        vortex_ng_onion::Tunnel::routes(&read_once, &directory.directory()),
        1
    );
    assert!(read_once.conflicts().is_empty());
    // So is one bridge in two announcements (two nprofiles with its key): its first one decides, used or left
    // out, and the second does not undo it.
    let mut again = odd.clone();
    again.bridge = live.announcement().bridge;
    let first_decides = Bridges::new(
        &[live.announcement().clone(), again.clone()],
        Outbound::Direct,
        8,
        step,
    );
    assert_eq!(first_decides.directories(), &[directory.directory()][..]);
    assert!(first_decides.conflicts().is_empty());
    let mut pin_again = directory.directory();
    pin_again.id = Some("elsewhere.test:5222".into());
    let left_out = Bridges::pinned(
        &[live.announcement().clone(), again],
        std::slice::from_ref(&pin_again),
        Outbound::Direct,
        8,
        step,
    );
    assert!(left_out.directories().is_empty());
    assert_eq!(left_out.conflicts().len(), 1);
    assert_eq!(left_out.conflicts()[0].bridge, live.announcement().bridge);
    // An onion's identity is its name: a pin for one changes nothing.
    let mut onion = odd.clone();
    let onion_location = format!("{}.onion:5222", "b".repeat(56));
    onion.directories[0].location = onion_location.clone();
    let named = vortex_ng_onion::Directory::parse(&onion_location).unwrap();
    let mut onion_pin = named.clone();
    onion_pin.id = Some("other.test:5222".into());
    let ignored = Bridges::pinned(
        &[onion],
        std::slice::from_ref(&onion_pin),
        Outbound::Direct,
        8,
        step,
    );
    assert_eq!(ignored.directories(), std::slice::from_ref(&named));
    assert!(ignored.conflicts().is_empty());
    let other = Bridges::new(
        &[odd, live.announcement().clone()],
        Outbound::Direct,
        8,
        step,
    );
    assert_eq!(
        other.directories()[0].id.as_deref(),
        Some("elsewhere.test:5222")
    );
    assert_eq!(
        vortex_ng_onion::Tunnel::routes(&other, &other.directories()[0]),
        1
    );

    // A bridge on two relays, found through one: the client's sessions use that one only.
    let second = mock_relay().await;
    let second_url = second.url().await.to_string();
    let both = Bridge::start(BridgeConfig {
        keys: Keys::generate(),
        network: NETWORK.into(),
        relays: vec![url.clone(), second_url.clone()],
        directories: vec![AnnouncedDirectory {
            location: location(&directory),
            id: None,
        }],
        admission: Admission::Pow(8),
        tokens: None,
        limits: Limits::default(),
        relay_outbound: Outbound::Direct,
        directory_outbound: Outbound::Direct,
        timeouts: Timeouts::default(),
    })
    .await
    .unwrap();
    assert_eq!(both.announcement().relays.len(), 2);
    for named in [&url, &second_url] {
        let address = BridgeAddress {
            bridge: both.announcement().bridge,
            relays: vec![named.clone()],
        };
        let found = find_announcement(&address, NETWORK, &Outbound::Direct, WAIT)
            .await
            .unwrap();
        assert_eq!(found.relays, vec![named.clone()]);
    }
    drop(channels);
}

/// A tunnel whose every way fails at once, noting which ways it was asked for.
#[derive(Debug, Default)]
struct Nowhere {
    asked: std::sync::Mutex<Vec<usize>>,
}

impl vortex_ng_onion::Tunnel for Nowhere {
    fn open<'a>(
        &'a self,
        _directory: &'a vortex_ng_onion::Directory,
        _identity: &'a NickIdentity,
        _network: &'a str,
        route: usize,
    ) -> vortex_ng_onion::TunnelFuture<'a> {
        if let Ok(mut asked) = self.asked.lock() {
            asked.push(route);
        }
        Box::pin(async { Err("nowhere".to_string()) })
    }

    fn routes(&self, _directory: &vortex_ng_onion::Directory) -> usize {
        3
    }
}

/// One attempt to reach a directory tries each of the tunnel's ways once, in turn from wherever it starts,
/// before it counts as failed.
#[tokio::test]
async fn one_attempt_tries_each_way_a_tunnel_has_once() {
    let nowhere = Arc::new(Nowhere::default());
    let config = OnionConfig {
        directories: vec![vortex_ng_onion::Directory::parse("directory.test:5222").unwrap()],
        network: NETWORK.into(),
        timeout: Duration::from_secs(5),
        peers: PeerPolicy::Relay,
        serve: Serve::None,
        tunnel: Some(Arc::clone(&nowhere) as Arc<dyn vortex_ng_onion::Tunnel>),
    };
    assert!(
        OnionChannel::connect(NickIdentity::generate(), config, &Outbound::Direct)
            .await
            .is_err()
    );
    let asked = nowhere.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 3, "{asked:?}");
    assert!(
        asked.windows(2).all(|pair| pair[1] == (pair[0] + 1) % 3),
        "{asked:?}"
    );
}

/// A directory of its own for a test's files, removed with it.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-bridge-test-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A bridge to `directory` that asks for a token from the tokens file `tokens`.
fn token_config(relay: &str, directory: &TestDirectory, tokens: &std::path::Path) -> BridgeConfig {
    BridgeConfig {
        keys: Keys::generate(),
        network: NETWORK.into(),
        relays: vec![relay.to_string()],
        directories: vec![AnnouncedDirectory {
            location: location(directory),
            id: directory.directory().id,
        }],
        admission: Admission::Token,
        tokens: Some(tokens.to_path_buf()),
        limits: Limits::default(),
        relay_outbound: Outbound::Direct,
        directory_outbound: Outbound::Direct,
        timeouts: Timeouts::default(),
    }
}

#[test]
fn opens_set_aside_past_the_cap_keep_every_open_out_until_the_time_is_up() {
    let relay = |port: u16| {
        nostr::prelude::RelayUrl::parse(&format!("ws://127.0.0.1:{port}"))
            .unwrap_or_else(|e| panic!("relay url: {e}"))
    };
    let (slow, caught_up) = (relay(1), relay(2));
    let id = |n: u8| EventId::from_byte_array([n; 32]);
    let paid = |_| true;
    let mut held = HeldBack::new(100, 2);
    held.caught_up(caught_up.clone(), 50);
    // An `open` a relay sends before it catches up is set aside, and heard from no relay again; one from a relay
    // that caught up is taken.
    assert!(!held.may_open(&slow, id(1), 120, 50, paid));
    assert!(held.holds(&id(1), 50));
    assert!(held.may_open(&caught_up, id(9), 120, 50, paid));
    assert!(!held.holds(&id(9), 50));
    // The same `open` again (in another wrap) takes no other place, and is not paid for again.
    assert!(!held.may_open(&slow, id(1), 120, 50, |_| panic!("paid for twice")));
    // One whose payer cannot pay for it is not set aside, and takes no place.
    assert!(!held.may_open(&slow, id(4), 120, 50, |_| false));
    assert!(!held.holds(&id(4), 50));
    assert!(!held.may_open(&slow, id(2), 90, 50, paid));
    // At the cap, one whose payer cannot pay shuts nothing.
    assert!(!held.may_open(&slow, id(5), 120, 50, |_| false));
    assert!(held.may_open(&caught_up, id(11), 120, 50, paid));
    // Past the cap, one more is neither remembered nor paid for: from then on no `open` is taken, from any relay.
    let unpaid = |charge: bool| {
        assert!(!charge, "paid for, not set aside");
        true
    };
    assert!(!held.may_open(&slow, id(3), 120, 50, unpaid));
    assert!(!held.holds(&id(3), 50));
    assert!(!held.may_open(&caught_up, id(3), 120, 60, paid));
    assert!(!held.may_open(&caught_up, id(10), 120, 100, paid));
    // Once the time is up, `open`s are taken again from every relay; but one set aside stays out until its date
    // leaves the window, when it is forgotten.
    held.forget(101);
    assert!(held.may_open(&slow, id(3), 120, 101, paid));
    assert!(held.holds(&id(1), 101));
    assert!(!held.may_open(&caught_up, id(1), 120, 101, paid));
    assert!(!held.holds(&id(2), 101));
    held.forget(121);
    assert!(!held.holds(&id(1), 121));
    assert!(held.may_open(&caught_up, id(1), 120, 121, paid));
}

#[test]
fn an_open_set_aside_whose_date_has_left_the_window_frees_its_place_at_once() {
    let relay = |port: u16| {
        nostr::prelude::RelayUrl::parse(&format!("ws://127.0.0.1:{port}"))
            .unwrap_or_else(|e| panic!("relay url: {e}"))
    };
    let (slow, caught_up) = (relay(1), relay(2));
    let id = |n: u8| EventId::from_byte_array([n; 32]);
    let paid = |_| true;
    let mut held = HeldBack::new(100, 1);
    held.caught_up(caught_up.clone(), 50);
    assert!(!held.may_open(&slow, id(1), 55, 50, paid));
    // Its date has left the window, though nothing has forgotten it yet: another takes its place, and the cap does
    // not shut every relay.
    assert!(!held.may_open(&slow, id(2), 120, 60, paid));
    assert!(held.holds(&id(2), 60));
    assert!(held.may_open(&caught_up, id(3), 120, 60, paid));
}

#[test]
fn a_token_window_starts_with_the_first_open_it_is_charged_for() {
    let mut asked = std::collections::HashMap::new();
    let token = [7u8; 32];
    // Asking whether it could pay changes nothing: no window starts.
    assert!(attempt(&mut asked, token, 100, false));
    assert!(asked.is_empty());
    // The first charge starts its window, ten minutes long; sixteen fit in it.
    for _ in 0..16 {
        assert!(attempt(&mut asked, token, 200, true));
    }
    assert!(!attempt(&mut asked, token, 200, false));
    assert!(!attempt(&mut asked, token, 800, true));
    // Once it ends, the token may pay again.
    assert!(attempt(&mut asked, token, 801, false));
    assert!(attempt(&mut asked, token, 801, true));
}

#[tokio::test]
async fn opens_set_aside_cost_their_token_attempts_once_each() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let minted = token::mint(&path, 2, 3).unwrap();
    let config = token_config(&url, &directory, &path);
    let key = config.keys.public_key();
    let here = location(&directory);
    let (url, minted) = (&url, &minted);
    let paying = move |n: usize| async move {
        let mut raw = Raw::connect(url, key).await;
        raw.admission = minted[n].as_str().to_string();
        raw
    };

    // A session the token paid for, then the bridge stops; while it is stopped, fifteen more `open`s paid by the
    // token, each in two wraps. The relay holds them all for it.
    let bridge = Bridge::start(config.clone()).await.unwrap();
    assert_eq!(
        paying(0)
            .await
            .open(&here, &NickIdentity::generate(), 0)
            .await,
        Body::Opened
    );
    drop(bridge);
    for _ in 0..15 {
        let mut raw = paying(0).await;
        let identity = NickIdentity::generate();
        raw.send_open(&here, &identity, identity.nick(), 0, false, unix_now())
            .await;
        raw.resend().await;
    }
    // Started again, the bridge sets the fifteen aside: none opens, and each costs the token one attempt of its
    // sixteen, once. The one it spent on before, its tokens log names: that costs nothing again.
    let bridge = loop {
        match Bridge::start(config.clone()).await {
            Ok(bridge) => break bridge,
            // The stopped bridge lets its tokens go as its task ends.
            Err(why) if why.contains("another bridge") => {
                tokio::time::sleep(Duration::from_millis(100)).await
            }
            Err(why) => panic!("{why}"),
        }
    };
    assert_eq!(
        paying(0)
            .await
            .open(&here, &NickIdentity::generate(), 0)
            .await,
        Body::Opened
    );
    let mut raw = paying(0).await;
    let identity = NickIdentity::generate();
    raw.send_open(&here, &identity, identity.nick(), 0, false, unix_now())
        .await;
    assert!(raw.silence().await, "a seventeenth open was answered");
    // Another token is not held back by it.
    assert_eq!(
        paying(1)
            .await
            .open(&here, &NickIdentity::generate(), 0)
            .await,
        Body::Opened
    );
    assert_eq!(bridge.sessions(), 2);
}

#[tokio::test]
async fn a_restarted_bridge_takes_no_open_it_may_have_taken_before() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let mut config = token_config(&url, &directory, std::path::Path::new("unused"));
    (config.admission, config.tokens) = (Admission::Pow(8), None);
    let bridge = Bridge::start(config.clone()).await.unwrap();
    let key = bridge.announcement().bridge;
    let here = location(&directory);
    let mut first = Raw::connect(&url, key).await;
    let identity = NickIdentity::generate();
    assert_eq!(first.open(&here, &identity, 8).await, Body::Opened);
    // One from a client whose clock runs ahead, within the window.
    let ahead = NickIdentity::generate();
    let mut early = Raw::connect(&url, key).await;
    early
        .send_open(&here, &ahead, ahead.nick(), 8, false, unix_now() + 200)
        .await;
    assert_eq!(early.next().await, Body::Opened);
    assert_eq!(bridge.sessions(), 2);

    // Started again, the bridge is handed both `open`s by its relay before the relay says it has sent all it
    // held, and so before any `open` sent from now on: one answered now shows they made no session, which would
    // hold their nicks for clients that have gone with the bridge that answered them.
    drop(bridge);
    let bridge = Bridge::start(config).await.unwrap();
    let mut fresh = Raw::connect(&url, key).await;
    assert_eq!(
        fresh.open(&here, &NickIdentity::generate(), 8).await,
        Body::Opened
    );
    assert_eq!(bridge.sessions(), 1);
    // Another copy of one set aside, in a new wrap from the relay that has caught up, is not heard either.
    first.resend().await;
    assert!(first.unanswered().await, "an open set aside was answered");
    // Their nicks open again at once.
    for who in [&identity, &ahead] {
        let mut again = Raw::connect(&url, key).await;
        assert_eq!(again.open(&here, who, 8).await, Body::Opened);
    }
    assert_eq!(bridge.sessions(), 3);
}

/// What a relay does with gift wraps. It takes all else.
#[derive(Clone, Debug)]
enum OnWraps {
    /// It never says whether it took one, and hears nothing more on that connection.
    Silence,
    /// The same with so many of them, and it takes the others.
    SilenceTo(Arc<AtomicU32>),
    /// It refuses them, but for those to this key.
    Refusal(Option<nostr::key::PublicKey>),
}

impl WritePolicy for OnWraps {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _: &'a SocketAddr,
    ) -> Pin<Box<dyn Future<Output = WritePolicyResult> + Send + 'a>> {
        Box::pin(async move {
            match self {
                _ if event.kind != Kind::GiftWrap => WritePolicyResult::Accept,
                OnWraps::Silence => std::future::pending().await,
                OnWraps::SilenceTo(left) => {
                    let one_less = |left: u32| left.checked_sub(1);
                    match left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less) {
                        Ok(_) => std::future::pending().await,
                        Err(_) => WritePolicyResult::Accept,
                    }
                }
                OnWraps::Refusal(but) if event.tags.public_keys().any(|to| Some(to) == *but) => {
                    WritePolicyResult::Accept
                }
                OnWraps::Refusal(_) => {
                    WritePolicyResult::reject(MachineReadablePrefix::Blocked, "no wraps")
                }
            }
        })
    }
}

async fn relay_with(wraps: OnWraps) -> LocalRelay {
    local_relay(|| LocalRelayBuilder::default().write_policy(wraps.clone())).await
}

/// A way to an address: it takes connections at once, and carries as many as it has been opened for.
struct Way {
    address: SocketAddr,
    gate: Arc<Semaphore>,
    dropped: watch::Sender<()>,
    task: JoinHandle<()>,
}

impl Way {
    async fn to(there: SocketAddr) -> Way {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let gate = Arc::new(Semaphore::new(0));
        let closed = Arc::clone(&gate);
        let dropped = watch::Sender::new(());
        let drops = dropped.clone();
        let task = tokio::spawn(async move {
            let mut carried = JoinSet::new();
            while let Ok((mut near, _)) = listener.accept().await {
                let closed = Arc::clone(&closed);
                let mut dropped = drops.subscribe();
                carried.spawn(async move {
                    closed.acquire().await.unwrap().forget();
                    let mut far = TcpStream::connect(there).await.unwrap();
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                        _ = dropped.changed() => {}
                    }
                });
            }
        });
        Way {
            address,
            gate,
            dropped,
            task,
        }
    }

    /// An open way to `relay`, and the relay's address by it.
    async fn to_relay(relay: &LocalRelay) -> (Way, String) {
        let there = relay.url().await.to_string();
        let there = there.trim_start_matches("ws://").trim_end_matches('/');
        let way = Way::to(there.parse().unwrap()).await;
        way.open();
        let url = format!("ws://{}", way.address);
        (way, url)
    }

    fn open(&self) {
        self.gate.add_permits(100);
    }

    /// Cut every connection, and go on taking new ones. The ends see it at once, and a relay client comes back
    /// after 7 seconds at the soonest.
    async fn drop_all(&self) {
        self.dropped.send_replace(());
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    /// Cut every connection, and take no more.
    fn cut(&self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn a_frame_is_out_once_one_relay_takes_it_and_nowhere_only_if_all_refuse_it() {
    let (takes, gone) = (mock_relay().await, mock_relay().await);
    let refuses = relay_with(OnWraps::Refusal(None)).await;
    let silent = relay_with(OnWraps::Silence).await;
    let (way, silent) = Way::to_relay(&silent).await;
    let takes = takes.url().await.to_string();
    let refuses = refuses.url().await.to_string();
    let gone_url = gone.url().await.to_string();
    let client = Client::default();
    for relay in [&takes, &refuses, &silent, &gone_url] {
        client.add_relay(relay.as_str()).await.unwrap();
    }
    client.connect().and_wait(WAIT).await;
    gone.shutdown();
    let left = client.relay(gone_url.as_str()).await.unwrap().unwrap();
    until("the relay that stopped is gone", || {
        !left.status().is_connected()
    })
    .await;
    let (from, to) = (Keys::generate(), Keys::generate().public_key());
    let wrap = || {
        let frame = Frame::new(&random_hex(16), 0, Body::Keepalive);
        let rumor = frame_rumor(&from, &to, &frame, unix_now());
        wrap_frame(&from, &to, &rumor, unix_now()).unwrap()
    };
    let offer_all = |relays: Vec<String>, seconds| {
        let (client, wrap) = (client.clone(), wrap());
        let all = async move { offer(&client, &relays, wrap).await };
        tokio::time::timeout(Duration::from_secs(seconds), all)
    };

    let one_works = vec![silent.clone(), refuses.clone(), gone_url.clone(), takes];
    assert_eq!(offer_all(one_works, 5).await.unwrap(), Ok(()));
    // One that is away is waited for, a while. One whose connection went before it answered may have it.
    let nobody = vec![refuses.clone(), gone_url];
    let (unsent, unknown, ()) = tokio::join!(
        offer_all(nobody, 30),
        offer_all(vec![refuses, silent], 30),
        async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            way.cut();
        }
    );
    assert_eq!(unsent.unwrap(), Err(Unsent::Nowhere));
    assert_eq!(unknown.unwrap(), Err(Unsent::Unknown));
}

#[tokio::test]
async fn a_session_goes_on_when_its_only_relay_was_away_for_a_moment() {
    // Nor does it matter whether a frame of each end was on its way when the connections went.
    tokio::join!(
        a_session_goes_on_after_a_drop(false),
        a_session_goes_on_after_a_drop(true)
    );
}

async fn a_session_goes_on_after_a_drop(on_their_way: bool) {
    let unanswered = Arc::new(AtomicU32::new(0));
    let relay = relay_with(OnWraps::SilenceTo(Arc::clone(&unanswered))).await;
    let (way, url) = Way::to_relay(&relay).await;
    let directory = TestDirectory::start(NETWORK, None).await;
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    // One session is all there is.
    let token = token::mint(&path, 1, 1).unwrap().remove(0);
    let config = token_config(&url, &directory, &path);
    let bridge = Bridge::start(config).await.unwrap();
    let tunnel =
        BridgeTunnel::new(bridge.announcement(), Outbound::Direct, 8, WAIT).with_token(token);
    let mut channel = OnionChannel::connect(
        NickIdentity::generate(),
        onion_config(&directory, Some(tunnel)),
        &Outbound::Direct,
    )
    .await
    .unwrap();
    until("the nick on the directory", || directory.nicks().len() == 1).await;
    channel.listen(false, true).await.unwrap();

    // The connections of both ends go, and each end has a line to send before they are back.
    let nick = channel.nick().to_string();
    if on_their_way {
        unanswered.store(2, Ordering::SeqCst);
    } else {
        way.drop_all().await;
    }
    assert!(directory.send(&nick, PUBMSG, &format!("{SOMEONE}!PUBLIC!orderbook")));
    channel.ask_orderbook().await.unwrap();
    if on_their_way {
        until("the relay has a frame of each end", || {
            unanswered.load(Ordering::SeqCst) == 0
        })
        .await;
        way.drop_all().await;
    }
    let Next::Message(Incoming::Public { commands, .. }) = channel.receive(2 * WAIT).await else {
        panic!("the directory's line")
    };
    assert_eq!(commands, vec![Command::Orderbook]);
    until("the client's line", || {
        let asked = |(from, kind, _): &(String, u64, String)| (from, *kind) == (&nick, PUBMSG);
        directory.received().iter().any(asked)
    })
    .await;
    assert_eq!((bridge.sessions(), spent(&path)), (1, 1));
}

#[tokio::test]
async fn a_relay_that_never_answers_does_not_slow_a_session_another_carries() {
    let (relay, silent) = (mock_relay().await, relay_with(OnWraps::Silence).await);
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let token = token::mint(&path, 1, 1).unwrap().remove(0);
    let mut config = token_config(&url, &directory, &path);
    config.relays.push(silent.url().await.to_string());
    let bridge = Bridge::start(config).await.unwrap();
    let tunnel =
        BridgeTunnel::new(bridge.announcement(), Outbound::Direct, 8, WAIT).with_token(token);
    let started = Instant::now();
    let _channel = OnionChannel::connect(
        NickIdentity::generate(),
        onion_config(&directory, Some(tunnel)),
        &Outbound::Direct,
    )
    .await
    .unwrap();
    until("the nick on the directory", || directory.nicks().len() == 1).await;
    // Four frames in turn: were each to wait for both relays, that would be ten seconds each.
    assert!(started.elapsed() < Duration::from_secs(9), "{started:?}");
}

#[tokio::test]
async fn a_token_gets_its_session_back_when_no_relay_takes_the_answer() {
    let keys = Keys::generate();
    let relay = relay_with(OnWraps::Refusal(Some(keys.public_key()))).await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let token = token::mint(&path, 1, 1).unwrap().remove(0);
    let mut config = token_config(&url, &directory, &path);
    config.keys = keys;
    let bridge = Bridge::start(config).await.unwrap();
    // Its one session is spent and given back, a line in the log each, and can be spent again.
    for lines in [2, 4] {
        let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
        raw.admission = token.as_str().to_string();
        let identity = NickIdentity::generate();
        let here = location(&directory);
        raw.send_open(&here, &identity, identity.nick(), 0, false, unix_now())
            .await;
        until("the session is given back", || spent(&path) == lines).await;
    }
}

#[tokio::test]
async fn a_client_that_gives_up_while_the_bridge_connects_costs_and_holds_nothing() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let token = token::mint(&path, 1, 1).unwrap().remove(0);
    // The way to the directory leads nowhere until it is opened.
    let socks = AuthSocks::start().await.unwrap();
    let way = Way::to(socks.addr()).await;
    let mut config = token_config(&url, &directory, &path);
    config.directory_outbound = Outbound::IsolatingProxy(way.address);
    let bridge = Bridge::start(config).await.unwrap();
    let (here, place) = (location(&directory), directory.directory());
    // The same nick each time: it has one session at most.
    let identity = NickIdentity::generate();
    let connecting = || until("the bridge connects", || bridge.sessions() == 1);
    let ended = || until("the session ended", || bridge.sessions() == 0);

    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    raw.admission = token.as_str().to_string();
    raw.send_open(&here, &identity, identity.nick(), 0, false, unix_now())
        .await;
    connecting().await;
    raw.send(Body::Close(Close::Done)).await;
    ended().await;

    // The tunnel says so itself: when the onion channel does not wait for it any more, and when the answer takes
    // too long.
    let mut tunnel = BridgeTunnel::new(bridge.announcement(), Outbound::Direct, 8, WAIT)
        .with_token(token.clone());
    assert_eq!(tunnel.opened_within, crate::CONNECT_WAIT + WAIT);
    tokio::select! {
        _ = tunnel.open(&place, &identity, NETWORK, 0) => panic!("there is no way to the directory"),
        () = connecting() => {}
    }
    ended().await;
    tunnel.opened_within = Duration::from_secs(2);
    let (opened, ()) = tokio::join!(tunnel.open(&place, &identity, NETWORK, 0), connecting());
    let why = opened.err().unwrap();
    assert!(why.contains("did not answer in time"), "{why}");
    ended().await;
    assert_eq!(spent(&path), 0);

    // Nothing is held any more. What a client sends before the answer waits for the directory.
    let mut raw = Raw::connect(&url, bridge.announcement().bridge).await;
    raw.admission = token.as_str().to_string();
    raw.send_open(&here, &identity, identity.nick(), 0, false, unix_now())
        .await;
    connecting().await;
    let hello = wire::client_handshake(identity.nick(), NETWORK, &["ping"], None);
    raw.wire(HANDSHAKE, &hello).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    way.open();
    assert_eq!(raw.next().await, Body::Opened);
    let Body::Wire { kind, .. } = raw.next().await else {
        panic!("the directory's handshake")
    };
    assert_eq!((kind, spent(&path)), (wire::DN_HANDSHAKE, 1));
}

#[tokio::test]
async fn a_client_that_gives_up_while_its_relay_is_away_says_so_once_it_is_back() {
    let relay = mock_relay().await;
    let (relays, url) = Way::to_relay(&relay).await;
    let directory = TestDirectory::start(NETWORK, None).await;
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let token = token::mint(&path, 1, 1).unwrap().remove(0);
    let socks = AuthSocks::start().await.unwrap();
    let nowhere = Way::to(socks.addr()).await;
    let mut config = token_config(&url, &directory, &path);
    config.directory_outbound = Outbound::IsolatingProxy(nowhere.address);
    let bridge = Bridge::start(config).await.unwrap();
    let mut tunnel =
        BridgeTunnel::new(bridge.announcement(), Outbound::Direct, 8, WAIT).with_token(token);
    let (identity, place) = (NickIdentity::generate(), directory.directory());
    let connecting = || until("the bridge connects", || bridge.sessions() == 1);
    let ended = async |tunnel: &BridgeTunnel| {
        let told = tokio::time::timeout(2 * WAIT, tunnel.finish()).await;
        assert!(told.is_ok(), "the session's task goes on");
        until("the session ended", || bridge.sessions() == 0).await;
        assert_eq!(spent(&path), 0);
    };
    let mut opening = tunnel.open(&place, &identity, NETWORK, 0);
    tokio::select! {
        _ = &mut opening => panic!("there is no way to the directory"),
        () = connecting() => {}
    }
    relays.drop_all().await;
    drop(opening);
    ended(&tunnel).await;

    // Whoever does wait for the session hears that it did not come about before the relay is back.
    tunnel.opened_within = Duration::from_secs(3);
    let opening = async {
        let opened = tunnel.open(&place, &identity, NETWORK, 0).await;
        (opened.is_ok(), Instant::now())
    };
    let ((opened, answered), away) = tokio::join!(opening, async {
        connecting().await;
        // The relay's answer to the `open` has to reach the client first: without it, the client offers it again.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let away = Instant::now();
        relays.drop_all().await;
        away
    });
    let waited = answered.duration_since(away);
    assert!(!opened && waited < Duration::from_secs(6), "{waited:?}");
    ended(&tunnel).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_ends_right_after_its_channel_leaves_no_session_behind() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directories = [
        TestDirectory::start(NETWORK, None).await,
        TestDirectory::start(NETWORK, None).await,
    ];
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let token = token::mint(&path, 1, 2).unwrap().remove(0);
    // The bridge reaches one of the two.
    let socks = AuthSocks::start().await.unwrap();
    let way = Way::to(socks.addr()).await;
    way.gate.add_permits(1);
    let mut config = token_config(&url, &directories[0], &path);
    config.directories.push(AnnouncedDirectory {
        location: location(&directories[1]),
        id: directories[1].directory().id,
    });
    config.directory_outbound = Outbound::IsolatingProxy(way.address);
    let bridge = Bridge::start(config).await.unwrap();
    let tunnel =
        BridgeTunnel::new(bridge.announcement(), Outbound::Direct, 8, WAIT).with_token(token);
    let mut config = onion_config(&directories[0], Some(tunnel));
    config.directories.push(directories[1].directory());
    // The client is a program of its own: what it has not done when it ends is never done.
    tokio::task::block_in_place(|| {
        let program = tokio::runtime::Runtime::new().unwrap();
        program.block_on(async {
            let channel =
                OnionChannel::connect(NickIdentity::generate(), config, &Outbound::Direct)
                    .await
                    .unwrap();
            until("one session open, one asked for", || bridge.sessions() == 2).await;
            channel.shutdown().await;
        });
    });
    until("both sessions ended", || bridge.sessions() == 0).await;
    assert_eq!(spent(&path), 1);
}

/// How many lines the log of the tokens file `tokens` has: the sessions a bridge spent from it, and those given back.
fn spent(tokens: &std::path::Path) -> usize {
    let mut log = tokens.as_os_str().to_owned();
    log.push(".spent");
    std::fs::read_to_string(log)
        .unwrap()
        .lines()
        .filter(|line| !line.is_empty())
        .count()
}

#[tokio::test]
async fn a_token_pays_for_the_sessions_that_open_and_nothing_else_is_answered() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let minted = token::mint(&path, 2, 2).unwrap();
    let (a, b) = (minted[0].as_str(), minted[1].as_str());
    let config = token_config(&url, &directory, &path);
    let bridge = Bridge::start(config.clone()).await.unwrap();
    assert_eq!(bridge.announcement().admission, Admission::Token);
    let key = bridge.announcement().bridge;
    let here = location(&directory);

    // Work instead of a token, a token it did not issue, or one written otherwise: no answer, nothing spent.
    for admission in ["pow".to_string(), "cd".repeat(32), a.to_uppercase()] {
        let identity = NickIdentity::generate();
        let mut raw = Raw::connect(&url, key).await;
        raw.admission = admission;
        raw.send_open(&here, &identity, identity.nick(), 8, false, unix_now())
            .await;
        assert!(raw.silence().await, "an open without a token was answered");
    }

    // A refusal costs nothing; the same `open` again is not answered.
    let mut raw = Raw::connect(&url, key).await;
    raw.admission = a.to_string();
    assert_eq!(
        raw.open("elsewhere.onion:5222", &NickIdentity::generate(), 0)
            .await,
        Body::Close(Close::Refused)
    );
    raw.resend().await;
    assert!(raw.silence().await, "a replayed open was answered");
    assert_eq!(spent(&path), 0);

    // Each session that opens costs one; a token with none left is not answered.
    for _ in 0..2 {
        let mut raw = Raw::connect(&url, key).await;
        raw.admission = a.to_string();
        raw.start(&directory, &NickIdentity::generate()).await;
    }
    assert_eq!((bridge.sessions(), spent(&path)), (2, 2));
    let identity = NickIdentity::generate();
    let mut raw = Raw::connect(&url, key).await;
    raw.admission = a.to_string();
    raw.send_open(&here, &identity, identity.nick(), 0, false, unix_now())
        .await;
    assert!(raw.silence().await, "a spent token was answered");

    // Another token pays for itself; one minted while the bridge runs counts from its first use.
    let mut raw = Raw::connect(&url, key).await;
    raw.admission = b.to_string();
    assert_eq!(
        raw.open(&here, &NickIdentity::generate(), 0).await,
        Body::Opened
    );
    let later = token::mint(&path, 1, 1).unwrap();
    let mut raw = Raw::connect(&url, key).await;
    raw.admission = later[0].as_str().to_string();
    assert_eq!(
        raw.open(&here, &NickIdentity::generate(), 0).await,
        Body::Opened
    );
    assert_eq!(spent(&path), 4);

    // Restarted, the bridge reads the last minutes' wraps from its relay again: the `open`s it spent on spend
    // nothing twice, and the tokens keep what they had left.
    drop(bridge);
    let bridge = loop {
        match Bridge::start(config.clone()).await {
            Ok(bridge) => break bridge,
            // The stopped bridge lets its tokens go as its task ends.
            Err(why) if why.contains("another bridge") => {
                tokio::time::sleep(Duration::from_millis(100)).await
            }
            Err(why) => panic!("{why}"),
        }
    };
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!((bridge.sessions(), spent(&path)), (0, 4));
    let mut raw = Raw::connect(&url, key).await;
    raw.admission = b.to_string();
    assert_eq!(
        raw.open(&here, &NickIdentity::generate(), 0).await,
        Body::Opened
    );
    assert_eq!(spent(&path), 5);

    // One bridge to a tokens file, and none without one.
    let why = Bridge::start(token_config(&url, &directory, &path))
        .await
        .unwrap_err();
    assert!(why.contains("another bridge"), "{why}");
    let mut config = token_config(&url, &directory, &path);
    config.tokens = None;
    assert!(Bridge::start(config).await.is_err());
}

#[tokio::test]
async fn a_token_pays_only_once_the_directory_is_reached() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    // A directory the bridge announces and cannot reach: nothing listens there.
    let gone = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("127.0.0.1:{}", listener.local_addr().unwrap().port())
    };
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let token = token::mint(&path, 1, 1).unwrap().remove(0);
    let mut config = token_config(&url, &directory, &path);
    config.directories.push(AnnouncedDirectory {
        location: gone.clone(),
        id: None,
    });
    let bridge = Bridge::start(config).await.unwrap();
    let key = bridge.announcement().bridge;

    // Its one session is held while the bridge tries, and given back each time.
    for _ in 0..2 {
        let mut raw = Raw::connect(&url, key).await;
        raw.admission = token.as_str().to_string();
        assert_eq!(
            raw.open(&gone, &NickIdentity::generate(), 0).await,
            Body::Close(Close::Directory)
        );
        until("the session ends", || bridge.sessions() == 0).await;
    }
    assert_eq!(spent(&path), 0);
    let mut raw = Raw::connect(&url, key).await;
    raw.admission = token.as_str().to_string();
    raw.start(&directory, &NickIdentity::generate()).await;
    assert_eq!((bridge.sessions(), spent(&path)), (1, 1));
}

#[tokio::test]
async fn a_token_makes_only_so_many_opens_at_a_time() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let minted = token::mint(&path, 2, 1).unwrap();
    let bridge = Bridge::start(token_config(&url, &directory, &path))
        .await
        .unwrap();
    let key = bridge.announcement().bridge;

    // Refusals cost a token nothing, but past sixteen `open`s in ten minutes it is not answered.
    for _ in 0..16 {
        let mut raw = Raw::connect(&url, key).await;
        raw.admission = minted[0].as_str().to_string();
        assert_eq!(
            raw.open("elsewhere.onion:5222", &NickIdentity::generate(), 0)
                .await,
            Body::Close(Close::Refused)
        );
    }
    let mut raw = Raw::connect(&url, key).await;
    raw.admission = minted[0].as_str().to_string();
    let identity = NickIdentity::generate();
    raw.send_open(
        &location(&directory),
        &identity,
        identity.nick(),
        0,
        false,
        unix_now(),
    )
    .await;
    assert!(raw.silence().await, "a seventeenth open was answered");
    // Another token is not held back by it.
    let mut raw = Raw::connect(&url, key).await;
    raw.admission = minted[1].as_str().to_string();
    raw.start(&directory, &NickIdentity::generate()).await;
    assert_eq!(spent(&path), 1);
}

#[tokio::test]
async fn the_tunnel_pays_only_the_bridge_its_token_is_for() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start(NETWORK, None).await;
    let scratch = Scratch::new();
    let path = scratch.0.join("tokens");
    let minted = token::mint(&path, 1, 1).unwrap();
    let bridge = Bridge::start(token_config(&url, &directory, &path))
        .await
        .unwrap();
    let announcement = bridge.announcement().clone();
    let identity = NickIdentity::generate();
    let place = directory.directory();

    // Without a token for this bridge, the tunnel sends it nothing.
    let others = [(Keys::generate().public_key(), minted[0].clone())];
    for bridges in [
        Bridges::new(
            std::slice::from_ref(&announcement),
            Outbound::Direct,
            8,
            WAIT,
        ),
        Bridges::new(
            std::slice::from_ref(&announcement),
            Outbound::Direct,
            8,
            WAIT,
        )
        .with_tokens(&others),
    ] {
        let why = match vortex_ng_onion::Tunnel::open(&bridges, &place, &identity, NETWORK, 0).await
        {
            Ok(_) => panic!("a session opened without a token"),
            Err(why) => why,
        };
        assert!(why.contains("none was given"), "{why}");
    }
    assert_eq!(spent(&path), 0);

    // With its own, the nick reaches the directory through it.
    let tunnel =
        BridgeTunnel::new(&announcement, Outbound::Direct, 8, WAIT).with_token(minted[0].clone());
    let _channel = OnionChannel::connect(
        identity,
        onion_config(&directory, Some(tunnel)),
        &Outbound::Direct,
    )
    .await
    .unwrap();
    until("the nick on the directory", || directory.nicks().len() == 1).await;
    assert_eq!((bridge.sessions(), spent(&path)), (1, 1));
}
