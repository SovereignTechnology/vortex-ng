//! The onion channel against directory nodes in memory.

use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};
use vortex_ng_core::bitcoin::secp256k1::Secp256k1;
use vortex_ng_core::line::sign_line;
use vortex_ng_core::protocol::NOSTR_HOSTID;

use super::*;
use crate::testing::{TestDirectory, TestPeer};

const WAIT: Duration = Duration::from_secs(5);

fn config(directories: &[&TestDirectory], network: &str) -> OnionConfig {
    OnionConfig {
        directories: directories.iter().map(|d| d.directory()).collect(),
        network: network.to_string(),
        timeout: Duration::from_secs(5),
        peers: PeerPolicy::Relay,
        serve: Serve::None,
        tunnel: None,
    }
}

async fn join(directories: &[&TestDirectory]) -> OnionChannel {
    OnionChannel::connect(
        NickIdentity::generate(),
        config(directories, "regtest"),
        &Outbound::Direct,
    )
    .await
    .unwrap()
}

/// Wait until every directory has `count` peers connected (connections finish in the background).
async fn settled(directories: &[&TestDirectory], count: usize) {
    for _ in 0..100 {
        if directories.iter().all(|d| d.nicks().len() >= count) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the peers did not all connect");
}

#[tokio::test]
async fn a_round_trip_through_a_directory() {
    let directory = TestDirectory::start("regtest", None).await;
    let mut maker = join(&[&directory]).await;
    let mut taker = join(&[&directory]).await;
    settled(&[&directory], 2).await;
    maker.listen(false, true).await.unwrap();
    taker.listen(true, false).await.unwrap();

    // The taker's public request reaches the maker; its route leads back.
    taker.ask_orderbook().await.unwrap();
    let Next::Message(Incoming::Public {
        nick,
        commands,
        route,
    }) = maker.receive(WAIT).await
    else {
        panic!("the request")
    };
    assert_eq!(
        (nick.as_str(), commands),
        (taker.nick(), vec![Command::Orderbook])
    );
    // A private answer, signed for the onion channel, verified on arrival.
    maker
        .send_private(&route, taker.nick(), "sw0absoffer", "0 10000 100000 0 500")
        .await
        .unwrap();
    let Next::Message(Incoming::Private { msg, .. }) = taker.receive(WAIT).await else {
        panic!("the answer")
    };
    assert_eq!(
        (msg.from.as_str(), msg.command.as_str()),
        (maker.nick(), "sw0absoffer")
    );

    // Public offers, and their withdrawal (seen by a peer that listens to public messages too).
    taker.listen(true, true).await.unwrap();
    let offer = Offer::parse("sw0absoffer", "0 10000 100000 0 500").unwrap();
    maker
        .announce_offers(Pit::Sw0, std::slice::from_ref(&offer))
        .await
        .unwrap();
    let Next::Message(Incoming::Offers { nick, offers, .. }) = taker.receive(WAIT).await else {
        panic!("the offers")
    };
    assert_eq!((nick.as_str(), offers), (maker.nick(), vec![offer]));
    maker.withdraw_offers(Pit::Sw0).await.unwrap();
    let Next::Message(Incoming::Public { commands, .. }) = taker.receive(WAIT).await else {
        panic!("the cancel")
    };
    assert_eq!(commands, vec![Command::Cancel(0)]);
    // A channel that relays lines vouches for nobody.
    assert!(!maker.authenticates(&route));
    assert!(matches!(
        maker.receive(Duration::from_millis(200)).await,
        Next::Timeout
    ));
}

#[tokio::test]
async fn copies_from_other_directories_and_foreign_lines_are_dropped() {
    let (one, two) = (
        TestDirectory::start("regtest", None).await,
        TestDirectory::start("regtest", None).await,
    );
    let mut taker = join(&[&one, &two]).await;
    taker.listen(true, true).await.unwrap();
    settled(&[&one, &two], 1).await;
    let maker = NickIdentity::generate();
    let secp = Secp256k1::signing_only();
    let line = |to: &str, hostid: &str| {
        sign_line(
            &secp,
            maker.secret(),
            to,
            "pubkey",
            &"ab".repeat(32),
            hostid,
        )
        .unwrap()
    };
    // The same line from both directories arrives once.
    let good = line(taker.nick(), ONION_HOSTID);
    assert!(one.send(taker.nick(), PRIVMSG, &good));
    assert!(two.send(taker.nick(), PRIVMSG, &good));
    assert!(matches!(
        taker.receive(WAIT).await,
        Next::Message(Incoming::Private { .. })
    ));
    // A line signed for another channel, one addressed to someone else, and a public line claiming our
    // own nick are not messages.
    assert!(one.send(taker.nick(), PRIVMSG, &line(taker.nick(), NOSTR_HOSTID)));
    assert!(one.send(
        taker.nick(),
        PRIVMSG,
        &line("J5someoneElseOOOO", ONION_HOSTID)
    ));
    assert!(one.send(
        taker.nick(),
        PUBMSG,
        &public_line(taker.nick(), "!orderbook")
    ));
    assert!(matches!(
        taker.receive(Duration::from_millis(300)).await,
        Next::Timeout
    ));
}

#[tokio::test]
async fn nick_authentication_and_pings() {
    let directory = TestDirectory::start("regtest", Some("test-directory:5222")).await;
    let channel = join(&[&directory]).await;
    settled(&[&directory], 1).await;
    assert_eq!(directory.verified(), vec![channel.nick().to_string()]);
    directory.ping_all();
    for _ in 0..100 {
        if directory.pongs() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(directory.pongs(), 1);
    assert_eq!(channel.connected(), 1);
}

#[tokio::test]
async fn refusals_at_connection() {
    let directory = TestDirectory::start("regtest", None).await;
    // Another network.
    let refused = OnionChannel::connect(
        NickIdentity::generate(),
        config(&[&directory], "signet"),
        &Outbound::Direct,
    )
    .await;
    assert!(refused.is_err());
    // A nick already connected (JoinMarket-NG's directory keeps the first).
    let identity = NickIdentity::generate();
    let _first = OnionChannel::connect(
        identity.clone(),
        config(&[&directory], "regtest"),
        &Outbound::Direct,
    )
    .await
    .unwrap();
    let second = OnionChannel::connect(
        identity,
        config(&[&directory], "regtest"),
        &Outbound::Direct,
    )
    .await;
    assert!(second.is_err());
    // No directories.
    let none = OnionChannel::connect(
        NickIdentity::generate(),
        config(&[], "regtest"),
        &Outbound::Direct,
    )
    .await;
    assert!(matches!(none, Err(ChannelError::Invalid(_))));
}

#[tokio::test]
async fn an_unlinked_line_comes_from_a_stranger() {
    let directory = TestDirectory::start("regtest", None).await;
    let maker = join(&[&directory]).await;
    let mut watcher = join(&[&directory]).await;
    watcher.listen(false, true).await.unwrap();
    settled(&[&directory], 2).await;
    let commitment = "cd".repeat(32);
    maker
        .publish_unlinked(&format!("!hp2 {commitment}"))
        .await
        .unwrap();
    let Next::Message(Incoming::Public { nick, commands, .. }) = watcher.receive(WAIT).await else {
        panic!("the commitment")
    };
    assert_ne!(nick, maker.nick());
    assert!(matches!(commands.as_slice(), [Command::Hp2(_)]));
}

/// A tunnel to loopback directories whose task, once both ends are done, waits for `release` before it ends and
/// closes the channel's stream, as a bridge session's task does while it still carries a line to the relays. It has
/// finished once it is released, too.
#[derive(Debug)]
struct Stalling {
    release: tokio::sync::watch::Receiver<bool>,
}

impl Tunnel for Stalling {
    fn open<'a>(
        &'a self,
        directory: &'a Directory,
        _identity: &'a NickIdentity,
        _network: &'a str,
        _route: usize,
    ) -> TunnelFuture<'a> {
        Box::pin(async move {
            let conn = tokio::net::TcpStream::connect((directory.host.as_str(), directory.port))
                .await
                .map_err(|e| e.to_string())?;
            let (ours, theirs) = tokio::io::duplex(4096);
            let mut release = self.release.clone();
            tokio::spawn(async move {
                // Each way copied on its own: the channel's end stays open after the directory's closes, until
                // the task ends.
                let (mut from_channel, mut to_channel) = tokio::io::split(theirs);
                let (mut from_directory, mut to_directory) = conn.into_split();
                let up = async {
                    let _ = tokio::io::copy(&mut from_channel, &mut to_directory).await;
                    let _ = to_directory.shutdown().await;
                };
                let down = tokio::io::copy(&mut from_directory, &mut to_channel);
                let _ = tokio::join!(up, down);
                let _ = release.wait_for(|go| *go).await;
            });
            let stream: BoxedStream = Box::new(ours);
            Ok(stream)
        })
    }

    fn finish(&self) -> TunnelEnd<'_> {
        let mut release = self.release.clone();
        Box::pin(async move {
            let _ = release.wait_for(|go| *go).await;
        })
    }
}

#[tokio::test]
async fn a_channel_that_stops_or_does_not_start_waits_for_its_tunnel_but_not_for_ever() {
    let directory = TestDirectory::start("regtest", None).await;
    for (starts, finishes) in [(true, true), (true, false), (false, true), (false, false)] {
        let (release, stalled) = tokio::sync::watch::channel(false);
        let mut cfg = config(&[&directory], "regtest");
        cfg.tunnel = Some(Arc::new(Stalling { release: stalled }));
        if !starts {
            // Nobody listens there.
            cfg.directories[0].port = 1;
        }
        let connect = OnionChannel::connect(NickIdentity::generate(), cfg, &Outbound::Direct);
        let released = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if finishes {
                release.send(true).unwrap();
            }
        };
        let started = if starts {
            let maker = connect.await.unwrap();
            let started = Instant::now();
            tokio::join!(maker.shutdown(), released);
            started
        } else {
            let started = Instant::now();
            let (connected, ()) = tokio::join!(connect, released);
            assert!(connected.is_err());
            started
        };
        let (least, most) = if finishes { (1, 4) } else { (5, 9) };
        let took = started.elapsed();
        assert!(took >= Duration::from_secs(least), "{took:?}");
        assert!(took < Duration::from_secs(most), "{took:?}");
    }
}

/// Something that a task does in one go, with no point at which it could be stopped, once `go` is set.
#[derive(Debug, Default)]
struct InOneGo {
    /// The task has come to it.
    opening: AtomicBool,
    go: AtomicBool,
    /// What a tunnel has open because of it, and whether that has come to its end.
    running: tokio::sync::watch::Sender<usize>,
    told: AtomicBool,
}

impl InOneGo {
    fn hold(&self) {
        self.opening.store(true, Ordering::SeqCst);
        for _ in 0..1_000 {
            if self.go.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn end(&self) {
        self.told.store(true, Ordering::SeqCst);
        self.running.send_modify(|n| *n -= 1);
    }

    /// The task has come to it.
    async fn reached(&self) {
        while !self.opening.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// `go`, a little later.
    async fn goes(&self) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.go.store(true, Ordering::SeqCst);
    }
}

/// A stream that holds its reader up when the first bytes come, and that is running until it is dropped.
struct Held {
    conn: tokio::net::TcpStream,
    state: Arc<InOneGo>,
}

impl AsyncRead for Held {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let read = Pin::new(&mut self.conn).poll_read(cx, buf);
        if read.is_ready() {
            self.state.hold();
        }
        read
    }
}

impl AsyncWrite for Held {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.conn).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.conn).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.conn).poll_shutdown(cx)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.state.end();
    }
}

/// A tunnel that opens a stream to port 1 in one go: its task then has something to tell the other end. A stream to
/// port `held` is a [`Held`] one.
#[derive(Debug)]
struct Late {
    state: Arc<InOneGo>,
    held: u16,
}

impl Tunnel for Late {
    fn open<'a>(
        &'a self,
        directory: &'a Directory,
        _identity: &'a NickIdentity,
        _network: &'a str,
        _route: usize,
    ) -> TunnelFuture<'a> {
        Box::pin(async move {
            let state = Arc::clone(&self.state);
            if directory.port != 1 {
                let conn =
                    tokio::net::TcpStream::connect((directory.host.as_str(), directory.port))
                        .await
                        .map_err(|e| e.to_string())?;
                let stream: BoxedStream = if directory.port == self.held {
                    state.running.send_modify(|n| *n += 1);
                    Box::new(Held { conn, state })
                } else {
                    Box::new(conn)
                };
                return Ok(stream);
            }
            state.hold();
            state.running.send_modify(|n| *n += 1);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                state.end();
            });
            Err("nobody is there".into())
        })
    }

    fn finish(&self) -> TunnelEnd<'_> {
        let mut running = self.state.running.subscribe();
        Box::pin(async move {
            let _ = running.wait_for(|n| *n == 0).await;
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_stream_that_opens_while_the_channel_stops_is_waited_for_too() {
    let directory = TestDirectory::start("regtest", None).await;
    let mut cfg = config(&[&directory, &directory], "regtest");
    cfg.directories[1].port = 1;
    let state = Arc::new(InOneGo::default());
    cfg.tunnel = Some(Arc::new(Late {
        state: Arc::clone(&state),
        held: 0,
    }));
    let maker = OnionChannel::connect(NickIdentity::generate(), cfg, &Outbound::Direct)
        .await
        .unwrap();
    state.reached().await;
    tokio::join!(maker.shutdown(), state.goes());
    assert!(state.told.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_directory_that_accepts_us_while_the_channel_stops_keeps_no_stream_open() {
    let first = TestDirectory::start("regtest", None).await;
    let second = TestDirectory::start("regtest", None).await;
    let mut cfg = config(&[&first, &second], "regtest");
    let state = Arc::new(InOneGo::default());
    cfg.tunnel = Some(Arc::new(Late {
        state: Arc::clone(&state),
        held: second.directory().port,
    }));
    let maker = OnionChannel::connect(NickIdentity::generate(), cfg, &Outbound::Direct)
        .await
        .unwrap();
    // The second directory has answered, and we are about to read it.
    state.reached().await;
    let started = Instant::now();
    tokio::join!(maker.shutdown(), state.goes());
    let took = started.elapsed();
    assert!(state.told.load(Ordering::SeqCst), "the stream is open");
    assert!(took < Duration::from_secs(4), "{took:?}");
}

#[tokio::test]
async fn a_tunneled_publication_keeps_its_place_until_the_tunnel_is_done() {
    let directory = TestDirectory::start("regtest", None).await;
    let (release, stalled) = tokio::sync::watch::channel(false);
    let mut cfg = config(&[&directory], "regtest");
    cfg.tunnel = Some(Arc::new(Stalling { release: stalled }));
    let maker = OnionChannel::connect(NickIdentity::generate(), cfg, &Outbound::Direct)
        .await
        .unwrap();
    settled(&[&directory], 1).await;
    let line = format!("!hp2 {}", "cd".repeat(32));
    for _ in 0..MAX_UNLINKED {
        maker.publish_unlinked(&line).await.unwrap();
    }
    // Every line reached the directory, and its throwaway nick left; the tunnel's tasks have not ended.
    let published = || {
        directory
            .received()
            .iter()
            .filter(|(_, kind, l)| *kind == PUBMSG && l.ends_with(&line))
            .count()
    };
    assert!(eventually(|| published() == MAX_UNLINKED && directory.nicks().len() == 1).await);
    // Every place is taken: as many lines again wait for one, and the next is refused. None goes meanwhile.
    for _ in 0..MAX_UNLINKED {
        maker.publish_unlinked(&line).await.unwrap();
    }
    assert!(maker.publish_unlinked(&line).await.is_err());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(published(), MAX_UNLINKED);
    // Once the tunnel's tasks end, the places are free again: the lines that waited go, and so does a new one.
    release.send(true).unwrap();
    assert!(eventually(|| published() == 2 * MAX_UNLINKED).await);
    maker.publish_unlinked(&line).await.unwrap();
    assert!(eventually(|| published() == 2 * MAX_UNLINKED + 1).await);
}

#[tokio::test]
async fn a_line_still_waiting_when_the_channel_stops_never_goes() {
    let directory = TestDirectory::start("regtest", None).await;
    let (release, stalled) = tokio::sync::watch::channel(false);
    let mut cfg = config(&[&directory], "regtest");
    cfg.tunnel = Some(Arc::new(Stalling { release: stalled }));
    let maker = OnionChannel::connect(NickIdentity::generate(), cfg, &Outbound::Direct)
        .await
        .unwrap();
    settled(&[&directory], 1).await;
    let line = format!("!hp2 {}", "cd".repeat(32));
    let published = || {
        directory
            .received()
            .iter()
            .filter(|(_, kind, l)| *kind == PUBMSG && l.ends_with(&line))
            .count()
    };
    for _ in 0..MAX_UNLINKED {
        maker.publish_unlinked(&line).await.unwrap();
    }
    assert!(eventually(|| published() == MAX_UNLINKED).await);
    // One more waits for a place; the channel stops; then the places come free. The lines under way finished,
    // and the one waiting does not start.
    maker.publish_unlinked(&line).await.unwrap();
    maker.shutdown().await;
    release.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(published(), MAX_UNLINKED);
}

#[tokio::test]
async fn lines_are_bounded() {
    let long = format!("{}\n", "x".repeat(wire::MAX_RECEIVE_LINE + 10));
    let mut reader = BufReader::new(long.as_bytes());
    assert!(read_line(&mut reader).await.is_err());
    let mut reader = BufReader::new(&b"{\"type\":687,\"line\":\"x\"}\r\n"[..]);
    assert_eq!(read_line(&mut reader).await.unwrap(), (PUBMSG, "x".into()));
    let mut reader = BufReader::new(&b"{\"type\":687,\"line\":\"cut"[..]);
    assert!(read_line(&mut reader).await.is_err());
    assert_eq!(
        Directory::parse("abc.onion"),
        Some(Directory {
            host: "abc.onion".into(),
            port: DIRECTORY_PORT,
            id: None,
        })
    );
    assert_eq!(
        Directory::parse("127.0.0.1:7000").map(|d| d.port),
        Some(7000)
    );
    assert_eq!(Directory::parse("bad host:1"), None);
}

#[test]
fn a_directory_may_be_given_its_identity() {
    let given = Directory::parse_with_id("127.0.0.1:7000#dir.test:5222").unwrap();
    assert_eq!(
        (given.host.as_str(), given.port, given.id.as_deref()),
        ("127.0.0.1", 7000, Some("dir.test:5222"))
    );
    assert_eq!(
        Directory::parse_with_id("127.0.0.1:7000"),
        Directory::parse("127.0.0.1:7000")
    );
    // An onion's identity is its name; one given for it, an empty one or one with a space is refused.
    let onion = format!("{}.onion:5222", "a".repeat(56));
    assert!(Directory::parse(&onion).unwrap().id.is_some());
    assert_eq!(Directory::parse_with_id(&format!("{onion}#other")), None);
    assert_eq!(Directory::parse_with_id("127.0.0.1:7000#"), None);
    assert_eq!(Directory::parse_with_id("127.0.0.1:7000#a b"), None);
    assert_eq!(
        Directory::parse_with_id(&format!("127.0.0.1:7000#{}", "i".repeat(256))),
        None
    );
    // `Directory::parse`, which reads announced locations, takes no identity.
    assert_eq!(Directory::parse("127.0.0.1:7000#dir.test:5222"), None);
}

/// Wait until `check` holds (connections and forwarding finish in the background).
async fn eventually(check: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    false
}

/// A taker channel that may connect to loopback peers, with a route to `maker` learned from a private line
/// the directory relayed (and, before it, the directory's peer list naming where `maker` serves, as
/// joinmarket-clientserver's directories send when they relay a line).
async fn taker_with_route(
    directory: &TestDirectory,
    maker: &NickIdentity,
    location: Option<String>,
) -> (OnionChannel, OnionRoute) {
    taker_through(
        directory,
        maker,
        location,
        PeerPolicy::Local,
        &Outbound::Direct,
    )
    .await
}

/// [`taker_with_route`], with its own peer policy and way out.
async fn taker_through(
    directory: &TestDirectory,
    maker: &NickIdentity,
    location: Option<String>,
    peers: PeerPolicy,
    outbound: &Outbound,
) -> (OnionChannel, OnionRoute) {
    let mut cfg = config(&[directory], "regtest");
    cfg.peers = peers;
    let mut taker = OnionChannel::connect(NickIdentity::generate(), cfg, outbound)
        .await
        .unwrap();
    taker.listen(true, false).await.unwrap();
    settled(&[directory], 1).await;
    if let Some(location) = location {
        assert!(directory.send(
            taker.nick(),
            PEERLIST,
            &format!("{};{location}", maker.nick())
        ));
    }
    let offer = sign_line(
        &Secp256k1::signing_only(),
        maker.secret(),
        taker.nick(),
        "sw0absoffer",
        "0 10000 100000 0 500",
        ONION_HOSTID,
    )
    .unwrap();
    assert!(directory.send(taker.nick(), PRIVMSG, &offer));
    let Next::Message(Incoming::Private { route, .. }) = taker.receive(WAIT).await else {
        panic!("the offer")
    };
    (taker, route)
}

#[tokio::test]
async fn a_chosen_maker_is_reached_directly() {
    // joinmarket-clientserver's maker accepts a handshake silently; JoinMarket-NG's answers it.
    for answer in [false, true] {
        let directory = TestDirectory::start("regtest", None).await;
        let maker = NickIdentity::generate();
        let peer = TestPeer::start("regtest", maker.nick(), answer).await;
        let (mut taker, route) = taker_with_route(&directory, &maker, Some(peer.location())).await;
        taker
            .prepare(&[(maker.nick().to_string(), route.clone())])
            .await;
        let handshakes = peer.handshakes();
        assert_eq!(handshakes.len(), 1, "answer {answer}");
        assert!(
            handshakes[0].contains(taker.nick()) && handshakes[0].contains("NOT-SERVING-ONION")
        );

        // The round's lines go over the direct connection; the directory never sees them.
        taker
            .send_private(&route, maker.nick(), "fill", "0 50000 abc")
            .await
            .unwrap();
        let fill = format!("{}!{}!fill ", taker.nick(), maker.nick());
        assert!(
            eventually(|| peer
                .received()
                .iter()
                .any(|(kind, line)| *kind == PRIVMSG && line.starts_with(&fill)))
            .await
        );
        assert!(
            !directory
                .received()
                .iter()
                .any(|(_, _, line)| line.contains("!fill "))
        );

        // Only the maker's own lines count on its connection.
        let secp = Secp256k1::signing_only();
        let stranger = NickIdentity::generate();
        let foreign = sign_line(
            &secp,
            stranger.secret(),
            taker.nick(),
            "pubkey",
            &"ab".repeat(32),
            ONION_HOSTID,
        )
        .unwrap();
        let answer_line = sign_line(
            &secp,
            maker.secret(),
            taker.nick(),
            "pubkey",
            &"cd".repeat(32),
            ONION_HOSTID,
        )
        .unwrap();
        assert!(peer.send(PRIVMSG, &foreign));
        assert!(peer.send(PRIVMSG, &answer_line));
        let Next::Message(Incoming::Private { msg, .. }) = taker.receive(WAIT).await else {
            panic!("the maker's answer")
        };
        assert_eq!(
            (msg.from.as_str(), msg.command.as_str()),
            (maker.nick(), "pubkey")
        );
        assert!(matches!(
            taker.receive(Duration::from_millis(300)).await,
            Next::Timeout
        ));
    }
}

#[tokio::test]
async fn without_a_direct_way_lines_go_by_the_directory() {
    let directory = TestDirectory::start("regtest", None).await;
    let maker = NickIdentity::generate();
    // Where nobody listens; named only in answer to GETPEERLIST, as JoinMarket-NG's directories do.
    let closed = {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    directory.set_peerlist(&[format!("{};127.0.0.1:{closed}", maker.nick())]);
    let (taker, route) = taker_with_route(&directory, &maker, None).await;
    taker
        .prepare(&[(maker.nick().to_string(), route.clone())])
        .await;
    assert!(
        directory
            .received()
            .iter()
            .any(|(from, kind, _)| from == taker.nick() && *kind == GETPEERLIST)
    );
    taker
        .send_private(&route, maker.nick(), "fill", "0 50000 abc")
        .await
        .unwrap();
    assert!(
        eventually(|| directory
            .received()
            .iter()
            .any(|(_, kind, line)| *kind == PRIVMSG && line.contains("!fill ")))
        .await
    );
}

#[tokio::test]
async fn when_a_direct_connection_drops_the_lines_go_by_the_directory() {
    let directory = TestDirectory::start("regtest", None).await;
    let maker = NickIdentity::generate();
    let peer = TestPeer::start("regtest", maker.nick(), true).await;
    let (taker, route) = taker_with_route(&directory, &maker, Some(peer.location())).await;
    taker
        .prepare(&[(maker.nick().to_string(), route.clone())])
        .await;
    taker
        .send_private(&route, maker.nick(), "fill", "0 50000 abc")
        .await
        .unwrap();
    let fill = format!("{}!{}!fill ", taker.nick(), maker.nick());
    assert!(
        eventually(|| peer
            .received()
            .iter()
            .any(|(kind, line)| *kind == PRIVMSG && line.starts_with(&fill)))
        .await
    );

    // The maker hangs up in the middle of the round: the rest of it goes by the directory.
    peer.hang_up();
    assert!(eventually(|| taker.shared.link(maker.nick()).is_none()).await);
    taker
        .send_private(&route, maker.nick(), "auth", "abc")
        .await
        .unwrap();
    assert!(
        eventually(|| directory
            .received()
            .iter()
            .any(|(from, kind, line)| from == taker.nick()
                && *kind == PRIVMSG
                && line.contains("!auth ")))
        .await
    );
    assert!(
        !directory
            .received()
            .iter()
            .any(|(_, _, line)| line.contains("!fill "))
    );
}

/// A maker that serves on loopback, connected to `directory`.
async fn serving_maker(directory: &TestDirectory, identity: NickIdentity) -> OnionChannel {
    let mut cfg = config(&[directory], "regtest");
    cfg.serve = Serve::Loopback;
    OnionChannel::connect(identity, cfg, &Outbound::Direct)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_serving_maker_is_reached_directly_both_ways() {
    let directory = TestDirectory::start("regtest", None).await;
    let identity = NickIdentity::generate();
    let mut maker = serving_maker(&directory, identity.clone()).await;
    maker.listen(false, true).await.unwrap();
    let location = maker.location().expect("a location").to_string();
    assert!(location.starts_with("127.0.0.1:"));
    let (mut taker, route) = taker_with_route(&directory, &identity, Some(location)).await;
    settled(&[&directory], 2).await;
    taker
        .prepare(&[(identity.nick().to_string(), route.clone())])
        .await;
    assert!(eventually(|| maker.direct() == 1 && taker.direct() == 1).await);

    // The taker's line reaches the maker on the connection, and the maker answers on it.
    taker
        .send_private(&route, identity.nick(), "fill", "0 50000 abc")
        .await
        .unwrap();
    let Next::Message(Incoming::Private { msg, route: back }) = maker.receive(WAIT).await else {
        panic!("the fill")
    };
    assert_eq!(
        (msg.from.as_str(), msg.command.as_str()),
        (taker.nick(), "fill")
    );
    maker
        .send_private(&back, taker.nick(), "pubkey", &"ab".repeat(32))
        .await
        .unwrap();
    let Next::Message(Incoming::Private { msg, .. }) = taker.receive(WAIT).await else {
        panic!("the answer")
    };
    assert_eq!(
        (msg.from.as_str(), msg.command.as_str()),
        (identity.nick(), "pubkey")
    );
    // The directory saw neither.
    assert!(
        !directory
            .received()
            .iter()
            .any(|(_, _, line)| line.contains("!fill ") || line.contains("!pubkey "))
    );
}

#[tokio::test]
async fn a_maker_serving_a_configured_onion_is_reached_through_the_proxy() {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use vortex_ng_channel::testing::AuthSocks;

    let directory = TestDirectory::start("regtest", None).await;
    let identity = NickIdentity::generate();
    let host = format!("{}.onion", "c".repeat(56));
    let free = || {
        let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    };
    // Only a v3 onion name and a real port will do.
    for (name, port) in [("example.com".to_string(), free()), (host.clone(), 0)] {
        let mut cfg = config(&[&directory], "regtest");
        cfg.serve = Serve::Onion { host: name, port };
        assert!(matches!(
            OnionChannel::connect(identity.clone(), cfg, &Outbound::Direct).await,
            Err(ChannelError::Invalid(_))
        ));
    }
    let port = free();
    let mut cfg = config(&[&directory], "regtest");
    cfg.serve = Serve::Onion {
        host: host.clone(),
        port,
    };
    let mut maker = OnionChannel::connect(identity.clone(), cfg, &Outbound::Direct)
        .await
        .unwrap();
    maker.listen(false, true).await.unwrap();
    let location = format!("{host}:{port}");
    assert_eq!(maker.location(), Some(location.as_str()));

    // The taker reaches the maker by its onion name, through the proxy, as through Tor.
    let proxy =
        AuthSocks::start_with_onions(HashMap::from([(host.clone(), Ipv4Addr::LOCALHOST.into())]))
            .await
            .unwrap();
    let (mut taker, route) = taker_through(
        &directory,
        &identity,
        Some(location.clone()),
        PeerPolicy::Onion,
        &Outbound::IsolatingProxy(proxy.addr()),
    )
    .await;
    settled(&[&directory], 2).await;
    taker
        .prepare(&[(identity.nick().to_string(), route.clone())])
        .await;
    assert!(eventually(|| maker.direct() == 1 && taker.direct() == 1).await);
    assert!(proxy.seen().iter().any(|(_, to)| *to == location));

    taker
        .send_private(&route, identity.nick(), "fill", "0 50000 abc")
        .await
        .unwrap();
    let Next::Message(Incoming::Private { msg, route: back }) = maker.receive(WAIT).await else {
        panic!("the fill")
    };
    assert_eq!(
        (msg.from.as_str(), msg.command.as_str()),
        (taker.nick(), "fill")
    );
    maker
        .send_private(&back, taker.nick(), "pubkey", &"ab".repeat(32))
        .await
        .unwrap();
    let Next::Message(Incoming::Private {
        msg,
        route: answered,
    }) = taker.receive(WAIT).await
    else {
        panic!("the answer")
    };
    assert_eq!(
        (msg.from.as_str(), msg.command.as_str()),
        (identity.nick(), "pubkey")
    );
    // A line on a direct connection came from the peer on the other end, in either direction; a line a
    // directory relayed can be any line it was ever handed. Neither route is authenticated: a directory chose
    // whom the taker connected to.
    assert!(taker.first_hand(&answered) && maker.first_hand(&back));
    assert!(!taker.first_hand(&route));
    assert!(!taker.authenticates(&answered) && !maker.authenticates(&back));
    assert!(
        !directory
            .received()
            .iter()
            .any(|(_, _, line)| line.contains("!fill ") || line.contains("!pubkey "))
    );
}

#[tokio::test]
async fn inbound_peers_are_held_to_their_handshake() {
    let directory = TestDirectory::start("regtest", None).await;
    let identity = NickIdentity::generate();
    let mut maker = serving_maker(&directory, identity.clone()).await;
    maker.listen(false, true).await.unwrap();
    let location = maker.location().unwrap().to_string();
    async fn say(stream: &mut TcpStream, kind: u64, line: &str) {
        let encoded = encode(kind, line).unwrap();
        stream.write_all(encoded.as_bytes()).await.unwrap();
    }
    // Another network, and our own nick: refused.
    let stranger = NickIdentity::generate();
    for hello in [
        wire::client_handshake(stranger.nick(), "signet", &[], None),
        wire::client_handshake(identity.nick(), "regtest", &[], None),
    ] {
        let mut conn = TcpStream::connect(&location).await.unwrap();
        say(&mut conn, HANDSHAKE, &hello).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(maker.direct(), 0);
    }
    // A valid handshake: a link, which carries only its own nick's lines.
    let mut conn = TcpStream::connect(&location).await.unwrap();
    say(
        &mut conn,
        HANDSHAKE,
        &wire::client_handshake(stranger.nick(), "regtest", &[], None),
    )
    .await;
    assert!(eventually(|| maker.direct() == 1).await);
    // The peer gets our handshake back, with where we serve.
    let mut reader = BufReader::new(&mut conn);
    let (kind, hello) = tokio::time::timeout(WAIT, read_line(&mut reader))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kind, HANDSHAKE);
    assert!(hello.contains(identity.nick()) && hello.contains(&location));
    let secp = Secp256k1::signing_only();
    let other = NickIdentity::generate();
    let foreign = sign_line(
        &secp,
        other.secret(),
        identity.nick(),
        "fill",
        "0 50000 abc",
        ONION_HOSTID,
    )
    .unwrap();
    let own = sign_line(
        &secp,
        stranger.secret(),
        identity.nick(),
        "fill",
        "0 50000 abc",
        ONION_HOSTID,
    )
    .unwrap();
    say(&mut conn, PRIVMSG, &foreign).await;
    say(&mut conn, PRIVMSG, &own).await;
    let Next::Message(Incoming::Private { msg, .. }) = maker.receive(WAIT).await else {
        panic!("the peer's own line")
    };
    assert_eq!(msg.from, stranger.nick());
    assert!(matches!(
        maker.receive(Duration::from_millis(300)).await,
        Next::Timeout
    ));
}

/// Whether the other side closes `conn` in time, with nothing said before.
async fn closed(conn: &mut (impl AsyncRead + Unpin), limit: Duration) -> bool {
    let read = tokio::time::timeout(limit, conn.read(&mut [0; 1])).await;
    matches!(read, Ok(Ok(0) | Err(_)))
}

/// The channel is just about to stop: whoever wants to start something waits for it, and finds it stopped. The thread
/// needs nothing of the runtime, whose own may be among those that wait.
fn about_to_stop<T: Send + 'static>(
    shared: &Arc<Shared>,
    meanwhile: impl FnOnce() -> T + Send + 'static,
) -> std::thread::JoinHandle<T> {
    let shared = Arc::clone(shared);
    let (hold, held) = std::sync::mpsc::channel();
    let stopping = std::thread::spawn(move || {
        let _starting = shared.starting.lock();
        hold.send(()).unwrap();
        let done = meanwhile();
        std::thread::sleep(Duration::from_millis(300));
        shared.stop.store(true, Ordering::SeqCst);
        done
    });
    held.recv().unwrap();
    stopping
}

fn no_link_task(channel: &OnionChannel) -> bool {
    channel.shared.link_tasks.lock().unwrap().is_empty()
}

/// A handshake may end while the channel stops: the connection does not start any more.
#[tokio::test]
async fn no_direct_connection_starts_while_the_channel_stops() {
    let directory = TestDirectory::start("regtest", None).await;
    let maker = serving_maker(&directory, NickIdentity::generate()).await;
    let stopping = about_to_stop(&maker.shared, || ());
    let peer = || NickIdentity::generate().nick().to_string();
    let mut starts = Vec::new();
    for via in [Via::Peer(peer()), Via::Inbound(0, peer())] {
        let (ours, theirs) = tokio::io::duplex(1024);
        let ours: BoxedStream = Box::new(ours);
        let (read, writer) = tokio::io::split(ours);
        let shared = Arc::clone(&maker.shared);
        let start = move || start_link(shared, via, BufReader::new(read), writer, None, None);
        starts.push((tokio::task::spawn_blocking(start), theirs));
    }
    for (start, mut theirs) in starts {
        start.await.unwrap();
        assert!(closed(&mut theirs, WAIT).await);
    }
    stopping.join().unwrap();
    assert_eq!(maker.shared.link_count(), 0);
    assert!(no_link_task(&maker));
}

/// A peer may connect while the channel stops: it is not taken any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_connects_while_the_channel_stops_is_not_taken() {
    let directory = TestDirectory::start("regtest", None).await;
    let maker = serving_maker(&directory, NickIdentity::generate()).await;
    let location = maker.location().unwrap().to_string();
    let connect = move || std::net::TcpStream::connect(location).unwrap();
    let conn = about_to_stop(&maker.shared, connect).join().unwrap();
    conn.set_nonblocking(true).unwrap();
    let mut conn = TcpStream::from_std(conn).unwrap();
    assert!(closed(&mut conn, WAIT).await);
    assert!(no_link_task(&maker));
}

/// Nor do we connect to a peer once the channel stops, and an attempt that is under way ends with the channel.
#[tokio::test]
async fn a_channel_that_stops_connects_to_no_peer() {
    let directory = TestDirectory::start("regtest", None).await;
    let maker = NickIdentity::generate();
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let location = listener.local_addr().unwrap().to_string();
    let (taker, route) = taker_with_route(&directory, &maker, Some(location)).await;
    let peers = [(maker.nick().to_string(), route)];
    // The peer hears our handshake and says nothing. The attempt would wait two seconds for its answer.
    let hears = async {
        let mut conn = BufReader::new(listener.accept().await.unwrap().0);
        assert_eq!(read_line(&mut conn).await.unwrap().0, HANDSHAKE);
        conn
    };
    let mut conn = tokio::select! {
        conn = hears => conn,
        () = taker.prepare(&peers) => panic!("it did not wait for the answer"),
    };
    let stopping = about_to_stop(&taker.shared, || ());
    let before = taker.shared.link_tasks.lock().unwrap().len();
    taker.prepare(&peers).await;
    assert_eq!(
        (before, taker.shared.link_tasks.lock().unwrap().len()),
        (1, 1)
    );
    stopping.join().unwrap();
    drop(taker);
    assert!(closed(&mut conn, Duration::from_secs(1)).await);
}

/// A stream whose other end takes nothing more once it is told so.
struct Jammed {
    conn: TcpStream,
    jam: Arc<Jam>,
}

#[derive(Debug, Default)]
struct Jam {
    takes_nothing: AtomicBool,
    closed: AtomicBool,
}

impl AsyncRead for Jammed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.conn).poll_read(cx, buf)
    }
}

impl AsyncWrite for Jammed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.jam.takes_nothing.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.conn).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.conn).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.conn).poll_shutdown(cx)
    }
}

impl Drop for Jammed {
    fn drop(&mut self) {
        self.jam.closed.store(true, Ordering::SeqCst);
    }
}

/// A tunnel of [`Jammed`] streams.
#[derive(Debug)]
struct Jams(Arc<Jam>);

impl Tunnel for Jams {
    fn open<'a>(
        &'a self,
        directory: &'a Directory,
        _identity: &'a NickIdentity,
        _network: &'a str,
        _route: usize,
    ) -> TunnelFuture<'a> {
        Box::pin(async move {
            let conn = TcpStream::connect((directory.host.as_str(), directory.port))
                .await
                .map_err(|e| e.to_string())?;
            let jam = Arc::clone(&self.0);
            let stream: BoxedStream = Box::new(Jammed { conn, jam });
            Ok(stream)
        })
    }

    fn finish(&self) -> TunnelEnd<'_> {
        Box::pin(async {})
    }
}

#[tokio::test]
async fn a_directory_that_takes_nothing_more_is_left_once_the_channel_has_stopped() {
    let directory = TestDirectory::start("regtest", None).await;
    let jam = Arc::new(Jam::default());
    let mut cfg = config(&[&directory], "regtest");
    cfg.tunnel = Some(Arc::new(Jams(Arc::clone(&jam))));
    let maker = OnionChannel::connect(NickIdentity::generate(), cfg, &Outbound::Direct)
        .await
        .unwrap();
    jam.takes_nothing.store(true, Ordering::SeqCst);
    maker.ask_orderbook().await.unwrap();
    // Long enough for the line to be under way when the channel stops.
    tokio::time::sleep(Duration::from_millis(200)).await;
    maker.shutdown().await;
    assert!(!jam.closed.load(Ordering::SeqCst));
    tokio::time::pause();
    tokio::time::sleep(LINK_WRITE + Duration::from_secs(1)).await;
    assert!(jam.closed.load(Ordering::SeqCst));
}

/// A connection to the maker at `location` that has said `who`'s handshake and heard the maker's.
async fn greeted(location: &str, who: &NickIdentity) -> BufReader<TcpStream> {
    let mut conn = BufReader::new(TcpStream::connect(location).await.unwrap());
    let hello = wire::client_handshake(who.nick(), "regtest", &[], None);
    let hello = encode(HANDSHAKE, &hello).unwrap();
    conn.get_mut().write_all(hello.as_bytes()).await.unwrap();
    let heard = tokio::time::timeout(WAIT, read_line(&mut conn)).await;
    let (kind, _) = heard.expect("no handshake").expect("no place");
    assert_eq!(kind, HANDSHAKE);
    conn
}

/// `who` says `!command body` to `maker` on `conn`, and the maker's channel hands it on.
async fn say_to(
    maker: &mut OnionChannel,
    conn: &mut BufReader<TcpStream>,
    who: &NickIdentity,
    command: &str,
) -> OnionRoute {
    let secp = Secp256k1::signing_only();
    let line = sign_line(
        &secp,
        who.secret(),
        maker.nick(),
        command,
        "0 50000 abc",
        ONION_HOSTID,
    );
    let line = encode(PRIVMSG, &line.unwrap()).unwrap();
    conn.get_mut().write_all(line.as_bytes()).await.unwrap();
    let Next::Message(Incoming::Private { msg, route }) = maker.receive(WAIT).await else {
        panic!("the !{command} did not arrive")
    };
    assert_eq!(
        (msg.from.as_str(), msg.command.as_str()),
        (who.nick(), command)
    );
    assert!(maker.first_hand(&route));
    route
}

#[tokio::test]
async fn strangers_cannot_hold_all_the_places_of_a_makers_onion() {
    let directory = TestDirectory::start("regtest", None).await;
    let mut maker = serving_maker(&directory, NickIdentity::generate()).await;
    maker.listen(false, true).await.unwrap();
    let location = maker.location().unwrap().to_string();
    // As many as there may be say their handshake and no more.
    let stranger = NickIdentity::generate();
    let mut strangers = Vec::new();
    for _ in 0..MAX_LINKS {
        strangers.push(greeted(&location, &stranger).await);
    }
    assert!(eventually(|| maker.direct() == MAX_LINKS).await);

    // As long as they are new, a taker is turned away, and before it has said anything.
    let mut conn = BufReader::new(TcpStream::connect(&location).await.unwrap());
    let heard = tokio::time::timeout(WAIT, read_line(&mut conn)).await;
    assert!(heard.expect("it was left waiting").is_err());

    // Then it gets in. It stays for as long as its round goes on, however many come after it.
    let room = Arc::clone(&maker.shared.room);
    time_passes(&room, LINK_KEPT);
    let taker = NickIdentity::generate();
    let mut conn = greeted(&location, &taker).await;
    for step in ["fill", "auth", "tx"] {
        let route = say_to(&mut maker, &mut conn, &taker, step).await;
        maker.keep(&route);
        // All the others have been there for longer.
        time_passes(&room, LINK_KEPT - WAIT);
        for _ in 1..MAX_LINKS {
            strangers.push(greeted(&location, &stranger).await);
        }
        time_passes(&room, WAIT);
    }
    say_to(&mut maker, &mut conn, &taker, "push").await;
    assert!(eventually(|| maker.direct() == MAX_LINKS).await);
}

#[tokio::test]
async fn a_connection_that_lost_its_place_is_gone_soon_however_slowly_it_is_read() {
    let directory = TestDirectory::start("regtest", None).await;
    let maker = join(&[&directory]).await;
    let (ours, mut theirs) = tokio::io::duplex(16);
    let stream: BoxedStream = Box::new(ours);
    let (read, writer) = tokio::io::split(stream);
    let place = maker.shared.room.enter().unwrap();
    let number = place.number;
    let via = Via::Inbound(number, NickIdentity::generate().nick().to_string());
    let shared = Arc::clone(&maker.shared);
    start_link(shared, via, BufReader::new(read), writer, None, Some(place));
    let queue = maker.shared.inbound.lock().unwrap()[&number].1.clone();
    for _ in 0..100 {
        queue.try_send("sixteen letters\n".to_string()).unwrap();
    }
    drop(queue);

    // The peer takes a line every twenty seconds. That is in time for each, for as long as it has its place.
    tokio::time::pause();
    let mut line = [0; 16];
    for _ in 0..5 {
        theirs.read_exact(&mut line).await.unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
    maker
        .shared
        .room
        .places
        .lock()
        .unwrap()
        .taken
        .remove(&number);
    // Cut after 30 seconds, it still finds a line at 40 and the end at 60. A cut at 60 would show at 80.
    let lost = tokio::time::Instant::now();
    while theirs.read_exact(&mut line).await.is_ok() {
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
    assert!(
        lost.elapsed() < Duration::from_secs(70),
        "{:?}",
        lost.elapsed()
    );
}

/// So much time goes by for the places of `room`.
fn time_passes(room: &Room, time: Duration) {
    for taken in room.places.lock().unwrap().taken.values_mut() {
        taken.kept_until -= time;
    }
}

/// Whether somebody else has got this place.
async fn lost(place: &mut Place) -> bool {
    let still_there = tokio::time::sleep(Duration::from_millis(50));
    place.during(still_there).await.is_none()
}

#[tokio::test]
async fn a_place_that_is_kept_is_given_to_nobody_else() {
    let room = Room::new(2, 3 * WAIT);
    let mut first = room.enter().unwrap();
    time_passes(&room, 2 * WAIT);
    let mut second = room.enter().unwrap();
    assert!(room.enter().is_none(), "both are new");
    // The first one is the only one that is kept no longer.
    time_passes(&room, WAIT);
    let mut third = room.enter().unwrap();
    assert!(lost(&mut first).await && !lost(&mut second).await);
    // When it ends, that frees nobody else's place.
    drop(first);
    assert!(room.enter().is_none(), "both are kept");
    // Kept once more, the second one stays, though it is older than the third.
    time_passes(&room, WAIT);
    room.keep(second.number);
    time_passes(&room, 2 * WAIT);
    let mut fourth = room.enter().unwrap();
    assert!(lost(&mut third).await && !lost(&mut second).await && !lost(&mut fourth).await);
    // Free again once whoever had it has gone.
    drop(second);
    assert!(room.enter().is_some());
    assert!(!lost(&mut fourth).await);
}

#[tokio::test]
async fn a_stranger_claiming_a_nick_gets_none_of_its_lines() {
    let directory = TestDirectory::start("regtest", None).await;
    let identity = NickIdentity::generate();
    let mut maker = serving_maker(&directory, identity.clone()).await;
    maker.listen(false, true).await.unwrap();
    let location = maker.location().unwrap().to_string();
    // The real taker, on the directory, with a route to the maker.
    let taker = NickIdentity::generate();
    let mut cfg = config(&[&directory], "regtest");
    cfg.peers = PeerPolicy::Relay;
    let taker_channel = OnionChannel::connect(taker.clone(), cfg, &Outbound::Direct)
        .await
        .unwrap();
    settled(&[&directory], 2).await;
    // A stranger connects to the maker claiming the taker's nick, and more than once: no place is held.
    let mut strangers = Vec::new();
    for _ in 0..2 {
        let mut conn = TcpStream::connect(&location).await.unwrap();
        let hello = encode(
            HANDSHAKE,
            &wire::client_handshake(taker.nick(), "regtest", &[], None),
        )
        .unwrap();
        conn.write_all(hello.as_bytes()).await.unwrap();
        strangers.push(conn);
    }
    assert!(eventually(|| maker.direct() == 2).await);
    // The taker's line comes by the directory, so the answer goes back by the directory.
    let fill = sign_line(
        &Secp256k1::signing_only(),
        taker.secret(),
        identity.nick(),
        "fill",
        "0 50000 abc",
        ONION_HOSTID,
    )
    .unwrap();
    assert!(directory.send(identity.nick(), PRIVMSG, &fill));
    let Next::Message(Incoming::Private { route, .. }) = maker.receive(WAIT).await else {
        panic!("the fill")
    };
    maker
        .send_private(&route, taker.nick(), "pubkey", &"ab".repeat(32))
        .await
        .unwrap();
    assert!(
        eventually(|| directory
            .received()
            .iter()
            .any(|(from, kind, line)| from == identity.nick()
                && *kind == PRIVMSG
                && line.contains("!pubkey ")))
        .await
    );
    // The strangers got our handshake and nothing else.
    for conn in &mut strangers {
        let mut reader = BufReader::new(conn);
        let (kind, _) = tokio::time::timeout(WAIT, read_line(&mut reader))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kind, HANDSHAKE);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), read_line(&mut reader))
                .await
                .is_err()
        );
    }
    drop(taker_channel);
}

#[tokio::test]
async fn only_the_directory_a_maker_answered_through_is_believed_about_it() {
    let honest = TestDirectory::start("regtest", None).await;
    let other = TestDirectory::start("regtest", None).await;
    let maker = NickIdentity::generate();
    let trap = TestPeer::start("regtest", maker.nick(), true).await;
    let mut cfg = config(&[&honest, &other], "regtest");
    cfg.peers = PeerPolicy::Local;
    let mut taker = OnionChannel::connect(NickIdentity::generate(), cfg, &Outbound::Direct)
        .await
        .unwrap();
    taker.listen(true, false).await.unwrap();
    settled(&[&honest, &other], 1).await;
    // The other directory says the maker is at the trap; the maker's answer came through the honest one.
    assert!(other.send(
        taker.nick(),
        PEERLIST,
        &format!("{};{}", maker.nick(), trap.location())
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let offer = sign_line(
        &Secp256k1::signing_only(),
        maker.secret(),
        taker.nick(),
        "sw0absoffer",
        "0 10000 100000 0 500",
        ONION_HOSTID,
    )
    .unwrap();
    assert!(honest.send(taker.nick(), PRIVMSG, &offer));
    let Next::Message(Incoming::Private { route, .. }) = taker.receive(WAIT).await else {
        panic!("the offer")
    };
    taker
        .prepare(&[(maker.nick().to_string(), route.clone())])
        .await;
    assert!(trap.handshakes().is_empty());
    assert_eq!(taker.direct(), 0);
}

#[tokio::test]
async fn another_nick_answering_at_a_location_is_not_linked() {
    let directory = TestDirectory::start("regtest", None).await;
    let maker = NickIdentity::generate();
    let impostor = TestPeer::start("regtest", "J5impostorOOOOOO", true).await;
    let (taker, route) = taker_with_route(&directory, &maker, Some(impostor.location())).await;
    taker
        .prepare(&[(maker.nick().to_string(), route.clone())])
        .await;
    assert_eq!(taker.direct(), 0);
}
