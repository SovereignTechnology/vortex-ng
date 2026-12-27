//! How a nick reaches the network: directly, through a SOCKS5 proxy, or through in-process Tor.
//!
//! [`Outbound`] says how; each nick takes a [`NickConnector`] of its own from it, so that no two nicks of a
//! process share a circuit. Everything a nick connects to it reaches over the streams its connector opens. A proxy
//! and Tor are given host names unresolved, so DNS happens at the far end; a direct connection resolves them here.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// A byte stream a [`NickConnector`] opened: TCP, or a Tor stream.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

/// A [`Stream`] of whichever kind.
pub type BoxedStream = Box<dyn Stream>;

/// Write `bytes` and have them sent now: a stream through Tor may keep what does not fill a cell until it is told to
/// send it, and whoever is to answer would wait for it as long as we do.
pub async fn send_now(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

/// Most names that one way out for strangers' hosts looks up at a time. The system's resolver keeps a thread until it
/// has an answer, or gives up after half a minute or so, and a runtime has 512 of them for all that it does on the side:
/// however many names one way is given, there are threads left for the others.
const MAX_LOOKED_UP: usize = 256;
/// Most addresses of a stranger's name that are looked at. Each may be tried in its turn, and a name can have
/// thousands.
const MOST_ADDRESSES: usize = 32;

/// The addresses of a name, once they are known.
type Answer = watch::Receiver<Option<Vec<IpAddr>>>;

/// The names that one way out for strangers' hosts is looking up.
#[derive(Clone, Debug, Default)]
pub struct Lookups(Arc<Mutex<HashMap<String, Answer>>>);

/// A name that is being looked up, until this is dropped.
struct UnderWay {
    name: String,
    all: Lookups,
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        self.all.under_way().remove(&self.name);
    }
}

impl Lookups {
    fn under_way(&self) -> MutexGuard<'_, HashMap<String, Answer>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The addresses of `name`, which `resolve` finds on a thread of its own. That goes on when nobody waits for them any
    /// more, and whoever asks for the same name meanwhile waits for the same answer: a relay that is tried again before
    /// there is one keeps no second thread. Nobody waits for a thread: in a long line each would have it when there is no
    /// time left for the connection.
    async fn addresses(
        &self,
        name: &str,
        resolve: impl FnOnce(&str) -> Vec<IpAddr> + Send + 'static,
    ) -> io::Result<Vec<IpAddr>> {
        let mut answer = {
            let mut under_way = self.under_way();
            if let Some(answer) = under_way.get(name) {
                answer.clone()
            } else if under_way.len() >= MAX_LOOKED_UP {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "too many names are being looked up",
                ));
            } else {
                let (tell, answer) = watch::channel(None);
                under_way.insert(name.to_string(), answer.clone());
                // A runtime that is shutting down drops at once what it is given, and `looking` locks the names then.
                drop(under_way);
                let looking = UnderWay {
                    name: name.to_string(),
                    all: self.clone(),
                };
                tokio::task::spawn_blocking(move || {
                    let found = resolve(&looking.name);
                    drop(looking);
                    let _ = tell.send(Some(found));
                });
                answer
            }
        };
        let found = answer.wait_for(Option::is_some).await;
        Ok(found.map_err(io::Error::other)?.clone().unwrap_or_default())
    }
}

/// Plain TCP, resolving the name here: for tests and for running without Tor. A host with addresses of both
/// kinds is reached over whichever answers (RFC 8305), since one that is only announced costs minutes. With
/// `strange`, for a host that a stranger named: over none that is not [`is_routed`], or that [`is_ours`].
async fn direct(host: &str, port: u16, strange: Option<&Lookups>) -> io::Result<TcpStream> {
    // The system's resolver would be asked for the name, telling whoever runs it where we are going.
    if is_onion(host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an onion address needs a Tor proxy",
        ));
    }
    let Some(lookups) = strange else {
        return tokio_happy_eyeballs::connect((host, port)).await;
    };
    let mut addresses: Vec<SocketAddr> = match host.parse() {
        Ok(address) => vec![SocketAddr::new(address, port)],
        Err(_) => {
            let resolve = |name: &str| match (name, 0).to_socket_addrs() {
                Ok(found) => found
                    .map(|address| address.ip())
                    .take(MOST_ADDRESSES)
                    .collect(),
                Err(_) => Vec::new(),
            };
            let found = lookups.addresses(host, resolve).await?;
            let found = found.into_iter();
            found
                .map(|address| SocketAddr::new(address, port))
                .collect()
        }
    };
    addresses.retain(|address| is_routed(address.ip()) && !is_ours(address));
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "it leads nowhere but to our own network",
        ));
    }
    tokio_happy_eyeballs::connect(addresses.as_slice()).await
}

/// Whether `address` is one that the internet routes: none of this machine, of its own network, or of one laid over
/// others, such as a tailnet.
pub fn is_routed(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                // "This network"; multicast, reserved and broadcast.
                || a == 0
                || a >= 224
                // Shared address space (carrier-grade NAT, and overlay networks).
                || (a == 100 && (64..128).contains(&b)))
        }
        IpAddr::V6(v6) => match v6.segments() {
            // What a NAT64 gateway calls an IPv4 address (RFC 6052): it leads to that one.
            [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                let [[a, b], [c, d]] = [high.to_be_bytes(), low.to_be_bytes()];
                is_routed(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
            }
            // Only 2000::/3 is routed, and in it 2002::/16 (6to4) wraps an IPv4 address: nothing real is left there.
            [first, ..] => first & 0xe000 == 0x2000 && first != 0x2002,
        },
    }
}

/// Whether `address` is this machine's own or, an IPv6 one, in a network it is part of, though the internet routes
/// it: a service there may let us in where it lets nobody else. (The address of a router that translates ours is not
/// known here.)
fn is_ours(address: &SocketAddr) -> bool {
    let bound = |address: IpAddr| UdpSocket::bind((address, 0));
    // A packet to one of ours comes from the first one of its network, so that the question below does not find the
    // others. Nothing but our own can be bound to, unless this system lets anything be: then the one for examples can
    // be too, and that is nobody's.
    let nobodys = Ipv4Addr::new(192, 0, 2, 1).into();
    if address.is_ipv4() && bound(address.ip()).is_ok() && bound(nobodys).is_err() {
        return true;
    }
    let any: IpAddr = match address {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    // This sends nothing: it only asks which of our addresses a packet to that one would come from.
    let ours = bound(any).and_then(|socket| {
        socket.connect(address)?;
        socket.local_addr()
    });
    ours.is_ok_and(|ours| is_beside(ours.ip(), address.ip()))
}

/// Whether two addresses are the same one or, those of IPv6, in the same network (its first 64 bits).
fn is_beside(ours: IpAddr, other: IpAddr) -> bool {
    match (ours, other) {
        (IpAddr::V6(ours), IpAddr::V6(other)) => ours.segments()[..4] == other.segments()[..4],
        _ => ours == other,
    }
}

/// Whether `host` is an onion name, however it is written.
pub fn is_onion(host: &str) -> bool {
    host.trim_end_matches('.')
        .to_ascii_lowercase()
        .ends_with(".onion")
}

/// Outbound through a SOCKS5 proxy, under a username and password of this connector's own.
///
/// For a Tor daemon's SOCKS port: Tor gives streams with different SOCKS credentials circuits of their own
/// (`IsolateSOCKSAuth`, its default), so two connectors never share one. Host names are passed on unresolved.
///
/// The proxy must take username/password authentication (RFC 1929): one that does not could not keep nicks
/// apart, and is refused rather than used.
#[derive(Clone)]
pub struct UpstreamSocks {
    proxy: SocketAddr,
    username: String,
    password: String,
}

impl std::fmt::Debug for UpstreamSocks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamSocks")
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

const VERSION: u8 = 5;
const CONNECT: u8 = 1;
const REPLY_OK: u8 = 0;
const REPLY_UNREACHABLE: u8 = 4;
const REPLY_REFUSED: u8 = 5;
const AUTH_USERPASS: u8 = 2;
const AUTH_VERSION: u8 = 1;

fn bad(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

impl UpstreamSocks {
    /// Through `proxy`, apart from every other connector: fresh random credentials.
    pub fn isolated(proxy: SocketAddr) -> UpstreamSocks {
        use vortex_ng_core::bitcoin::hex::DisplayHex;
        use vortex_ng_core::tx::random_bytes;
        UpstreamSocks {
            proxy,
            username: random_bytes::<16>()[..].to_lower_hex_string(),
            password: random_bytes::<16>()[..].to_lower_hex_string(),
        }
    }

    /// The SOCKS username this connector presents: what the proxy isolates on.
    pub fn username(&self) -> &str {
        &self.username
    }

    async fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let mut conn = TcpStream::connect(self.proxy).await?;
        // Offer username/password only: without it the proxy cannot keep nicks apart.
        conn.write_all(&[VERSION, 1, AUTH_USERPASS]).await?;
        let mut chosen = [0u8; 2];
        conn.read_exact(&mut chosen).await?;
        if chosen != [VERSION, AUTH_USERPASS] {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the proxy takes no SOCKS username and password, so it cannot isolate streams",
            ));
        }
        let (user, pass) = (self.username.as_bytes(), self.password.as_bytes());
        let (Ok(user_len), Ok(pass_len)) = (u8::try_from(user.len()), u8::try_from(pass.len()))
        else {
            return Err(bad("credentials too long"));
        };
        let mut auth = vec![AUTH_VERSION, user_len];
        auth.extend_from_slice(user);
        auth.push(pass_len);
        auth.extend_from_slice(pass);
        conn.write_all(&auth).await?;
        let mut status = [0u8; 2];
        conn.read_exact(&mut status).await?;
        if status[1] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the proxy refused the SOCKS credentials",
            ));
        }
        request_connect(conn, host, port).await
    }
}

/// The SOCKS5 `CONNECT` request on an authenticated connection, and the reply.
async fn request_connect(mut conn: TcpStream, host: &str, port: u16) -> io::Result<TcpStream> {
    // CONNECT, the address as given: a name is resolved by the proxy, never here.
    let mut request = vec![VERSION, CONNECT, 0];
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        request.push(1);
        request.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = host.parse::<Ipv6Addr>() {
        request.push(4);
        request.extend_from_slice(&v6.octets());
    } else {
        let Ok(len) = u8::try_from(host.len()) else {
            return Err(bad("host name too long"));
        };
        request.push(3);
        request.push(len);
        request.extend_from_slice(host.as_bytes());
    }
    request.extend_from_slice(&port.to_be_bytes());
    conn.write_all(&request).await?;
    let mut head = [0u8; 4];
    conn.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(bad("not SOCKS5"));
    }
    if head[1] != REPLY_OK {
        let kind = if matches!(head[1], REPLY_REFUSED | REPLY_UNREACHABLE) {
            io::ErrorKind::ConnectionRefused
        } else {
            io::ErrorKind::Other
        };
        return Err(io::Error::new(
            kind,
            format!("the proxy answered {}", head[1]),
        ));
    }
    // The bound address the reply carries is of no use: read past it.
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            conn.read_exact(&mut len).await?;
            usize::from(len[0]) + 2
        }
        _ => return Err(bad("address type")),
    };
    let mut bound = vec![0u8; rest];
    conn.read_exact(&mut bound).await?;
    Ok(conn)
}

/// One nick's way to open its own byte streams, as [`Outbound`] says. Each has its own credentials or Tor client,
/// so its streams share no circuit with another nick's. A clone is the same nick's.
#[derive(Clone, Debug)]
pub enum NickConnector {
    /// Plain TCP.
    Direct,
    /// Plain TCP, to nothing that is not [`is_routed`] ([`NickConnector::for_strangers`]).
    DirectRouted(Lookups),
    /// Through a SOCKS5 proxy.
    Socks(UpstreamSocks),
    /// Through in-process Tor.
    #[cfg(feature = "tor")]
    Tor(crate::tor::TorConnector),
    /// For tests ([`Outbound::HoldsBack`]).
    #[cfg(any(test, feature = "test-util"))]
    HoldsBack,
}

impl NickConnector {
    /// Open a stream to `host:port` (`host` may be a name, `.onion` included when the way out is Tor).
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<BoxedStream> {
        Ok(match self {
            NickConnector::Direct => Box::new(direct(host, port, None).await?),
            NickConnector::DirectRouted(lookups) => {
                Box::new(direct(host, port, Some(lookups)).await?)
            }
            NickConnector::Socks(socks) => Box::new(socks.connect(host, port).await?),
            #[cfg(feature = "tor")]
            NickConnector::Tor(tor) => Box::new(tor.connect(host, port).await?),
            #[cfg(any(test, feature = "test-util"))]
            NickConnector::HoldsBack => {
                Box::new(tokio::io::BufWriter::new(direct(host, port, None).await?))
            }
        })
    }

    /// The same way out for hosts that a stranger named. Without a proxy or Tor, names are looked up on this machine,
    /// and one can lead to a door of our own network which only we can reach: this way opens none whose address shows
    /// that, whatever the name says. It looks up only so many names at a time, each of them once, whatever other ways are
    /// doing. (A proxy or Tor looks names up where it is.)
    pub fn for_strangers(&self) -> NickConnector {
        match self {
            NickConnector::Direct => NickConnector::DirectRouted(Lookups::default()),
            other => other.clone(),
        }
    }

    /// Whether streams leave this machine directly (the far end sees its address).
    pub fn is_direct(&self) -> bool {
        matches!(self, NickConnector::Direct | NickConnector::DirectRouted(_))
    }
}

/// How nicks reach the network.
///
/// Each nick takes a [`NickConnector`] of its own from it ([`Outbound::connector`]), so that no two nicks of this
/// process share a circuit: not a maker and the throwaway nick it sends `!hp2` from, nor two rounds' takers.
#[derive(Clone, Default)]
pub enum Outbound {
    /// Directly: whoever a nick connects to sees this machine's address.
    #[default]
    Direct,
    /// Directly, to nothing on our own network ([`Outbound::for_strangers`]).
    DirectRouted,
    /// Through a SOCKS5 proxy that isolates streams by username and password (a Tor daemon's SOCKS port):
    /// every nick gets credentials of its own ([`UpstreamSocks`]).
    IsolatingProxy(SocketAddr),
    /// Through in-process Tor: every nick gets an isolated client of its own (feature `tor`).
    #[cfg(feature = "tor")]
    Tor(Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>),
    /// For tests: directly, over streams that keep what they are given until they are told to send it. One through Tor
    /// may do so.
    #[cfg(any(test, feature = "test-util"))]
    HoldsBack,
}

impl std::fmt::Debug for Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outbound::Direct => f.write_str("Direct"),
            Outbound::DirectRouted => f.write_str("DirectRouted"),
            Outbound::IsolatingProxy(addr) => write!(f, "IsolatingProxy({addr})"),
            #[cfg(feature = "tor")]
            Outbound::Tor(_) => f.write_str("Tor"),
            #[cfg(any(test, feature = "test-util"))]
            Outbound::HoldsBack => f.write_str("HoldsBack"),
        }
    }
}

impl Outbound {
    /// The same way out for hosts that a stranger named ([`NickConnector::for_strangers`]).
    pub fn for_strangers(&self) -> Outbound {
        match self {
            Outbound::Direct => Outbound::DirectRouted,
            other => other.clone(),
        }
    }

    /// Whether whoever a nick connects to sees this machine's address.
    pub fn is_direct(&self) -> bool {
        matches!(self, Outbound::Direct | Outbound::DirectRouted)
    }

    /// A connector of one nick's own: apart from every other one, where there is a proxy or Tor to keep them so.
    pub fn connector(&self) -> NickConnector {
        match self {
            Outbound::Direct => NickConnector::Direct,
            Outbound::DirectRouted => NickConnector::Direct.for_strangers(),
            Outbound::IsolatingProxy(addr) => NickConnector::Socks(UpstreamSocks::isolated(*addr)),
            #[cfg(feature = "tor")]
            Outbound::Tor(base) => NickConnector::Tor(crate::tor::TorConnector::isolated(base)),
            #[cfg(any(test, feature = "test-util"))]
            Outbound::HoldsBack => NickConnector::HoldsBack,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::net::TcpListener;

    use super::*;
    use crate::testing::AuthSocks;

    #[tokio::test]
    async fn an_onion_name_never_reaches_the_system_resolver() {
        for host in ["abcdef.onion", "ABCDEF.ONION", "abcdef.onion."] {
            let refused = NickConnector::Direct.connect(host, 80).await;
            assert_eq!(
                refused.err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput),
                "{host}"
            );
        }
        assert!(!is_onion("onion.example.org"));
    }

    #[tokio::test]
    async fn a_strangers_name_leads_to_no_address_of_our_own_network() {
        let port = echo_server().await.port();
        let ours = Outbound::Direct.connector();
        for strange in [
            ours.for_strangers(),
            Outbound::Direct.for_strangers().connector(),
        ] {
            assert!(strange.is_direct());
            // A name goes by where it leads. The last one is not ours either, and the internet does not route it.
            for host in [
                "localhost",
                "127.0.0.1",
                "::1",
                "::ffff:127.0.0.1",
                "240.0.0.1",
            ] {
                let refused = strange.connect(host, port).await;
                assert_eq!(
                    refused.err().map(|e| e.kind()),
                    Some(io::ErrorKind::PermissionDenied),
                    "{host}"
                );
            }
        }
        echoes(ours.connect("localhost", port).await.unwrap()).await;

        // Behind a proxy a name is the proxy's to look up, and the nick is the same one to it.
        let proxy = AuthSocks::start().await.unwrap();
        let ours = Outbound::IsolatingProxy(proxy.addr())
            .for_strangers()
            .connector();
        for way in [&ours.for_strangers(), &ours] {
            echoes(way.connect("echo.test", port).await.unwrap()).await;
        }
        assert_eq!(proxy.seen().len(), 2);
        assert_eq!(proxy.usernames().len(), 1);
    }

    #[tokio::test]
    async fn names_that_nobody_answers_for_keep_only_their_own_way_busy() {
        let port = echo_server().await.port();
        let busy = Outbound::DirectRouted.connector();
        let NickConnector::DirectRouted(lookups) = &busy else {
            panic!("{busy:?}")
        };
        for n in 0..256 {
            let nothing_yet = tokio::sync::watch::channel(None).1;
            let name = format!("{n}.example");
            lookups.under_way().insert(name, nothing_yet);
        }
        let refused = async |way: &NickConnector, host: &str, wait: Duration| {
            let connected = tokio::time::timeout(wait, way.connect(host, port));
            connected.await.map(|found| found.err().map(|e| e.kind()))
        };
        let late = Duration::from_secs(20);
        let [full, denied] =
            [io::ErrorKind::WouldBlock, io::ErrorKind::PermissionDenied].map(|kind| Ok(Some(kind)));
        assert_eq!(refused(&busy, "localhost", late).await, full);
        // An address needs no thread, and another way has threads of its own.
        let other = Outbound::DirectRouted.connector();
        assert_eq!(refused(&busy, "127.0.0.1", late).await, denied);
        assert_eq!(refused(&other, "localhost", late).await, denied);
        lookups.under_way().remove("7.example");
        assert_eq!(refused(&busy, "localhost", late).await, denied);
    }

    #[tokio::test]
    async fn a_name_that_is_being_looked_up_is_not_looked_up_again() {
        use std::sync::mpsc::channel;

        use tokio::time::timeout;

        let (lookups, name) = (Lookups::default(), "slow.example");
        let found = vec![IpAddr::from([203, 0, 113, 7])];
        let (begun, has_begun) = channel();
        let (finish, may_finish) = channel::<()>();
        let answer = found.clone();
        let slow = lookups.addresses(name, move |_| {
            begun.send(()).unwrap();
            let _ = may_finish.recv();
            answer
        });
        assert!(timeout(Duration::from_millis(100), slow).await.is_err());
        has_begun.recv().unwrap();
        // Nobody waits for it any more, and it still counts.
        assert_eq!(lookups.under_way().len(), 1);
        let again = lookups.addresses(name, |_| panic!("looked up twice"));
        let late = async { finish.send(()).unwrap() };
        let both = async { tokio::join!(biased; again, late).0 };
        let answer = timeout(Duration::from_secs(20), both).await.expect("none");
        assert_eq!(answer.unwrap(), found);
        // The answer is not kept: a name can lead elsewhere the next time.
        assert!(lookups.under_way().is_empty());
        let next = lookups.addresses(name, |_| Vec::new()).await.unwrap();
        assert!(next.is_empty());
    }

    #[test]
    fn our_own_addresses_are_told_from_others() {
        for (ours, other, beside) in [
            ("203.0.113.7", "203.0.113.7", true),
            ("203.0.113.7", "203.0.113.8", false),
            ("2001:db8:1:2::7", "2001:db8:1:2:aaaa::1", true),
            ("2001:db8:1:2::7", "2001:db8:1:3::7", false),
            ("203.0.113.7", "2001:db8:1:2::7", false),
        ] {
            let [ours, other] = [ours, other].map(|address| address.parse().unwrap());
            assert_eq!(is_beside(ours, other), beside, "{ours} {other}");
        }
        // The second is like one that is not the first of its network. Nobody has the last two.
        for (address, ours) in [
            ("127.0.0.1", true),
            ("127.0.0.2", true),
            ("192.0.2.7", false),
            ("2001:db8::7", false),
        ] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(is_ours(&(address, 9).into()), ours, "{address}");
        }
    }

    #[test]
    fn a_look_up_for_a_runtime_that_is_shutting_down_ends() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let handle = runtime.handle().clone();
        runtime.shutdown_background();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let lookups = Lookups::default();
            let found = handle.block_on(lookups.addresses("late.example", |_| Vec::new()));
            let left = lookups.under_way().len();
            let _ = tell.send((found.is_err(), left));
        });
        let answer = told.recv_timeout(Duration::from_secs(20));
        assert_eq!(answer, Ok((true, 0)));
    }

    #[test]
    fn an_address_of_our_own_network_is_told_from_a_routed_one() {
        for (address, routed) in [
            ("8.8.8.8", true),
            ("100.63.255.255", true),
            ("100.64.0.0", false),
            ("192.168.1.1", false),
            ("169.254.169.254", false),
            ("0.0.0.0", false),
            ("224.0.0.1", false),
            ("2001:4860:4860::8888", true),
            ("::1", false),
            ("fe80::1", false),
            ("fd00::1", false),
            ("2002:c0a8:101::", false),
            ("::ffff:192.168.1.1", false),
            ("64:ff9b::8.8.8.8", true),
            ("64:ff9b::192.168.1.1", false),
        ] {
            assert_eq!(is_routed(address.parse().unwrap()), routed, "{address}");
        }
    }

    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = c.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    /// Bytes pass both ways on `stream`, to an [`echo_server`].
    async fn echoes(mut stream: impl Stream) {
        stream.write_all(b"ping").await.unwrap();
        let mut back = [0u8; 4];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");
    }

    #[tokio::test]
    async fn what_is_sent_now_does_not_wait_for_more() {
        let (ours, mut theirs) = tokio::io::duplex(64);
        // As a stream through Tor does, it keeps what it is given until it is told to send it.
        let mut stream = tokio::io::BufWriter::new(ours);
        send_now(&mut stream, b"PING").await.unwrap();
        let mut sent = [0u8; 4];
        let arrives = theirs.read_exact(&mut sent);
        let arrived = tokio::time::timeout(Duration::from_secs(5), arrives).await;
        arrived.expect("it is still held back").unwrap();
        assert_eq!(&sent, b"PING");
    }

    #[tokio::test]
    async fn an_upstream_proxy_sees_each_connector_under_its_own_name() {
        let echo = echo_server().await;
        let proxy = AuthSocks::start().await.unwrap();
        let (one, two) = (
            UpstreamSocks::isolated(proxy.addr()),
            UpstreamSocks::isolated(proxy.addr()),
        );
        assert_ne!(one.username(), two.username());
        assert_eq!(one.username().len(), 32);
        assert!(!format!("{one:?}").contains(one.username()));
        // Bytes pass both ways; an address goes as an address, a name as a name (resolved at the proxy).
        for (connector, host) in [
            (&one, "127.0.0.1"),
            (&two, "localhost"),
            (&one, "echo.test"),
        ] {
            echoes(connector.connect(host, echo.port()).await.unwrap()).await;
        }
        let port = echo.port();
        assert_eq!(
            proxy.seen(),
            vec![
                (one.username().to_string(), format!("127.0.0.1:{port}")),
                (two.username().to_string(), format!("localhost:{port}")),
                (one.username().to_string(), format!("echo.test:{port}")),
            ]
        );
        // Nothing listens there: the failure is the proxy's to report.
        let dead = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let refused = one.connect("127.0.0.1", dead_port).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn the_test_proxy_reaches_only_the_onions_it_was_given() {
        let echo = echo_server().await;
        let (here, elsewhere) = (
            format!("{}.onion", "a".repeat(56)),
            format!("{}.onion", "b".repeat(56)),
        );
        let onions = [(here.clone(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))].into();
        let proxy = AuthSocks::start_with_onions(onions).await.unwrap();
        let connector = UpstreamSocks::isolated(proxy.addr());
        echoes(connector.connect(&here, echo.port()).await.unwrap()).await;
        // Any other onion is unreachable, as through Tor, and never looked up.
        let refused = connector
            .connect(&elsewhere, echo.port())
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
        let asked: Vec<String> = proxy.seen().into_iter().map(|(_, to)| to).collect();
        assert_eq!(
            asked,
            vec![
                format!("{here}:{}", echo.port()),
                format!("{elsewhere}:{}", echo.port())
            ]
        );
    }

    #[tokio::test]
    async fn a_proxy_that_cannot_isolate_is_refused() {
        // One that takes no username: `no acceptable method` is all it can say to a client that offers nothing else,
        // and one that then goes on without must not be believed either.
        for answer in [[VERSION, 0xff], [VERSION, 0]] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let proxy = tokio::spawn(async move {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut greeting = [0u8; 3];
                conn.read_exact(&mut greeting).await.unwrap();
                conn.write_all(&answer).await.unwrap();
                // Whatever else the client says.
                let mut more = Vec::new();
                let _ = conn.read_to_end(&mut more).await;
                (greeting, more)
            });
            let upstream = UpstreamSocks::isolated(addr);
            // A client that goes on hears nothing more from it.
            let limit = Duration::from_secs(10);
            let answer = tokio::time::timeout(limit, upstream.connect("relay.example", 443)).await;
            let refused = answer.expect("it went on").unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
            // It was offered nothing but a username, and never heard where we were going.
            assert_eq!(
                proxy.await.unwrap(),
                ([VERSION, 1, AUTH_USERPASS], Vec::new())
            );
        }
    }

    #[tokio::test]
    async fn each_nick_connector_goes_the_way_its_outbound_says() {
        let echo = echo_server().await;
        // Directly.
        let direct = Outbound::Direct.connector();
        assert!(direct.is_direct());
        for host in ["127.0.0.1", "localhost"] {
            echoes(direct.connect(host, echo.port()).await.unwrap()).await;
        }
        // Through an isolating proxy: each connector under credentials of its own, names resolved there.
        let proxy = AuthSocks::start().await.unwrap();
        let outbound = Outbound::IsolatingProxy(proxy.addr());
        for _ in 0..2 {
            let connector = outbound.connector();
            assert!(!connector.is_direct());
            // One connector's streams all go under the same.
            for _ in 0..2 {
                echoes(connector.connect("echo.test", echo.port()).await.unwrap()).await;
            }
        }
        assert_eq!(proxy.usernames().len(), 2);
        assert_eq!(proxy.seen().len(), 4);
        assert!(
            proxy
                .seen()
                .iter()
                .all(|(_, to)| *to == format!("echo.test:{}", echo.port()))
        );
    }
}
