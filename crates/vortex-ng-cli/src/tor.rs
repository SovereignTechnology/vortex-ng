//! How a command reaches relays, directory nodes and IRC servers: through Tor unless told otherwise. The Nostr
//! draft says implementations MUST reach relays over Tor by default, with a direct connection an explicit
//! opt-in. A command goes through a Tor daemon's SOCKS port, `--proxy <address>` or else 127.0.0.1:9050, and
//! connects directly only with `--direct`, or on regtest when no `--proxy` is given (for a command that names
//! its network: `pools` names none).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::Duration;

use vortex_ng_core::bitcoin::Network;
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_round::warn;

use crate::Failure;
use crate::args::Args;
use crate::wallet::failed;

/// A Tor daemon's usual SOCKS port, where a command looks for Tor when not given `--proxy`.
pub(crate) const DEFAULT_TOR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9050));
/// How long a command waits to find its proxy answering.
const FIND_TOR: Duration = Duration::from_secs(3);

/// Whether something accepts a TCP connection at `addr` within [`FIND_TOR`]. The connection is closed at once.
fn answering(addr: SocketAddr) -> std::io::Result<()> {
    TcpStream::connect_timeout(&addr, FIND_TOR).map(drop)
}

/// The way out a command's options choose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Way {
    /// `--direct`: no Tor, which is said aloud.
    Direct,
    /// Regtest without `--proxy`: no Tor, as the relays and nodes of a regtest setup are local.
    Local,
    /// `--proxy <address>`: a SOCKS5 proxy, such as a Tor daemon's SOCKS port elsewhere.
    Proxy(SocketAddr),
    /// Neither option, outside regtest: the Tor daemon at [`DEFAULT_TOR`].
    DefaultTor,
}

impl Way {
    /// The way `--proxy` and `--direct` choose on `network` (`None` for a command on no one network).
    pub(crate) fn of(args: &Args, network: Option<Network>) -> Result<Way, Failure> {
        let proxy = args.get("proxy");
        if args.flag("direct") {
            return match proxy {
                Some(_) => Err(Failure::Usage(
                    "`--direct` and `--proxy` exclude each other".into(),
                )),
                None => Ok(Way::Direct),
            };
        }
        match proxy {
            Some(text) => text.parse().map(Way::Proxy).map_err(|_| {
                Failure::Usage(
                    "`--proxy` is the address of a SOCKS5 proxy, such as 127.0.0.1:9050".into(),
                )
            }),
            None if network == Some(Network::Regtest) => Ok(Way::Local),
            None => Ok(Way::DefaultTor),
        }
    }

    /// Whether streams go through a proxy (Tor), as the onion directories and IRC need outside regtest.
    pub(crate) fn is_proxied(self) -> bool {
        matches!(self, Way::Proxy(_) | Way::DefaultTor)
    }

    /// The SOCKS5 address streams go through, if any, once something is found answering there: a command that
    /// would go through a proxy never falls back to connecting directly, and finds out before it holds, commits
    /// or asks anything.
    fn proxy(self) -> Result<Option<SocketAddr>, Failure> {
        match self {
            Way::Direct => {
                warn(format_args!(
                    "connecting directly (`--direct`): every relay, directory node and IRC server named, and every \
                     relay another peer names, sees this machine's address."
                ));
                Ok(None)
            }
            Way::Local => Ok(None),
            Way::Proxy(addr) => {
                answering(addr).map_err(|_| {
                    failed(format!(
                        "nothing answers at {addr}, the `--proxy` given: start that proxy (a Tor daemon's SOCKS \
                         port) or name another"
                    ))
                })?;
                Ok(Some(addr))
            }
            Way::DefaultTor => {
                answering(DEFAULT_TOR).map_err(|_| {
                    failed(format!(
                        "no Tor daemon answers at {DEFAULT_TOR}, which vortex-ng connects through unless told \
                         otherwise: start one, give `--proxy <address>` (its SOCKS port), or `--direct` to \
                         connect without Tor (every relay, directory node and IRC server named, and every relay \
                         another peer names, then sees this machine's address)"
                    ))
                })?;
                Ok(Some(DEFAULT_TOR))
            }
        }
    }

    /// How a command reaches its channels: through Tor, each nick, and each message of a joinstr peer, under SOCKS
    /// credentials of its own (so Tor gives it circuits of its own), or directly.
    pub(crate) fn outbound(self) -> Result<Outbound, Failure> {
        Ok(match self.proxy()? {
            Some(addr) => Outbound::IsolatingProxy(addr),
            None => Outbound::Direct,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn way(given: &[&str], network: Option<Network>) -> Result<Way, Failure> {
        let given: Vec<String> = given.iter().map(|s| s.to_string()).collect();
        let args = Args::parse(&given, &["proxy"], &["direct"]).unwrap();
        Way::of(&args, network)
    }

    fn ok(given: &[&str], network: Option<Network>) -> Way {
        match way(given, network) {
            Ok(way) => way,
            Err(_) => panic!("{given:?} on {network:?} refused"),
        }
    }

    #[test]
    fn tor_unless_told_otherwise() {
        let proxy: SocketAddr = "127.0.0.1:9150".parse().unwrap();
        for network in [Some(Network::Signet), Some(Network::Testnet4), None] {
            assert_eq!(ok(&[], network), Way::DefaultTor);
            assert_eq!(ok(&["--direct"], network), Way::Direct);
            assert_eq!(
                ok(&["--proxy", "127.0.0.1:9150"], network),
                Way::Proxy(proxy)
            );
        }
        // Regtest connects directly unless given a proxy, and takes `--direct` too.
        assert_eq!(ok(&[], Some(Network::Regtest)), Way::Local);
        assert_eq!(ok(&["--direct"], Some(Network::Regtest)), Way::Direct);
        assert_eq!(
            ok(&["--proxy", "127.0.0.1:9150"], Some(Network::Regtest)),
            Way::Proxy(proxy)
        );
        assert!(matches!(
            way(&["--direct", "--proxy", "127.0.0.1:9150"], None),
            Err(Failure::Usage(_))
        ));
        assert!(matches!(
            way(&["--proxy", "tor"], None),
            Err(Failure::Usage(_))
        ));
        assert!(Way::DefaultTor.is_proxied() && Way::Proxy(proxy).is_proxied());
        assert!(!Way::Direct.is_proxied() && !Way::Local.is_proxied());
    }

    #[test]
    fn a_proxy_named_must_answer_before_it_is_used() {
        let listening = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listening.local_addr().unwrap();
        assert!(matches!(Way::Proxy(open).proxy(), Ok(Some(addr)) if addr == open));
        let closed = {
            let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            gone.local_addr().unwrap()
        };
        match Way::Proxy(closed).proxy() {
            Err(Failure::Failed(why)) => assert!(why.contains("nothing answers"), "{why}"),
            _ => panic!("a proxy where nothing listens was taken"),
        }
        assert!(matches!(Way::Direct.proxy(), Ok(None)));
        assert!(matches!(Way::Local.proxy(), Ok(None)));
    }
}
