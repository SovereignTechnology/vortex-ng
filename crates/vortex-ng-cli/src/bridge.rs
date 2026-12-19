//! `vortex-ng bridge`: carry JoinMarket's onion directory channel over Nostr for peers that cannot reach Tor
//! (`docs/jmp/jmp-draft-onion-bridge.md`, issue #48), and `--bridge`, how the other commands reach the
//! directories through bridges instead of connections of their own.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::time::Duration;

use nostr::prelude::Keys;
use tokio::task::JoinSet;
use vortex_ng_bridge::Limits;
use vortex_ng_bridge::announce::{AnnouncedDirectory, Announcement, BridgeAddress};
use vortex_ng_bridge::frame::Admission;
use vortex_ng_bridge::service::{Bridge, BridgeConfig, Timeouts};
use vortex_ng_bridge::tunnel::{Bridges, find_announcement};
use vortex_ng_core::bitcoin::Network;
use vortex_ng_node::channel_network;
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_onion::{Directory, Tunnel};
use zeroize::Zeroizing;

use crate::Failure;
use crate::args::Args;
use crate::market::{relays, runtime};
use crate::secret;
use crate::tor::Way;
use crate::wallet::{failed, network_name, parse};

/// Bridges a command may use at most.
const MAX_BRIDGES: usize = 4;
/// The most work a client does to open one session: 2^28 hashes, about a minute on one core.
pub(crate) const MAX_POW: u8 = 28;
/// How long a client waits for a bridge's relays and announcement, and for each answer in a session.
const STEP: Duration = Duration::from_secs(30);
/// Relays a bridge reads at most (the announcement's limit).
const MAX_BRIDGE_RELAYS: usize = vortex_ng_bridge::announce::MAX_ANNOUNCE_RELAYS;
/// How often a running bridge looks at how many sessions it holds.
const REPORT_EVERY: Duration = Duration::from_secs(5);
/// How long one way to a directory through one bridge may take: the work (up to about a minute at
/// [`MAX_POW`]), the bridge's answer ([`STEP`]), and the directory's handshake and nick authentication. The
/// onion channel gives each bridge that reaches a directory this much in turn.
pub(crate) const ATTEMPT: Duration = Duration::from_secs(120);

/// How the onion channel reaches its directories: through bridges, or by connections of its own.
pub(crate) struct Route {
    /// The bridges, if any.
    pub(crate) tunnel: Option<Arc<dyn Tunnel>>,
    /// The directories to reach.
    pub(crate) directories: Vec<Directory>,
}

/// The route for `bridges` and `directories`: without bridges, the directories as given; with them, as
/// [`tunnel`] finds. Done before anything about a round is recorded or sent, so that a bridge that cannot be
/// used costs nothing.
pub(crate) async fn route(
    network: &str,
    bridges: &[BridgeAddress],
    directories: &[Directory],
    outbound: &Outbound,
) -> Result<Route, Failure> {
    if bridges.is_empty() {
        return Ok(Route {
            tunnel: None,
            directories: directories.to_vec(),
        });
    }
    let (through, directories) = tunnel(network, bridges, directories, outbound).await?;
    Ok(Route {
        tunnel: Some(Arc::new(through)),
        directories,
    })
}

fn usage(why: &str) -> Failure {
    Failure::Usage(why.into())
}

/// The bridges `--bridge` names: one to four `nprofile`s, separated by commas.
pub(crate) fn addresses(args: &Args) -> Result<Vec<BridgeAddress>, Failure> {
    let Some(given) = args.get("bridge") else {
        return Ok(Vec::new());
    };
    let parsed: Option<Vec<BridgeAddress>> = given.split(',').map(BridgeAddress::parse).collect();
    let mut bridges: Vec<BridgeAddress> = Vec::new();
    for address in parsed.unwrap_or_default() {
        if !bridges.iter().any(|b| b.bridge == address.bridge) {
            bridges.push(address);
        }
    }
    if bridges.is_empty() || bridges.len() > MAX_BRIDGES {
        return Err(usage(
            "`--bridge` is one to four nprofiles, each a bridge's key with one to five ws:// or wss:// relays \
             where it announces itself (a bridge prints its own when it starts), separated by commas",
        ));
    }
    Ok(bridges)
}

/// Why a client cannot use a bridge that announced `admission`, if it cannot.
fn unusable(admission: Admission) -> Option<String> {
    match admission {
        Admission::Pow(bits) if bits > MAX_POW => Some(format!(
            "it asks for {bits} bits of work per session, more than the {MAX_POW} vortex-ng does"
        )),
        Admission::Token => Some("it asks for a token, which vortex-ng does not offer yet".into()),
        Admission::Pow(_) | Admission::None => None,
    }
}

/// The way to the directories through `bridges` for `network`, and the directories to reach that way: those
/// `directories` names, each of which some bridge must announce, or else every directory the bridges announce.
/// A bridge whose announcement cannot be found or used is left out, with a word on stderr.
pub(crate) async fn tunnel(
    network: &str,
    bridges: &[BridgeAddress],
    directories: &[Directory],
    outbound: &Outbound,
) -> Result<(Bridges, Vec<Directory>), Failure> {
    let mut lookups = JoinSet::new();
    for (index, address) in bridges.iter().enumerate() {
        let (address, network, outbound) = (address.clone(), network.to_string(), outbound.clone());
        lookups.spawn(async move {
            let found = find_announcement(&address, &network, &outbound, STEP).await;
            (index, found)
        });
    }
    let mut found: Vec<(usize, Announcement)> = Vec::new();
    while let Some(joined) = lookups.join_next().await {
        let (index, result) = joined.map_err(failed)?;
        let name = short(&bridges[index]);
        match result {
            Ok(announcement) => match unusable(announcement.admission) {
                Some(why) => eprintln!("vortex-ng: not using bridge {name}: {why}"),
                None => found.push((index, announcement)),
            },
            Err(why) => eprintln!("vortex-ng: not using bridge {name}: {why}"),
        }
    }
    if found.is_empty() {
        return Err(failed(
            "no bridge given can be used (see above): nothing was sent",
        ));
    }
    // In the order given, whatever order the lookups ended in.
    found.sort_by_key(|(index, _)| *index);
    let announcements: Vec<Announcement> = found.into_iter().map(|(_, a)| a).collect();
    let through = Bridges::new(&announcements, outbound.clone(), MAX_POW, STEP);
    let reached = through.directories().to_vec();
    let chosen = if directories.is_empty() {
        if reached.len() > crate::market::MAX_DIRECTORIES {
            return Err(failed(format!(
                "the bridges reach {} directory nodes: name at most {} of them with `--directories`",
                reached.len(),
                crate::market::MAX_DIRECTORIES
            )));
        }
        reached
    } else {
        let mut chosen = Vec::new();
        for wanted in directories {
            let Some(directory) = reached
                .iter()
                .find(|d| d.host == wanted.host && d.port == wanted.port)
            else {
                return Err(failed(format!(
                    "no bridge given reaches the directory node {}:{}",
                    wanted.host, wanted.port
                )));
            };
            chosen.push(directory.clone());
        }
        chosen
    };
    if chosen.is_empty() {
        return Err(failed(
            "the bridges given announce no directory node vortex-ng can reach",
        ));
    }
    Ok((through, chosen))
}

/// A bridge's key, shortened for messages.
fn short(address: &BridgeAddress) -> String {
    let hex = address.bridge.to_hex();
    format!("{}…", &hex[..16])
}

/// The bridge key in `path`: made there, readable by its owner only, the first time; read from there after
/// that, refused if anyone else can read it. Whether it was made now.
fn bridge_key(path: &str) -> Result<(Keys, bool), Failure> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut file) => {
            let keys = Keys::generate();
            let hex = Zeroizing::new(keys.secret_key().to_secret_hex());
            let written = file
                .write_all(hex.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .and_then(|()| file.sync_all());
            if let Err(e) = written {
                // A key half written is no key: the next start makes a new one.
                let _ = std::fs::remove_file(path);
                return Err(failed(format!("{path}: {e}")));
            }
            Ok((keys, true))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let text = secret::from_file(path).map_err(failed)?;
            let keys = Keys::parse(text.trim())
                .map_err(|_| failed(format!("{path}: not a bridge key")))?;
            Ok((keys, false))
        }
        Err(e) => Err(failed(format!("{path}: {e}"))),
    }
}

/// `vortex-ng bridge`: serve until stopped.
pub(crate) fn bridge(rest: &[String]) -> Result<(), Failure> {
    let valued = [
        "network",
        "relays",
        "directories",
        "key-file",
        "pow",
        "sessions",
        "per-directory",
        "lines-per-min",
        "bytes-per-min",
        "proxy",
    ];
    let args = parse(rest, &valued, &["direct"])?;
    let network = crate::wallet::network(&args)?;
    let relays = relays(&args)?;
    if relays.is_empty() || relays.len() > MAX_BRIDGE_RELAYS {
        return Err(usage(
            "`--relays` names one to five relays, where the bridge announces itself and reads",
        ));
    }
    let directories: Vec<AnnouncedDirectory> = match args.get("directories") {
        None => Vec::new(),
        Some(given) => {
            let mut parsed = Vec::new();
            for text in given.split(',') {
                let Some(directory) = Directory::parse(text) else {
                    return Err(usage(
                        "`--directories` is one to sixteen host:port, separated by commas",
                    ));
                };
                let location = format!("{}:{}", directory.host, directory.port);
                if !parsed
                    .iter()
                    .any(|d: &AnnouncedDirectory| d.location == location)
                {
                    parsed.push(AnnouncedDirectory {
                        location,
                        id: directory.id,
                    });
                }
            }
            parsed
        }
    };
    if directories.is_empty() || directories.len() > crate::market::MAX_DIRECTORIES {
        return Err(usage(
            "`--directories` names the one to sixteen directory nodes the bridge reaches, and no others",
        ));
    }
    let key_file = args.required("key-file").map_err(Failure::Usage)?;
    let pow = args
        .number("pow", 24, 1..=u32::from(MAX_POW))
        .map_err(Failure::Usage)?;
    let defaults = Limits::default();
    let sessions = args
        .number("sessions", defaults.sessions as u32, 1..=10_000)
        .map_err(Failure::Usage)?;
    let limits = Limits {
        sessions: sessions as usize,
        per_directory: args
            .number(
                "per-directory",
                sessions.min(defaults.per_directory as u32),
                1..=sessions,
            )
            .map_err(Failure::Usage)? as usize,
        lines_per_min: args
            .number("lines-per-min", defaults.lines_per_min, 1..=10_000)
            .map_err(Failure::Usage)?,
        bytes_per_min: args
            .number("bytes-per-min", defaults.bytes_per_min, 1_000..=10_000_000)
            .map_err(Failure::Usage)?,
        public_per_min: defaults.public_per_min,
    };
    // Like the directories themselves, a bridge to them is for regtest only in this pre-release (ADR 0007).
    if network != Network::Regtest {
        return Err(failed(
            "the bridge is enabled on regtest only in this pre-release",
        ));
    }
    let way = Way::of(&args, Some(network))?;
    let outbound = way.outbound()?;
    let (keys, made) = bridge_key(key_file)?;
    if made {
        println!("made a new bridge key in {key_file}: keep it, clients find the bridge by it");
    }
    let address = BridgeAddress {
        bridge: keys.public_key(),
        relays: relays.clone(),
    };
    let nprofile = address.to_nprofile().map_err(failed)?;
    let channel = channel_network(network);
    let count = directories.len();
    let config = BridgeConfig {
        keys,
        network: channel.to_string(),
        relays,
        directories,
        admission: Admission::Pow(pow as u8),
        limits,
        relay_outbound: outbound.clone(),
        // One path per session: a Tor daemon's SOCKS port gives each its own credentials.
        directory_outbound: outbound,
        timeouts: Timeouts::default(),
    };
    let banner = format!(
        "bridge on {} to {count} directory node(s), {pow} bits of work per session: --bridge {nprofile}",
        network_name(network)
    );
    runtime()?.block_on(serve(config, banner))
}

/// Start the bridge, say so, and serve until stopped, saying how many sessions it holds when that changes.
async fn serve(config: BridgeConfig, banner: String) -> Result<(), Failure> {
    let bridge = Bridge::start(config).await.map_err(failed)?;
    println!("{banner}");
    let mut held = 0;
    loop {
        tokio::time::sleep(REPORT_EVERY).await;
        let now = bridge.sessions();
        if now != held {
            println!("{now} session(s) open");
            held = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(given: &[&str]) -> Args {
        let given: Vec<String> = given.iter().map(|s| s.to_string()).collect();
        Args::parse(&given, &["bridge"], &[]).unwrap()
    }

    /// What succeeded, or a panic saying why not.
    fn ok<T>(result: Result<T, Failure>) -> T {
        match result {
            Ok(value) => value,
            Err(Failure::Usage(why) | Failure::Failed(why)) => panic!("{why}"),
        }
    }

    fn address(relay: &str) -> String {
        BridgeAddress {
            bridge: Keys::generate().public_key(),
            relays: vec![relay.to_string()],
        }
        .to_nprofile()
        .unwrap()
    }

    #[test]
    fn bridges_are_named_by_nprofile_up_to_four() {
        assert!(ok(addresses(&args(&[]))).is_empty());
        let one = address("wss://relay.example");
        let two = address("ws://relay.test:7000");
        let found = ok(addresses(&args(&["--bridge", &format!("{one},{two}")])));
        assert_eq!(found.len(), 2);
        // One named twice is used once.
        assert_eq!(
            ok(addresses(&args(&["--bridge", &format!("{one},{one}")]))).len(),
            1
        );
        let five: Vec<String> = (0..5).map(|_| address("wss://relay.example")).collect();
        let npub = nostr::nips::nip19::ToBech32::to_bech32(&Keys::generate().public_key()).unwrap();
        for wrong in [five.join(","), npub, format!("{one},"), "bridge".into()] {
            assert!(
                matches!(
                    addresses(&args(&["--bridge", &wrong])),
                    Err(Failure::Usage(_))
                ),
                "{wrong}"
            );
        }
    }

    #[test]
    fn a_bridge_asking_too_much_is_not_used() {
        assert_eq!(unusable(Admission::Pow(MAX_POW)), None);
        assert_eq!(unusable(Admission::None), None);
        assert!(unusable(Admission::Pow(MAX_POW + 1)).is_some());
        assert!(unusable(Admission::Token).is_some());
    }

    #[test]
    fn the_bridge_key_is_made_once_and_kept_private() {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-bridge-key-{}",
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("bridge.key");
        let path = path.to_str().unwrap();
        let (made, fresh) = ok(bridge_key(path));
        assert!(fresh);
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(path).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        let (read, fresh) = ok(bridge_key(path));
        assert!(!fresh);
        assert_eq!(read.public_key(), made.public_key());
        // Readable by others: refused, and left as it is.
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        match bridge_key(path) {
            Err(Failure::Failed(why)) => assert!(why.contains("readable by others"), "{why}"),
            _ => panic!("a key others can read was used"),
        }
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        std::fs::write(path, "not a key\n").unwrap();
        match bridge_key(path) {
            Err(Failure::Failed(why)) => assert!(why.contains("not a bridge key"), "{why}"),
            _ => panic!("a file that holds no key was taken"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
