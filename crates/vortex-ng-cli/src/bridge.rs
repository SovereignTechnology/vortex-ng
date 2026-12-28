//! `vortex-ng bridge`: carry JoinMarket's onion directory channel over Nostr for peers that cannot reach Tor
//! (`docs/jmp/jmp-draft-onion-bridge.md`, issue #48), and `--bridge`, how the other commands reach the
//! directories through bridges instead of connections of their own.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nostr::key::PublicKey;
use nostr::nips::nip19::ToBech32;
use nostr::prelude::Keys;
use tokio::task::JoinSet;
use vortex_ng_bridge::Limits;
use vortex_ng_bridge::announce::{AnnouncedDirectory, Announcement, BridgeAddress};
use vortex_ng_bridge::frame::Admission;
use vortex_ng_bridge::service::{Bridge, BridgeConfig, Timeouts};
use vortex_ng_bridge::token::{self, Token};
use vortex_ng_bridge::tunnel::{Bridges, find_announcement};
use vortex_ng_core::bitcoin::Network;
use vortex_ng_node::channel_network;
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_onion::{Directory, Tunnel};
use vortex_ng_round::round::runtime;
use vortex_ng_round::warn;
use zeroize::Zeroizing;

use crate::Failure;
use crate::args::Args;
use crate::market::relays;
use crate::secret;
use crate::tor::Way;
use crate::wallet::{failed, network_name, parse};

/// Bridges a command may use at most.
const MAX_BRIDGES: usize = 4;
/// The most work a client does to open one session: 2^28 hashes, about a minute on one core.
pub(crate) const MAX_POW: u8 = 28;
/// How long a client waits for a bridge's relays and announcement, and for its answer to `open` beyond the time it may
/// take to reach the directory.
const STEP: Duration = Duration::from_secs(30);
/// Relays a bridge reads at most (the announcement's limit).
const MAX_BRIDGE_RELAYS: usize = vortex_ng_bridge::announce::MAX_ANNOUNCE_RELAYS;
/// How often a running bridge looks at how many sessions it holds.
const REPORT_EVERY: Duration = Duration::from_secs(5);
/// How long one way to a directory through one bridge may take: the work (up to about a minute at
/// [`MAX_POW`]), the bridge's answer ([`STEP`] and the time it may take to reach the directory), and the directory's
/// handshake and nick authentication. The onion channel gives each bridge that reaches a directory this much in turn.
pub(crate) const ATTEMPT: Duration =
    Duration::from_secs(120).saturating_add(vortex_ng_bridge::CONNECT_WAIT);

/// How the onion channel reaches its directories: through bridges, or by connections of its own.
pub(crate) struct Route {
    /// The bridges, if any.
    pub(crate) tunnel: Option<Arc<dyn Tunnel>>,
    /// The directories to reach.
    pub(crate) directories: Vec<Directory>,
}

/// The route for `bridges` (paying with `tokens` those that ask for one) and `directories`: without bridges,
/// the directories as given; with them, as [`tunnel`] finds. Done before anything about a round is recorded or
/// sent, so that a bridge that cannot be used costs nothing.
pub(crate) async fn route(
    network: &str,
    bridges: &[BridgeAddress],
    tokens: &[(PublicKey, Token)],
    directories: &[Directory],
    outbound: &Outbound,
) -> Result<Route, Failure> {
    if bridges.is_empty() {
        return Ok(Route {
            tunnel: None,
            directories: directories.to_vec(),
        });
    }
    let (through, directories) = tunnel(network, bridges, tokens, directories, outbound).await?;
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

/// The tokens `--bridge-tokens` gives: a file only its owner can read, one line per bridge, the bridge's key
/// (`npub` or hex) and its token, as `vortex-ng bridge tokens` writes them. Only with `--bridge`.
pub(crate) fn tokens(args: &Args) -> Result<Vec<(PublicKey, Token)>, Failure> {
    let Some(path) = args.get("bridge-tokens") else {
        return Ok(Vec::new());
    };
    if args.get("bridge").is_none() {
        return Err(usage("`--bridge-tokens` goes with `--bridge`"));
    }
    let text = secret::from_file(path).map_err(failed)?;
    read_tokens(&text).map_err(|why| failed(format!("{path}: {why}")))
}

/// The lines of a client's tokens file. Errors name the line, never what is on it.
fn read_tokens(text: &str) -> Result<Vec<(PublicKey, Token)>, String> {
    let mut tokens: Vec<(PublicKey, Token)> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let parsed = match (parts.next(), parts.next(), parts.next()) {
            (Some(bridge), Some(token), None) => {
                PublicKey::parse(bridge).ok().zip(Token::parse(token))
            }
            _ => None,
        };
        let Some((bridge, token)) = parsed else {
            return Err(format!(
                "line {}: not a bridge's key and a token, as `vortex-ng bridge tokens` writes them",
                number + 1
            ));
        };
        if tokens.iter().any(|(known, _)| *known == bridge) {
            return Err(format!(
                "line {}: a second token for the same bridge (one per bridge: ask its operator for one good for \
                 more sessions)",
                number + 1
            ));
        }
        tokens.push((bridge, token));
    }
    if tokens.is_empty() {
        return Err("no token".into());
    }
    Ok(tokens)
}

/// Why a client cannot use a bridge that announced `admission`, if it cannot: `token` says whether a token was
/// given for it.
fn unusable(admission: Admission, token: bool) -> Option<String> {
    match admission {
        Admission::Pow(bits) if bits > MAX_POW => Some(format!(
            "it asks for {bits} bits of work per session, more than the {MAX_POW} vortex-ng does"
        )),
        Admission::Token if !token => Some(
            "it asks for a token, and `--bridge-tokens` gives none for it (its operator issues them)".into(),
        ),
        Admission::Pow(_) | Admission::Token | Admission::None => None,
    }
}

/// The way to the directories through `bridges` for `network`, and the directories to reach that way: those
/// `directories` names, each of which some bridge must announce, or else every directory the bridges announce.
/// A bridge that asks for a token pays with the one `tokens` gives for it, and only that bridge sees it. A
/// bridge whose announcement cannot be found or used is left out, with a word on stderr.
pub(crate) async fn tunnel(
    network: &str,
    bridges: &[BridgeAddress],
    tokens: &[(PublicKey, Token)],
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
            Ok(announcement) => match unusable(
                announcement.admission,
                tokens
                    .iter()
                    .any(|(bridge, _)| *bridge == announcement.bridge),
            ) {
                Some(why) => warn(format_args!("not using bridge {name}: {why}")),
                None => found.push((index, announcement)),
            },
            Err(why) => warn(format_args!("not using bridge {name}: {why}")),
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
    let through = Bridges::pinned(&announcements, directories, outbound.clone(), MAX_POW, STEP)
        .with_tokens(tokens);
    for conflict in through.conflicts() {
        let why = if conflict.pinned {
            "given with `--directories`"
        } else {
            "named by an earlier `--bridge`; give one with `--directories host:port#id`"
        };
        warn(format_args!(
            "not using bridge {} for the directory node {}: it announces {} for it, not {} ({why})",
            short_key(&conflict.bridge),
            conflict.location,
            identity_shown(conflict.announced.as_deref()),
            identity_shown(conflict.used.as_deref()),
        ));
    }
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
            let Some(directory) = reached.iter().find(|d| {
                d.host == wanted.host
                    && d.port == wanted.port
                    && (wanted.id.is_none() || d.id == wanted.id)
            }) else {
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

/// Most characters of a bridge's text a message shows.
const MAX_SHOWN: usize = 80;

/// An identity for a message. An announced one is the bridge's text: shown escaped and cut short, so that it
/// cannot write lines of its own.
fn identity_shown(id: Option<&str>) -> String {
    id.map_or("no identity".to_string(), |id| {
        let escaped = id.escape_default().to_string();
        let shown: String = escaped.chars().take(MAX_SHOWN).collect();
        let cut = if shown.len() < escaped.len() {
            "…"
        } else {
            ""
        };
        format!("the identity `{shown}{cut}`")
    })
}

/// A bridge's key, shortened for messages.
fn short(address: &BridgeAddress) -> String {
    short_key(&address.bridge)
}

/// The same, from the key.
fn short_key(bridge: &PublicKey) -> String {
    let hex = bridge.to_hex();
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
        "tokens-file",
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
        Some(given) => crate::market::directories(given)?
            .into_iter()
            .map(|directory| AnnouncedDirectory {
                location: format!("{}:{}", directory.host, directory.port),
                id: directory.id,
            })
            .collect(),
    };
    if directories.is_empty() || directories.len() > crate::market::MAX_DIRECTORIES {
        return Err(usage(
            "`--directories` names the one to sixteen directory nodes the bridge reaches, and no others",
        ));
    }
    let key_file = args.required("key-file").map_err(Failure::Usage)?;
    let tokens = args.get("tokens-file").map(std::path::PathBuf::from);
    if tokens.is_some() && args.get("pow").is_some() {
        return Err(usage(
            "a bridge asks for `--pow` or for `--tokens-file`, not both",
        ));
    }
    let pow = args
        .number("pow", 24, 1..=u32::from(MAX_POW))
        .map_err(Failure::Usage)?;
    let (admission, price) = match tokens {
        Some(_) => (Admission::Token, "a token's session".to_string()),
        None => (Admission::Pow(pow as u8), format!("{pow} bits of work")),
    };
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
        admission,
        tokens,
        limits,
        relay_outbound: outbound.clone(),
        // One path per session: a Tor daemon's SOCKS port gives each its own credentials.
        directory_outbound: outbound,
        timeouts: Timeouts::default(),
    };
    let banner = format!(
        "bridge on {} to {count} directory node(s), {price} per session: --bridge {nprofile}",
        network_name(network)
    );
    runtime()?.block_on(serve(config, banner))
}

/// Tokens minted at most at once.
const MAX_MINT: u32 = 10_000;

/// `vortex-ng bridge tokens`: mint tokens for the bridge whose key is in `--key-file`, adding their hashes to
/// `--tokens-file` (which the bridge reads, even while it runs) and writing the tokens, one line each with the
/// bridge's key, to `--out`, a new file only its owner can read. Each line is for one client, who gives it with
/// `--bridge-tokens`.
/// Refused unless the key file, the handout, and the tokens file and its log (those that exist) are different
/// files: a handout written over the tokens file, or a tokens file cut back over the key, would lose them.
fn distinct(key_file: &str, out: &str, tokens_file: &str) -> Result<(), String> {
    // The log sits beside the file a tokens file names, as `token::mint` finds it.
    let mut log = std::fs::canonicalize(tokens_file)
        .unwrap_or_else(|_| PathBuf::from(tokens_file))
        .into_os_string();
    log.push(".spent");
    let mut seen: Vec<((u64, u64), &str)> = Vec::new();
    for (path, name) in [
        (Path::new(key_file), "--key-file"),
        (Path::new(out), "--out"),
        (Path::new(tokens_file), "--tokens-file"),
        (Path::new(&log), "the tokens file's log"),
    ] {
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let id = (meta.dev(), meta.ino());
        if let Some((_, other)) = seen.iter().find(|(seen, _)| *seen == id) {
            return Err(format!(
                "{name} and {other} are the same file: nothing was minted"
            ));
        }
        seen.push((id, name));
    }
    Ok(())
}

pub(crate) fn mint(rest: &[String]) -> Result<(), Failure> {
    let args = parse(
        rest,
        &["key-file", "tokens-file", "out", "count", "sessions"],
        &[],
    )?;
    let key_file = args.required("key-file").map_err(Failure::Usage)?;
    let tokens_file = args.required("tokens-file").map_err(Failure::Usage)?;
    let out = args.required("out").map_err(Failure::Usage)?;
    let count = args
        .number("count", 1, 1..=MAX_MINT)
        .map_err(Failure::Usage)?;
    let sessions = args
        .number("sessions", 1, 1..=token::MAX_SESSIONS)
        .map_err(Failure::Usage)?;
    // The key must exist: tokens for a key made here by mistake would be for no bridge.
    let text = secret::from_file(key_file).map_err(failed)?;
    let bridge = Keys::parse(text.trim())
        .map_err(|_| failed(format!("{key_file}: not a bridge key")))?
        .public_key();
    let npub = bridge.to_bech32().map_err(failed)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(|e| failed(format!("{out}: {e}")))?;
    if let Err(why) = distinct(key_file, out, tokens_file) {
        let _ = std::fs::remove_file(out);
        return Err(failed(why));
    }
    let minted = match token::mint(Path::new(tokens_file), count, sessions) {
        Ok(minted) => minted,
        Err(why) => {
            let _ = std::fs::remove_file(out);
            return Err(failed(why));
        }
    };
    let mut lines = Zeroizing::new(String::new());
    for token in &minted {
        lines.push_str(&npub);
        lines.push(' ');
        lines.push_str(token.as_str());
        lines.push('\n');
    }
    // The handout's name too must survive a crash: its directory is synced as well as the file.
    let dir = Path::new(out)
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    file.write_all(lines.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| File::open(dir)?.sync_all())
        .map_err(|e| {
            failed(format!(
                "{out}: {e}: the tokens were added to {tokens_file} but not written out; mint others"
            ))
        })?;
    println!(
        "minted {count} token(s), each good for {sessions} session(s), into {out}: hand each line to one client, \
         who gives it with --bridge-tokens <file>. A client's sessions on one token are linked at the bridge."
    );
    Ok(())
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
    fn an_announced_identity_cannot_write_a_line_of_its_own() {
        assert_eq!(identity_shown(None), "no identity");
        assert_eq!(
            identity_shown(Some("dir.test:5222")),
            "the identity `dir.test:5222`"
        );
        let forged = identity_shown(Some("x\nvortex-ng: forged\u{1b}[2J"));
        assert!(
            !forged.contains('\n') && !forged.contains('\u{1b}'),
            "{forged}"
        );
        assert!(identity_shown(Some(&"i".repeat(500))).ends_with("…`"));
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
    fn a_bridge_asking_too_much_or_a_token_not_given_is_not_used() {
        assert_eq!(unusable(Admission::Pow(MAX_POW), false), None);
        assert_eq!(unusable(Admission::None, false), None);
        assert!(unusable(Admission::Pow(MAX_POW + 1), true).is_some());
        assert!(unusable(Admission::Token, false).is_some());
        assert_eq!(unusable(Admission::Token, true), None);
    }

    #[test]
    fn a_clients_tokens_are_one_per_bridge_and_errors_never_show_them() {
        let (one, two) = (Keys::generate().public_key(), Keys::generate().public_key());
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        let text = format!("{} {a}\n\n{} {b}\n", one.to_bech32().unwrap(), two.to_hex());
        let read = read_tokens(&text).unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!((read[0].0, read[0].1.as_str()), (one, a.as_str()));
        assert_eq!((read[1].0, read[1].1.as_str()), (two, b.as_str()));
        for wrong in [
            String::new(),
            format!("{} {a}\n{} {b}\n", one.to_hex(), one.to_hex()),
            format!("{} {a} extra\n", one.to_hex()),
            format!("{} {}\n", one.to_hex(), a.to_uppercase()),
            format!("not-a-key {a}\n"),
            a.clone(),
        ] {
            let why = read_tokens(&wrong).unwrap_err();
            assert!(
                !why.contains(&a) && !why.contains(&a.to_uppercase()),
                "{why}"
            );
        }
        // Only with --bridge.
        let given: Vec<String> = ["--bridge-tokens", "/nonexistent"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let args = Args::parse(&given, &["bridge", "bridge-tokens"], &[]).unwrap();
        assert!(matches!(tokens(&args), Err(Failure::Usage(_))));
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

    #[test]
    fn tokens_are_minted_only_into_files_that_are_not_one() {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-bridge-mint-{}",
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let name = |file: &str| dir.join(file).to_str().unwrap().to_string();
        let (key, tokens, out) = (name("bridge.key"), name("tokens"), name("handout"));
        ok(bridge_key(&key));
        // A key without a newline at its end, as one written by hand may be.
        let written = std::fs::read_to_string(&key).unwrap();
        std::fs::write(&key, written.trim_end()).unwrap();
        let key_text = std::fs::read_to_string(&key).unwrap();
        let minting = |key: &str, tokens: &str, out: &str| {
            let given: Vec<String> = ["--key-file", key, "--tokens-file", tokens, "--out", out]
                .iter()
                .map(|s| s.to_string())
                .collect();
            mint(&given)
        };
        let same_file = |minted: Result<(), Failure>| match minted {
            Err(Failure::Failed(why)) => assert!(why.contains("same file"), "{why}"),
            _ => panic!("minted into a file named twice"),
        };
        // The tokens file named as the key: the key is left as it was, and no handout.
        same_file(minting(&key, &key, &out));
        assert_eq!(std::fs::read_to_string(&key).unwrap(), key_text);
        assert!(!Path::new(&out).exists());
        // The handout named as the tokens file, or as its log: neither is made.
        same_file(minting(&key, &tokens, &tokens));
        assert!(!Path::new(&tokens).exists());
        same_file(minting(&key, &tokens, &format!("{tokens}.spent")));
        assert!(!Path::new(&tokens).exists() && !Path::new(&format!("{tokens}.spent")).exists());
        // Four files: one token, in the tokens file as a hash and in the handout with the bridge's key.
        assert!(minting(&key, &tokens, &out).is_ok());
        assert_eq!(std::fs::read_to_string(&tokens).unwrap().lines().count(), 1);
        let handout = std::fs::read_to_string(&out).unwrap();
        assert_eq!(handout.lines().count(), 1);
        assert!(handout.starts_with("npub1"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
