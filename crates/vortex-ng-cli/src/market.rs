//! `vortex-ng orderbook` and `vortex-ng maker`: the commands that talk to relays and to a node.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

use vortex_ng_bridge::announce::BridgeAddress;
use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_channel::Channel;
use vortex_ng_channel::set::{ChannelSet, DynChannel};
use vortex_ng_core::bitcoin::{Address, Network, OutPoint, TxOut};
use vortex_ng_core::bond::BondValueParams;
use vortex_ng_core::lnclose::CloseEvidence;
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_core::offer::{CjFee, Offer, Pit, RelativeFee};
use vortex_ng_core::protocol::{NOSTR_HOSTID, ONION_HOSTID};
use vortex_ng_core::sig::InputSigner;
use vortex_ng_irc::codec::Hostid;
use vortex_ng_irc::{IrcChannel, IrcConfig, IrcServer};
use vortex_ng_maker::{Maker, MakerConfig};
use vortex_ng_node::{
    CONNECT_TIMEOUT, MAX_BOND_LOOKUPS, MakerReport, MakerService, NodeError, OfferFee, OfferPolicy,
    channel_network, fetch_orderbook_for, run_taker, serve_maker,
};
use vortex_ng_nostr::client::{NickClient, unix_now};
use vortex_ng_nostr::keys::NickKeys;
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_onion::wire::is_v3_onion;
use vortex_ng_onion::{Directory, OnionChannel, OnionConfig, PeerPolicy, Serve};
use vortex_ng_taker::{
    Coin, DEFAULT_BONDLESS_ALLOWANCE, Taker, TakerConfig, TakerError, choose_coins, podle_for,
    verify_bond,
};
use vortex_ng_wallet::{MIXDEPTHS, PitWallet};

use crate::args::Args;
use crate::bridge::{Route, route};
use crate::claims::Claims;
use crate::podle_log::PodleLog;
use crate::seen_log::SeenLog;
use crate::tor::Way;
use crate::wallet::{failed, network_name, parse};
use crate::{Failure, lightning, secret, wallet};

/// The options that say how to reach the node.
const RPC_OPTIONS: [&str; 4] = [
    "rpc-url",
    "rpc-cookie-file",
    "rpc-user",
    "rpc-password-file",
];

fn usage(why: &str) -> Failure {
    Failure::Usage(why.into())
}

/// The relays `--relays` names: one to eight `ws://` or `wss://` URLs of at most 256 bytes, separated by
/// commas.
pub(crate) fn relays(args: &Args) -> Result<Vec<String>, Failure> {
    let wrong = || {
        usage(
            "`--relays` is one to eight ws:// or wss:// URLs of at most 256 bytes, separated by commas",
        )
    };
    let Some(given) = args.get("relays") else {
        return Ok(Vec::new());
    };
    // A relay named twice is one relay: it is used, and counted, once.
    let mut relays: Vec<String> = Vec::new();
    for relay in given.split(',').map(|relay| relay.trim().to_string()) {
        if !relays.contains(&relay) {
            relays.push(relay);
        }
    }
    // A relay tag's rule (the draft's common tags).
    if relays.is_empty()
        || relays.len() > vortex_ng_nostr::MAX_RELAY_TAGS
        || !relays.iter().all(|r| vortex_ng_nostr::valid_relay_url(r))
    {
        return Err(wrong());
    }
    Ok(relays)
}

/// How long a coinjoin's coins stay held past its round's deadline. The deadline is checked between messages, so
/// the round may still be answering, signing or checking its last one when the deadline passes.
const HOLD_PAST_DEADLINE: Duration = Duration::from_secs(60);

/// How long a coinjoin's steps between its round's window opening and the round itself may take: the coins'
/// hold, their checks and the commitment's record. They come out of the round's time, so past this the round
/// does not start.
const BEFORE_ROUND: Duration = Duration::from_secs(60);

/// A coinjoin round that gathers offers for `wait` seconds: when it must end (`now`, plus the gathering, plus five
/// minutes for the round itself) and the Unix second its coins are held until. Both come from one moment, so
/// whatever runs between that moment and the round comes out of the round's time.
/// The hold ends [`HOLD_PAST_DEADLINE`] after the deadline at the earliest: `now_unix` is whole seconds, rounded
/// down, so one more second is added.
fn round_window(wait: u32, now_unix: u64, now: Instant) -> (Instant, u64) {
    let round_time = Duration::from_secs(u64::from(wait) + 300);
    (
        now + round_time,
        now_unix + round_time.as_secs() + HOLD_PAST_DEADLINE.as_secs() + 1,
    )
}

/// How long a relay has to hand over its NIP-11 document.
const NIP11_TIMEOUT: Duration = Duration::from_secs(30);

/// The relays of `relays` a command uses: those whose NIP-11 document shows they can carry the channel (the
/// draft's relay requirements), each read on a path no nick uses. On regtest every relay is used, as local
/// test relays serve no document. Fewer than three relays from different operators is allowed, with a word.
async fn usable_relays(
    network: &str,
    relays: &[String],
    outbound: &Outbound,
) -> Result<Vec<String>, Failure> {
    if network == "regtest" {
        return Ok(relays.to_vec());
    }
    let checked = vortex_ng_nostr::nip11::check_all(relays, outbound, NIP11_TIMEOUT).await;
    let (usable, operators) = pick_relays(relays, checked);
    if usable.is_empty() {
        return Err(failed(
            "no relay given can carry the channel (see above): nothing was sent",
        ));
    }
    if operators < 3 {
        eprintln!(
            "vortex-ng: {} usable relay(s) from {operators} operator(s): use at least three relays run by \
             different operators, so that no one of them sees every message or can stop the channel.",
            usable.len()
        );
    }
    Ok(usable)
}

/// The relays whose check passed, each one not used named on stderr with why, and how many operators the usable
/// ones have at least: one per distinct key their documents give, and one for each relay whose gives none.
fn pick_relays(
    relays: &[String],
    checked: Vec<Result<vortex_ng_nostr::nip11::RelayDocument, String>>,
) -> (Vec<String>, usize) {
    let mut usable = Vec::new();
    let mut keys = HashSet::new();
    let mut unnamed = 0;
    for (relay, result) in relays.iter().zip(checked) {
        match result {
            Ok(doc) => {
                usable.push(relay.clone());
                match doc.operator {
                    Some(key) => {
                        keys.insert(key);
                    }
                    None => unnamed += 1,
                }
            }
            Err(why) => eprintln!("vortex-ng: not using {relay}: {why}"),
        }
    }
    (usable, keys.len() + unnamed)
}

/// Directory nodes a command may use at most.
pub(crate) const MAX_DIRECTORIES: usize = 16;

/// Where a command meets other peers: Nostr relays, JoinMarket's onion directory nodes (directly, or through
/// bridges over Nostr), IRC servers.
struct Meeting {
    relays: Vec<String>,
    directories: Vec<Directory>,
    bridges: Vec<BridgeAddress>,
    /// Tokens for those bridges that ask for one.
    bridge_tokens: Vec<(nostr::key::PublicKey, vortex_ng_bridge::token::Token)>,
    irc: Vec<IrcServer>,
}

impl Meeting {
    fn describe(&self) -> String {
        let directories = match (self.directories.len(), self.bridges.len()) {
            (given, 0) => format!("{given} directory node(s)"),
            (0, bridges) => format!("the directory nodes of {bridges} bridge(s)"),
            (given, bridges) => format!("{given} directory node(s) through {bridges} bridge(s)"),
        };
        format!(
            "{} relay(s), {directories}, {} IRC server(s)",
            self.relays.len(),
            self.irc.len()
        )
    }
}

/// IRC servers a command may use at most.
const MAX_IRC: usize = 4;

/// `--directories`: one to sixteen `host:port`, each with `#id` if it is not a v3 onion and names an identity
/// (JMP-0005). A location given again is taken once, with the identity given in either place; two different
/// identities for one location are refused, so that neither is dropped without a word.
pub(crate) fn directories(given: &str) -> Result<Vec<Directory>, Failure> {
    let wrong = || {
        usage(
            "`--directories` is one to sixteen host:port (each with #id for a directory that is not a v3 onion \
             and names an identity), separated by commas",
        )
    };
    let mut list: Vec<Directory> = Vec::new();
    for text in given.split(',') {
        let directory = Directory::parse_with_id(text).ok_or_else(wrong)?;
        let Some(known) = list
            .iter_mut()
            .find(|d| d.host == directory.host && d.port == directory.port)
        else {
            list.push(directory);
            continue;
        };
        match (&known.id, directory.id) {
            (_, None) => {}
            (None, given) => known.id = given,
            (Some(kept), Some(given)) if *kept == given => {}
            (Some(_), Some(_)) => {
                return Err(Failure::Usage(format!(
                    "`--directories` gives the directory node {}:{} two identities",
                    known.host, known.port
                )));
            }
        }
    }
    if list.is_empty() || list.len() > MAX_DIRECTORIES {
        return Err(wrong());
    }
    Ok(list)
}

/// `--relays`, `--directories` and `--irc`: at least one of them.
fn meeting(args: &Args) -> Result<Meeting, Failure> {
    let relays = relays(args)?;
    let directories = match args.get("directories") {
        None => Vec::new(),
        Some(given) => directories(given)?,
    };
    let irc = match args.get("irc") {
        None => Vec::new(),
        Some(given) => {
            let parsed: Option<Vec<IrcServer>> = given.split(',').map(IrcServer::parse).collect();
            match parsed {
                Some(list) if !list.is_empty() && list.len() <= MAX_IRC => list,
                _ => {
                    return Err(usage(
                        "`--irc` is one to four host:port (or irc://, ircs://), separated by commas",
                    ));
                }
            }
        }
    };
    let bridges = crate::bridge::addresses(args)?;
    let bridge_tokens = crate::bridge::tokens(args)?;
    if relays.is_empty() && directories.is_empty() && bridges.is_empty() && irc.is_empty() {
        return Err(usage(
            "give at least one of `--relays`, `--directories`, `--bridge`, `--irc`",
        ));
    }
    Ok(Meeting {
        relays,
        directories,
        bridges,
        bridge_tokens,
        irc,
    })
}

impl Meeting {
    /// JoinMarket's onion directories and IRC are for regtest only in this pre-release (ADR 0007): nothing
    /// here has been tried on a live network. Outside regtest they also need Tor; that is checked first,
    /// so the rule is already in force on the day the regtest limit goes.
    fn allowed_on(&self, network: Network, proxied: bool) -> Result<(), Failure> {
        let legacy =
            !self.directories.is_empty() || !self.bridges.is_empty() || !self.irc.is_empty();
        if !legacy || network == Network::Regtest {
            return Ok(());
        }
        // Through a bridge the directories need no Tor of ours: that is what a bridge is for.
        let need_tor =
            (!self.directories.is_empty() && self.bridges.is_empty()) || !self.irc.is_empty();
        Err(failed(if proxied || !need_tor {
            "JoinMarket's onion directories, bridges to them and IRC are enabled on regtest only in this \
             pre-release"
        } else {
            "outside regtest JoinMarket's onion directories and IRC need Tor (leave out `--direct`), and in \
             this pre-release they are enabled on regtest only"
        }))
    }
}

/// The node `--rpc-url` names, authenticated with its cookie file or with a user and password, and checked
/// to be on `network`.
pub(crate) fn node(args: &Args, network: Network) -> Result<CoreRpc, Failure> {
    let url = args.required("rpc-url").map_err(Failure::Usage)?;
    let auth = match (args.get("rpc-cookie-file"), args.get("rpc-user")) {
        (Some(cookie), None) => Auth::CookieFile(cookie.into()),
        (None, Some(user)) => {
            let password = secret::obtain("RPC password", args.get("rpc-password-file"), false)
                .map_err(failed)?;
            Auth::UserPass(user.to_string(), String::clone(&password))
        }
        _ => {
            return Err(usage(
                "give the node's `--rpc-cookie-file <file>`, or `--rpc-user <name>`",
            ));
        }
    };
    let rpc = CoreRpc::new(url, &auth, Duration::from_secs(60)).map_err(failed)?;
    let on = rpc.network().map_err(|e| failed(format!("{url}: {e}")))?;
    if on != network {
        return Err(failed(format!(
            "the node at {url} is on {}, not {}",
            network_name(on),
            network_name(network)
        )));
    }
    Ok(rpc)
}

pub(crate) fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(failed)
}

/// The pit's wallet from `file`, past every address a command on it handed out (`<wallet>.claims`), and that
/// file, for the coins and addresses commands on one wallet share.
fn open_pit_wallet(
    args: &Args,
    file: &vortex_ng_wallet::file::WalletFile,
    pit: Pit,
) -> Result<(PitWallet, Claims), Failure> {
    let path = Path::new(args.required("wallet").map_err(Failure::Usage)?);
    let mut pit_wallet = PitWallet::new(&file.seed().map_err(failed)?, pit).map_err(failed)?;
    let claims = Claims::open(path).map_err(failed)?;
    claims.apply(&mut pit_wallet).map_err(failed)?;
    Ok((pit_wallet, claims))
}

fn fee_text(offer: &Offer) -> String {
    match &offer.cjfee {
        CjFee::Relative(fee) => fee.as_str().to_string(),
        CjFee::Absolute(sats) => sats.to_string(),
    }
}

/// `--serve-onion <name>.onion:<port>`: an onion service the operator's Tor already forwards to
/// `127.0.0.1:<port>`. Only a maker serves, and only with directories, which tell takers where it is.
fn serve(args: &Args, meeting: &Meeting) -> Result<Serve, Failure> {
    let Some(given) = args.get("serve-onion") else {
        return Ok(Serve::None);
    };
    let wrong = || {
        usage(
            "`--serve-onion` is <name>.onion:<port>, a v3 onion service your Tor daemon forwards to \
             127.0.0.1:<port>",
        )
    };
    let (host, port) = given.rsplit_once(':').ok_or_else(wrong)?;
    let port: u16 = port.parse().map_err(|_| wrong())?;
    if !is_v3_onion(host) || port == 0 {
        return Err(wrong());
    }
    if !meeting.bridges.is_empty() {
        return Err(usage(
            "`--serve-onion` and `--bridge` exclude each other: a nick that reaches the directory nodes through a \
             bridge does not serve",
        ));
    }
    if meeting.directories.is_empty() {
        return Err(usage(
            "`--serve-onion` needs `--directories`: takers learn a maker's onion from the directory nodes",
        ));
    }
    Ok(Serve::Onion {
        host: host.to_string(),
        port,
    })
}

/// Who the channels speak for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// One nick on every channel: takers and bond checks know a maker by its nick.
    Maker,
    /// A different nick on each channel, so the channels cannot be linked through it.
    Taker,
}

/// The channels a command uses, as one set, and a label for each, in the set's order (what `channel_of`
/// indexes). `serve` is what the onion channel serves; a taker's is `Serve::None`. `route` is how the onion
/// channel reaches the directories ([`crate::bridge::route`] for `meeting`).
async fn channels(
    network: &str,
    meeting: &Meeting,
    outbound: &Outbound,
    role: Role,
    serve: Serve,
    route: Route,
) -> Result<(ChannelSet, Vec<String>), Failure> {
    let maker = NickIdentity::generate();
    let identity = || match role {
        Role::Maker => maker.clone(),
        Role::Taker => NickIdentity::generate(),
    };
    let mut set: Vec<Box<dyn DynChannel>> = Vec::new();
    let mut labels = Vec::new();
    if !meeting.relays.is_empty() {
        let relays = usable_relays(network, &meeting.relays, outbound).await?;
        let keys = NickKeys::from_identity(identity()).map_err(failed)?;
        let nostr = NickClient::connect_via(keys, network, &relays, outbound, CONNECT_TIMEOUT)
            .await
            .map_err(failed)?;
        set.push(Box::new(nostr));
        labels.push("nostr".to_string());
    }
    // Through bridges, when given: every directory goes through one of them.
    let Route {
        tunnel,
        directories,
    } = route;
    let onion = !directories.is_empty();
    if onion {
        let config = OnionConfig {
            directories,
            network: network.to_string(),
            timeout: if tunnel.is_some() {
                crate::bridge::ATTEMPT
            } else {
                Duration::from_secs(60)
            },
            // A taker connects directly to makers that serve an onion; on regtest, where setups run without
            // Tor, to loopback addresses too. A nick behind a bridge connects to nobody but the bridge.
            peers: if tunnel.is_some() {
                PeerPolicy::Relay
            } else if network == "regtest" {
                PeerPolicy::Local
            } else {
                PeerPolicy::Onion
            },
            // A maker serves the onion `--serve-onion` names, which the operator's Tor forwards to a loopback
            // port. Publishing one through Tor's control port is not offered yet. A loopback location is only
            // for joinmarket-clientserver's regtest testing mode: JoinMarket-NG's directories refuse a
            // location that is not a v3 onion.
            serve,
            tunnel,
        };
        let onion = OnionChannel::connect(identity(), config, outbound)
            .await
            .map_err(failed)?;
        set.push(Box::new(onion));
        labels.push("onion".to_string());
    }
    // The signature domains of all the channels must stay apart: a line signed for one must never verify on
    // another (IRC's is the server's NETWORK name; see vortex_ng_irc::codec::Hostid).
    let mut domains: Vec<String> = Vec::new();
    if !meeting.relays.is_empty() {
        domains.push(NOSTR_HOSTID.to_string());
    }
    if onion {
        domains.push(ONION_HOSTID.to_string());
    }
    for server in &meeting.irc {
        let config = IrcConfig {
            server: server.clone(),
            network: network.to_string(),
            timeout: Duration::from_secs(60),
        };
        let irc = IrcChannel::connect(identity(), config, outbound)
            .await
            .map_err(failed)?;
        let domain = irc.hostid();
        if let Some(other) = domains.iter().find(|d| Hostid::confusable(d, &domain)) {
            return Err(failed(format!(
                "the IRC server {}:{} signs as \"{domain}\", which could be mistaken for \"{other}\"",
                server.host, server.port
            )));
        }
        domains.push(domain);
        set.push(Box::new(irc));
        labels.push(format!("irc {}:{}", server.host, server.port));
    }
    Ok((ChannelSet::new(set).map_err(failed)?, labels))
}

/// `vortex-ng orderbook`: ask the makers on the chosen channels what they offer.
pub(crate) fn orderbook(rest: &[String]) -> Result<(), Failure> {
    let mut valued = vec![
        "network",
        "relays",
        "directories",
        "bridge",
        "bridge-tokens",
        "irc",
        "pit",
        "wait",
        "proxy",
    ];
    valued.extend(RPC_OPTIONS);
    let args = parse(rest, &valued, &["direct"])?;
    let network = wallet::network(&args)?;
    let meeting = meeting(&args)?;
    let way = Way::of(&args, Some(network))?;
    meeting.allowed_on(network, way.is_proxied())?;
    // Tor is found (or not) before anything is held, committed or asked.
    let outbound = way.outbound()?;
    let only = match args.get("pit") {
        Some(_) => Some(wallet::pit(&args)?.0),
        None => None,
    };
    let wait = args.number("wait", 15, 1..=600).map_err(Failure::Usage)?;
    // With a node the makers' fidelity bonds are verified; without, they are only counted.
    let chain = match args.get("rpc-url") {
        Some(_) => Some(node(&args, network)?),
        None => None,
    };
    let channel = channel_network(network);
    let (us, seen_on, book) = runtime()?.block_on(async {
        let route = route(
            channel,
            &meeting.bridges,
            &meeting.bridge_tokens,
            &meeting.directories,
            &outbound,
        )
        .await?;
        let (mut client, labels) = channels(
            channel,
            &meeting,
            &outbound,
            Role::Taker,
            Serve::None,
            route,
        )
        .await?;
        let usable = |offer: &Offer| {
            only.is_none_or(|pit| offer.offer_type.pit == pit)
                .then_some(0)
        };
        let gather = Duration::from_secs(wait.into());
        let book = fetch_orderbook_for(&mut client, channel, gather, usable)
            .await
            .map_err(failed)?;
        // The nick each maker knows us by (a bond proof is made out to it).
        let us: std::collections::HashMap<String, String> = book
            .offers
            .iter()
            .filter_map(|(nick, _)| {
                let route = book.route(nick)?;
                Some((nick.clone(), client.nick_on(route).to_string()))
            })
            .collect();
        // The channel each maker answered on.
        let seen_on: std::collections::HashMap<String, String> = book
            .offers
            .iter()
            .filter_map(|(nick, _)| {
                let route = book.route(nick)?;
                let label = labels.get(client.channel_of(route))?;
                Some((nick.clone(), label.clone()))
            })
            .collect();
        client.shutdown().await;
        Ok::<_, Failure>((us, seen_on, book))
    })?;

    let offers: Vec<&(String, Offer)> = book
        .offers
        .iter()
        .filter(|(_, offer)| only.is_none_or(|pit| offer.offer_type.pit == pit))
        .collect();
    if offers.is_empty() {
        println!(
            "No offers on {} within {wait} s ({}).",
            network_name(network),
            meeting.describe()
        );
        return Ok(());
    }
    // A bond proof is made out to our nick: it is checked once per maker, for at most a bounded number.
    let height = match &chain {
        Some(chain) => Some(chain.tip_height().map_err(failed)?),
        None => None,
    };
    let mut lookups = 0;
    let mut bond_of = |nick: &str| -> String {
        let (Some(proof), Some(me)) = (book.proofs.get(nick), us.get(nick)) else {
            return "-".into();
        };
        let (Some(chain), Some(height)) = (&chain, height) else {
            return "unverified".into();
        };
        if lookups >= MAX_BOND_LOOKUPS {
            return "unchecked".into();
        }
        lookups += 1;
        match verify_bond(
            proof,
            me,
            nick,
            chain,
            height,
            unix_now(),
            BondValueParams::default(),
        ) {
            Ok(bond) => bond.value.to_string(),
            Err(_) => "invalid".into(),
        }
    };
    println!(
        "{:<18} {:<12} {:>12} {:>14} {:>7} {:>10}  {:<12} channel",
        "maker", "offer", "min (sat)", "max (sat)", "txfee", "fee", "bond"
    );
    let mut bonds: std::collections::HashMap<&str, String> = std::collections::HashMap::new();
    for (nick, offer) in offers {
        if !bonds.contains_key(nick.as_str()) {
            let bond = bond_of(nick);
            bonds.insert(nick, bond);
        }
        println!(
            "{:<18} {:<12} {:>12} {:>14} {:>7} {:>10}  {:<12} {}",
            nick,
            offer.offer_type.command(),
            offer.minsize,
            offer.maxsize,
            offer.txfee,
            fee_text(offer),
            bonds.get(nick.as_str()).map_or("-", String::as_str),
            seen_on.get(nick.as_str()).map_or("-", String::as_str)
        );
    }
    Ok(())
}

/// `vortex-ng maker`: offer the wallet's coins for CoinJoins until stopped.
pub(crate) fn maker(rest: &[String]) -> Result<(), Failure> {
    let mut valued = vec![
        "wallet",
        "password-file",
        "relays",
        "directories",
        "bridge",
        "bridge-tokens",
        "irc",
        "pit",
        "fee-rel",
        "fee-abs",
        "txfee",
        "min-size",
        "max-size",
        "upkeep",
        "proxy",
        "serve-onion",
    ];
    valued.extend(RPC_OPTIONS);
    let args = parse(rest, &valued, &["direct"])?;
    let meeting = meeting(&args)?;
    let serve = serve(&args, &meeting)?;
    let (pit, pit_name) = wallet::pit(&args)?;
    let fee = match (
        args.get("fee-rel"),
        args.sats("fee-abs").map_err(Failure::Usage)?,
    ) {
        (Some(fraction), None) => {
            if RelativeFee::parse(fraction).is_none() {
                return Err(usage(
                    "`--fee-rel` is a fraction of the amount, such as 0.001",
                ));
            }
            OfferFee::Relative(fraction.to_string())
        }
        (None, Some(sats)) => OfferFee::Absolute(sats),
        _ => {
            return Err(usage(
                "give the fee asked: `--fee-rel <fraction>` or `--fee-abs <sats>`",
            ));
        }
    };
    let policy = OfferPolicy {
        fee,
        txfee: args.sats("txfee").map_err(Failure::Usage)?.unwrap_or(0),
        min_size: args
            .sats("min-size")
            .map_err(Failure::Usage)?
            .unwrap_or(100_000),
        max_size: args.sats("max-size").map_err(Failure::Usage)?,
    };
    if policy.min_size == 0 || policy.max_size.is_some_and(|max| max < policy.min_size) {
        return Err(usage("`--min-size` is at least 1 and at most `--max-size`"));
    }
    let upkeep = args
        .number("upkeep", 30, 1..=3600)
        .map_err(Failure::Usage)?;
    if args.get("rpc-url").is_none() {
        return Err(usage("`--rpc-url` is required: a maker needs a node"));
    }

    let file = wallet::open(&args)?;
    let network = file.network();
    let way = Way::of(&args, Some(network))?;
    meeting.allowed_on(network, way.is_proxied())?;
    // Tor is found (or not) before anything is held, committed or asked.
    let outbound = way.outbound()?;
    let chain = node(&args, network)?;
    let (pit_wallet, claims) = open_pit_wallet(&args, &file, pit)?;
    let mut maker = Maker::new(MakerConfig::new(Vec::new()), pit_wallet).map_err(failed)?;
    // The commitments seen used in earlier runs are still refused (`<wallet>.commitments`).
    let wallet_path = Path::new(args.required("wallet").map_err(Failure::Usage)?);
    let (log, remembered) = SeenLog::open(wallet_path).map_err(failed)?;
    maker.keep_commitments(remembered, Box::new(log));
    // Other commands on this wallet, such as a joinstr pool round, hold coins and take addresses through
    // `<wallet>.claims`: the maker offers only what nobody else holds.
    maker.share_wallet(Box::new(claims));
    let (verified, announced) = maker.remembered_commitments();
    let service = MakerService {
        policy,
        birthday: file.birthday(),
        upkeep: Duration::from_secs(upkeep.into()),
    };
    let channel = channel_network(network);
    runtime()?.block_on(async {
        let serving = match &serve {
            Serve::Onion { host, port } => Some(format!(
                "serving {host}:{port} on 127.0.0.1:{port}, for takers to connect to directly"
            )),
            _ => None,
        };
        let route = route(
            channel,
            &meeting.bridges,
            &meeting.bridge_tokens,
            &meeting.directories,
            &outbound,
        ).await?;
        let (mut client, _) =
            channels(channel, &meeting, &outbound, Role::Maker, serve, route).await?;
        println!(
            "maker {} in the {pit_name} pit on {}, {}",
            client.nick(),
            network_name(network),
            meeting.describe()
        );
        if let Some(serving) = serving {
            println!("{serving}");
        }
        if verified + announced > 0 {
            println!(
                "remembering {verified} commitment(s) it verified and {announced} announced, from earlier runs"
            );
        }
        let mut report = |report: MakerReport| match report {
            MakerReport::Offering {
                height,
                liquidity,
                offer: Some(offer),
            } => println!(
                "height {height}: offering {} {}-{} sat, fee {}, txfee {} ({liquidity} sat available to one round)",
                offer.offer_type.command(),
                offer.minsize,
                offer.maxsize,
                fee_text(&offer),
                offer.txfee
            ),
            MakerReport::Offering {
                height,
                liquidity,
                offer: None,
            } => println!(
                "height {height}: nothing to offer ({liquidity} sat available to one round is too little)"
            ),
            MakerReport::Trouble(why) => eprintln!("vortex-ng: {why}"),
        };
        serve_maker(
            &mut maker,
            &mut client,
            &chain,
            channel,
            &service,
            None,
            &mut report,
        )
        .await
        .map_err(failed)
    })
}

/// A taker's failure in plain words.
pub(crate) fn taker_failed(error: TakerError) -> Failure {
    match error {
        TakerError::Funds(why) => failed(why),
        TakerError::Maker(nick, why) => failed(format!("maker {nick}: {why}")),
        TakerError::Internal(why) => failed(why),
    }
}

/// The wallet's confirmed coins in `mixdepth`, with their depth at `height`.
pub(crate) fn confirmed_coins(
    wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
) -> Result<Vec<Coin>, Failure> {
    Ok(confirmed_coins_with_origin(wallet, mixdepth, height)?
        .into_iter()
        .map(|(coin, _)| coin)
        .collect())
}

/// The wallet's confirmed coins in `mixdepth`, each with the evidence that a channel close made it, if any.
fn confirmed_coins_with_origin(
    wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
) -> Result<Vec<(Coin, Option<CloseEvidence>)>, Failure> {
    Ok(wallet
        .utxos_with_origin(mixdepth)
        .map_err(failed)?
        .into_iter()
        .filter_map(|(utxo, origin)| {
            let at = utxo.chain_position.confirmation_height_upper_bound()?;
            (at <= height).then(|| {
                (
                    Coin {
                        confirmations: height - at + 1,
                        utxo,
                    },
                    origin,
                )
            })
        })
        .collect())
}

/// `vortex-ng coins`: the wallet's coins by mixdepth, with the ones a channel close paid it marked.
pub(crate) fn coins(rest: &[String]) -> Result<(), Failure> {
    let mut valued = vec!["wallet", "password-file", "pit", "mixdepth"];
    valued.extend(RPC_OPTIONS);
    let args = parse(rest, &valued, &["closes-only", "outpoints"])?;
    let (pit, pit_name) = wallet::pit(&args)?;
    if args.get("rpc-url").is_none() {
        return Err(usage("`--rpc-url` is required: coins come from a node"));
    }
    let only = match args.get("mixdepth") {
        Some(_) => Some(
            args.number("mixdepth", 0, 0..=MIXDEPTHS - 1)
                .map_err(Failure::Usage)?,
        ),
        None => None,
    };
    let file = wallet::open(&args)?;
    let chain = node(&args, file.network())?;
    let (mut pit_wallet, _) = open_pit_wallet(&args, &file, pit)?;
    let height = pit_wallet.sync(&chain, file.birthday()).map_err(failed)?;
    println!(
        "{pit_name} wallet at height {height} ({})",
        network_name(file.network())
    );
    let (mut count, mut total, mut close_count, mut close_total) = (0usize, 0u64, 0usize, 0u64);
    for mixdepth in (0..MIXDEPTHS).filter(|m| only.is_none_or(|only| only == *m)) {
        let mut coins = pit_wallet.utxos_with_origin(mixdepth).map_err(failed)?;
        if args.flag("closes-only") {
            coins.retain(|(_, origin)| origin.is_some());
        }
        if coins.is_empty() {
            continue;
        }
        coins.sort_by_key(|(utxo, _)| Reverse(utxo.txout.value));
        println!("mixdepth {mixdepth}:");
        for (utxo, origin) in coins {
            let sats = utxo.txout.value.to_sat();
            let depth = match utxo.chain_position.confirmation_height_upper_bound() {
                Some(at) if at <= height => format!("{} conf", height - at + 1),
                _ => "unconfirmed".to_string(),
            };
            let outpoint = if args.flag("outpoints") {
                format!("  {}", utxo.outpoint)
            } else {
                String::new()
            };
            let origin_text = origin.map_or_else(String::new, |e| format!("channel close: {e}"));
            println!("  {sats:>14} sat  {depth:>11}  {origin_text}{outpoint}");
            count += 1;
            total += sats;
            if origin.is_some() {
                close_count += 1;
                close_total += sats;
            }
        }
    }
    println!(
        "{count} coin(s), {total} sat; {close_count} coin(s), {close_total} sat of it from channel closes."
    );
    Ok(())
}

/// `vortex-ng balance`: what the wallet holds, confirmed, by mixdepth.
pub(crate) fn balance(rest: &[String]) -> Result<(), Failure> {
    let mut valued = vec!["wallet", "password-file", "pit"];
    valued.extend(RPC_OPTIONS);
    let args = parse(rest, &valued, &[])?;
    let (pit, pit_name) = wallet::pit(&args)?;
    if args.get("rpc-url").is_none() {
        return Err(usage("`--rpc-url` is required: balances come from a node"));
    }
    let file = wallet::open(&args)?;
    let chain = node(&args, file.network())?;
    let (mut pit_wallet, _) = open_pit_wallet(&args, &file, pit)?;
    let height = pit_wallet.sync(&chain, file.birthday()).map_err(failed)?;
    println!(
        "{pit_name} wallet at height {height} ({})",
        network_name(file.network())
    );
    let mut total = 0u64;
    for mixdepth in 0..MIXDEPTHS {
        let coins = confirmed_coins(&pit_wallet, mixdepth, height)?;
        let sum: u64 = coins.iter().map(|c| c.utxo.txout.value.to_sat()).sum();
        total += sum;
        println!(
            "mixdepth {mixdepth}: {sum:>16} sat in {} coin(s)",
            coins.len()
        );
    }
    println!("total:      {total:>16} sat confirmed");
    Ok(())
}

/// The coins of `mixdepth` for a round, and a commitment to one of them.
fn wallet_coins(
    args: &Args,
    cfg: &TakerConfig,
    pit_wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
    log: &PodleLog,
    held: &HashSet<OutPoint>,
) -> Result<(Vec<(OutPoint, TxOut)>, vortex_ng_core::podle::Podle), Failure> {
    let mut candidates = confirmed_coins_with_origin(pit_wallet, mixdepth, height)?;
    // Coins another command on this wallet holds are not ours to spend.
    candidates.retain(|(coin, _)| !held.contains(&coin.utxo.outpoint));
    if args.flag("from-closes") {
        // Only coins a channel close paid the wallet: they are not merged with coins of another history.
        candidates.retain(|(_, origin)| origin.is_some());
        if candidates.is_empty() {
            return Err(failed(format!(
                "no confirmed coin from a channel close in mixdepth {mixdepth}: `vortex-ng coins \
                 --closes-only` lists them (a close needs a wallet address as its delivery address, \
                 and a force close its sweep, to show up here)"
            )));
        }
    }
    let chosen = choose_coins(cfg, candidates.into_iter().map(|(coin, _)| coin).collect())
        .map_err(taker_failed)?;
    // The first commitment of the chosen coins that was never sent: three per coin (NUMS indices 0-2).
    let mut podle = None;
    'coins: for coin in chosen.iter().filter(|coin| coin.fit_to_commit(cfg.amount)) {
        for index in 0..3u8 {
            let candidate =
                podle_for(pit_wallet, mixdepth, &coin.utxo, index).map_err(taker_failed)?;
            if !log.contains(&candidate.commitment()) {
                podle = Some(candidate);
                break 'coins;
            }
        }
    }
    let Some(podle) = podle else {
        return Err(failed(
            "every commitment of the chosen coins has been used (three per coin, spent even by a round \
             that failed): use another mixdepth, or wait for other coins to reach 5 confirmations",
        ));
    };
    let inputs = chosen
        .iter()
        .map(|coin| (coin.utxo.outpoint, coin.utxo.txout.clone()))
        .collect();
    Ok((inputs, podle))
}

/// `vortex-ng coinjoin`: one CoinJoin as the taker.
pub(crate) fn coinjoin(rest: &[String]) -> Result<(), Failure> {
    let mut valued = vec![
        "wallet",
        "password-file",
        "relays",
        "directories",
        "bridge",
        "bridge-tokens",
        "irc",
        "pit",
        "amount",
        "makers",
        "min-makers",
        "mixdepth",
        "destination",
        "fee-rate",
        "max-maker-fee",
        "wait",
        "proxy",
    ];
    valued.extend(RPC_OPTIONS);
    valued.extend(lightning::OPTIONS);
    let args = parse(
        rest,
        &valued,
        &[
            "yes",
            "allow-bondless-fees",
            "strict-routes",
            "from-closes",
            "from-lnd",
            "merge-closes",
            "direct",
        ],
    )?;
    if args.flag("from-closes") && args.flag("from-lnd") {
        return Err(usage(
            "`--from-closes` spends this wallet's close coins, `--from-lnd` the LND node's: one or the other",
        ));
    }
    if args.flag("from-lnd") {
        // The commitment coin comes from this mixdepth and is shown to makers: it is chosen, not defaulted.
        if args.get("mixdepth").is_none() {
            return Err(usage(
                "`--from-lnd` needs `--mixdepth`: the mixdepth whose coin the makers will see",
            ));
        }
    } else if args.flag("merge-closes")
        || lightning::OPTIONS
            .iter()
            .any(|name| args.get(name).is_some())
    {
        // Without this, a forgotten flag would spend this wallet's coins instead of the node's.
        return Err(usage(
            "`--lnd-*` and `--merge-closes` only go with `--from-lnd`",
        ));
    }
    let meeting = meeting(&args)?;
    let (pit, pit_name) = wallet::pit(&args)?;
    let amount = match args.sats("amount").map_err(Failure::Usage)? {
        Some(amount) if amount > 0 => amount,
        _ => return Err(usage("`--amount <sats>` is required")),
    };
    let makers = args.number("makers", 3, 1..=20).map_err(Failure::Usage)? as usize;
    // Off by default: going on with fewer makers than asked for is a smaller anonymity set.
    let min_makers = args
        .number("min-makers", makers as u32, 1..=makers as u32)
        .map_err(Failure::Usage)? as usize;
    let mixdepth = args
        .number("mixdepth", 0, 0..=MIXDEPTHS - 1)
        .map_err(Failure::Usage)?;
    let wait = args.number("wait", 15, 1..=600).map_err(Failure::Usage)?;
    let fee_rate = match args.get("fee-rate") {
        Some(_) => Some(
            args.number("fee-rate", 1, 1..=10_000)
                .map_err(Failure::Usage)?,
        ),
        None => None,
    };
    // Each maker's fee is bounded: 0.1 % of the amount, and no less than 2,000 sat, unless told otherwise.
    let max_maker_fee = args
        .sats("max-maker-fee")
        .map_err(Failure::Usage)?
        .unwrap_or_else(|| (amount / 1000).max(2_000));
    if args.get("rpc-url").is_none() {
        return Err(usage("`--rpc-url` is required: a taker needs a node"));
    }

    let wallet_path = Path::new(args.required("wallet").map_err(Failure::Usage)?);
    let file = wallet::open(&args)?;
    let network = file.network();
    let way = Way::of(&args, Some(network))?;
    meeting.allowed_on(network, way.is_proxied())?;
    // Tor is found (or not) before anything is held, committed or asked.
    let outbound = way.outbound()?;
    let chain = node(&args, network)?;
    let (mut pit_wallet, claims) = open_pit_wallet(&args, &file, pit)?;
    let height = pit_wallet.sync(&chain, file.birthday()).map_err(failed)?;
    let fee_rate_sat_per_kwu = match fee_rate {
        Some(sat_per_vb) => u64::from(sat_per_vb) * 250,
        None => match chain.estimate_fee_rate(3).map_err(failed)? {
            Some(rate) => rate.to_sat_per_kwu().max(250),
            None => {
                return Err(failed(
                    "the node has no fee estimate: give `--fee-rate <sat/vB>`",
                ));
            }
        },
    };
    let cfg = TakerConfig {
        pit,
        network,
        amount,
        makers,
        max_cjfee: max_maker_fee,
        fee_rate_sat_per_kwu,
        max_maker_utxos: 20,
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        // joinmarket-ng's default: a maker without a fidelity bond is taken only at a zero fee.
        bondless_require_zero_fee: !args.flag("allow-bondless-fees"),
        bond_params: BondValueParams::default(),
    };

    // Coins another command on this wallet holds (a maker's round, a joinstr pool) are not ours to spend.
    let held = claims.held_by_others().map_err(failed)?;
    let mut log = PodleLog::open(wallet_path).map_err(failed)?;
    let lnd = if args.flag("from-lnd") {
        Some(lightning::connect(&args, network)?)
    } else {
        None
    };
    let (inputs, podle, committed) = match &lnd {
        Some(lnd) => {
            let merge = args.flag("merge-closes");
            let spend = lightning::Spend { merge, held: &held };
            let selection =
                lightning::select(lnd, &cfg, &pit_wallet, mixdepth, height, &log, spend)?;
            (selection.inputs, selection.podle, Some(selection.committed))
        }
        None => {
            let (inputs, podle) =
                wallet_coins(&args, &cfg, &pit_wallet, mixdepth, height, &log, &held)?;
            (inputs, podle, None)
        }
    };

    let (cj_script, to) = match args.get("destination") {
        Some(text) => {
            let address = Address::from_str(text)
                .map_err(|_| usage("`--destination` is not an address"))?
                .require_network(network)
                .map_err(|_| {
                    failed(format!("{text} is not a {} address", network_name(network)))
                })?;
            (address.script_pubkey(), text.to_string())
        }
        None => {
            let next = (mixdepth + 1) % MIXDEPTHS;
            let address = claims
                .fresh_address(&mut pit_wallet, next, false)
                .map_err(failed)?;
            (
                address.script_pubkey(),
                format!("mixdepth {next} of this wallet"),
            )
        }
    };
    let change = match &lnd {
        Some(lnd) => lnd
            .next_change_script(network, pit == Pit::Tr0)
            .map_err(failed)?,
        None => claims
            .fresh_address(&mut pit_wallet, mixdepth, true)
            .map_err(failed)?
            .script_pubkey(),
    };
    // The round's taker, made before anything is asked or sent: a destination of the wrong kind for the pit is
    // refused here, before the channels, the coins' hold or the commitment's record.
    let commitment = podle.commitment();
    let mut taker = Taker::new(
        cfg.clone(),
        mixdepth,
        inputs.clone(),
        podle,
        cj_script,
        change.clone(),
    )
    .and_then(|taker| taker.allow_fewer_makers(min_makers))
    .map_err(taker_failed)?;
    if args.flag("strict-routes") {
        taker = taker.require_first_hand();
    }
    let total: u64 = inputs.iter().map(|(_, out)| out.value.to_sat()).sum();
    println!(
        "CoinJoin of {amount} sat in the {pit_name} pit with {makers} makers, from {} ({} coin(s), \
         {total} sat), to {to}.",
        if lnd.is_some() {
            "the LND node's channel closes".to_string()
        } else if args.flag("from-closes") {
            format!("mixdepth {mixdepth}, channel closes only")
        } else {
            format!("mixdepth {mixdepth}")
        },
        inputs.len(),
    );
    if let Some((_, coin)) = &committed {
        let sats = coin.value.to_sat();
        println!(
            "Change goes back to the LND node. The node cannot prove a commitment, so one comes from a \
             {sats} sat coin of mixdepth {mixdepth}: the makers see that coin, and can link it to this round."
        );
    }
    println!(
        "Each maker's fee is at most {max_maker_fee} sat; mining fee rate {} sat/vB; makers without a \
         fidelity bond {}.",
        fee_rate_sat_per_kwu.div_ceil(250),
        if cfg.bondless_require_zero_fee {
            "only at a zero fee"
        } else {
            "may charge a fee"
        }
    );
    if min_makers < makers {
        println!(
            "If makers fail, the round goes on with as few as {min_makers}: a smaller anonymity set."
        );
    }
    if !args.flag("yes") && !secret::confirm("Proceed?").map_err(failed)? {
        return Err(failed("not confirmed: nothing was sent"));
    }

    // The channels first. Reaching the directories (through bridges, trying one after another) takes time of
    // its own, which neither the node's lease, the coins' hold nor the round's deadline should spend; and a
    // channel that cannot be reached, or a bridge that cannot be used, costs neither the coins nor the
    // commitment.
    let channel = channel_network(network);
    let rt = runtime()?;
    let _in_runtime = rt.enter();
    let mut client = rt.block_on(async {
        let route = route(
            channel,
            &meeting.bridges,
            &meeting.bridge_tokens,
            &meeting.directories,
            &outbound,
        )
        .await?;
        let (client, _) = channels(
            channel,
            &meeting,
            &outbound,
            Role::Taker,
            Serve::None,
            route,
        )
        .await?;
        Ok::<_, Failure>(client)
    })?;

    // The node keeps these coins for the round; if the round fails, dropping the lease gives them back.
    let outpoints: Vec<OutPoint> = inputs.iter().map(|(outpoint, _)| *outpoint).collect();
    let lease = match &lnd {
        Some(lnd) => Some(lnd.lease(&outpoints).map_err(failed)?),
        None => None,
    };
    if let Some(lnd) = &lnd {
        lightning::check_before_round(lnd, &inputs)?;
    }
    // One window for the whole round, from here (`round_window`). The steps before the round (the coins' hold,
    // their checks, the commitment's record) come out of it and must be done by `ready_by`, or the round does
    // not start: so it keeps its time, and the hold and the node's lease outlast it.
    let start = Instant::now();
    let (round_deadline, held_until) = round_window(wait, unix_now(), start);
    let ready_by = start + BEFORE_ROUND;
    if lease
        .as_ref()
        .is_some_and(|lease| lease.expires() < round_deadline + HOLD_PAST_DEADLINE)
    {
        return Err(failed(
            "the node took so long to check the round that its lease on the coins would end before the round \
             does: nothing was sent",
        ));
    }
    // Held in `<wallet>.claims` until past the round's deadline, so that a maker or a pool on this wallet puts
    // none of them into another transaction: the coins going in and, for a round from the node, the wallet's
    // coin committed to, which must stay unspent until the makers have checked the commitment. The hold is
    // taken once, and stands from here to the end of the round.
    let mut claimed = outpoints.clone();
    claimed.extend(committed.iter().map(|(outpoint, _)| *outpoint));
    if !claims.hold_until(&claimed, held_until).map_err(failed)? {
        return Err(failed(
            "another command on this wallet has just taken one of these coins: nothing was sent",
        ));
    }
    // Another command holding the claims file may have kept this one waiting for it (and a hold already over
    // is not kept on disk).
    if unix_now() >= held_until || Instant::now() >= ready_by {
        let _ = claims.release(&claimed);
        return Err(failed(
            "waiting for the wallet's claims file took up the round's time: nothing was sent",
        ));
    }
    // The coins were chosen before the channels connected, and a coin can be spent meanwhile: by another command
    // on this wallet whose hold has ended, or on the LND path by the node itself (its sweeper, say). Its lease
    // keeps the node from picking them from now on, but does not show they were unspent when it was taken. So
    // each coin the round spends, and the coin committed to, must still be unspent, as chosen; the node's
    // mempool counts.
    for (outpoint, txout) in inputs.iter().chain(committed.iter()) {
        let still = chain.utxo(outpoint).map_err(failed);
        let unspent = matches!(&still, Ok(Some(utxo))
            if utxo.value == txout.value && utxo.script_pubkey == txout.script_pubkey);
        if !unspent {
            let _ = claims.release(&claimed);
            return Err(match still {
                Err(e) => e,
                _ => failed(format!(
                    "coin {outpoint} was spent since it was chosen: nothing was sent"
                )),
            });
        }
    }
    // From here the commitment counts as used, whatever becomes of the round. Another command on this wallet
    // may have used it since it was picked (while the channels connected, say): then it is not sent. Nor is it
    // when the steps above, or another command holding the log, took past `ready_by`.
    let recorded = log.record(&commitment, ready_by);
    if !matches!(recorded, Ok(true)) {
        let _ = claims.release(&claimed);
        return Err(match recorded {
            Err(why) => failed(why),
            _ => failed(
                "another command on this wallet has just used this commitment: nothing was sent, run it \
                 again to pick another",
            ),
        });
    }
    let signer: &dyn InputSigner = match &lnd {
        Some(lnd) => lnd,
        None => &pit_wallet,
    };
    let tx = rt.block_on(async {
        let gather = Duration::from_secs(wait.into());
        let round = run_taker(
            &mut taker,
            signer,
            &mut client,
            &chain,
            &cfg,
            gather,
            round_deadline,
        )
        .await;
        client.shutdown().await;
        round.map_err(|e| match e {
            NodeError::Taker(e) => taker_failed(e),
            NodeError::Timeout => failed("the makers did not finish the round in time"),
            other => failed(other),
        })
    });
    // A round that did not finish lets its coins go at once.
    let tx = match tx {
        Ok(tx) => tx,
        Err(e) => {
            let _ = claims.release(&claimed);
            return Err(e);
        }
    };
    // Nothing is broadcast yet: a refusal, or a failed call, lets the coins go too.
    let refused = match chain.test_accept(&tx) {
        Ok(Ok(())) => None,
        Ok(Err(why)) => Some(failed(format!(
            "the node refuses the transaction ({why}): nothing was broadcast"
        ))),
        Err(e) => Some(failed(format!("{e}: nothing was broadcast"))),
    };
    if let Some(e) = refused {
        let _ = claims.release(&claimed);
        return Err(e);
    }
    // The round, or the node's answers, may have run late: a broadcast after the coins' hold or the node's
    // lease ended could meet another spend of them. Nothing is broadcast yet, so they can still go back.
    if unix_now() >= held_until
        || lease
            .as_ref()
            .is_some_and(|lease| Instant::now() >= lease.expires())
    {
        let _ = claims.release(&claimed);
        return Err(failed(
            "the coins' hold or the node's lease ran out before the broadcast: nothing was broadcast",
        ));
    }
    // A failed call does not prove the transaction did not get out, so the coins are never simply given
    // back from here: the node could pick one and conflict with it. The hold in `<wallet>.claims` runs out
    // by itself, and the node's lease is kept (a day, or past the mempool's expiry). If the node does not
    // take the longer lease, the one it has runs on, and it may offer the coins again sooner.
    let broadcast = chain.broadcast(&tx);
    if let Some(lease) = lease {
        let held = if broadcast.is_ok() {
            lease.hold_past_mempool_expiry()
        } else {
            lease.hold_for_a_day()
        };
        if let Err(e) = held {
            eprintln!(
                "vortex-ng: the node did not extend its lease on the round's coins ({e}): it may offer them \
                 for another spend within twenty minutes, before the round confirms."
            );
        }
    }
    let txid = broadcast.map_err(failed)?;
    let kept: u64 = tx
        .output
        .iter()
        .filter(|out| out.script_pubkey == change)
        .map(|out| out.value.to_sat())
        .sum();
    println!("Broadcast {txid}");
    if taker.makers_in_round() < makers {
        println!(
            "{} of the {makers} makers asked for took part.",
            taker.makers_in_round()
        );
    }
    println!(
        "{amount} sat to {to}; {} sat in maker and mining fees; {kept} sat change.",
        total.saturating_sub(amount).saturating_sub(kept)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use vortex_ng_nostr::nip11::RelayDocument;

    use super::*;

    #[test]
    fn a_directory_given_twice_keeps_its_identity() {
        let one = |given: &str| match directories(given) {
            Ok(list) => list,
            Err(Failure::Usage(why) | Failure::Failed(why)) => panic!("{given}: {why}"),
        };
        let pinned = Some("dir.test:5222".to_string());
        // Wherever the identity is given, it is kept, and the location is taken once.
        for given in [
            "127.0.0.1:7000,127.0.0.1:7000#dir.test:5222",
            "127.0.0.1:7000#dir.test:5222,127.0.0.1:7000",
            "127.0.0.1:7000#dir.test:5222,127.0.0.1:7000#dir.test:5222",
        ] {
            let list = one(given);
            assert_eq!(list.len(), 1, "{given}");
            assert_eq!(list[0].id, pinned, "{given}");
        }
        assert_eq!(one("127.0.0.1:7000,127.0.0.1:7001").len(), 2);
        // Two identities for one location, or none at all, are refused.
        for wrong in ["127.0.0.1:7000#a,127.0.0.1:7000#b", "", "127.0.0.1:7000#"] {
            assert!(
                matches!(directories(wrong), Err(Failure::Usage(_))),
                "{wrong}"
            );
        }
    }

    #[test]
    fn a_coinjoins_coins_stay_held_past_its_deadline() {
        let (now, now_unix) = (Instant::now(), 1_800_000_000);
        for wait in [1, 15, 600] {
            let (deadline, held_until) = round_window(wait, now_unix, now);
            assert_eq!(deadline - now, Duration::from_secs(u64::from(wait) + 300));
            // The real time at `now` is at most a second past `now_unix`: even then the hold, which ends when the
            // clock reaches `held_until`, outlasts the deadline by HOLD_PAST_DEADLINE.
            let latest_deadline_unix = now_unix + 1 + (deadline - now).as_secs();
            assert!(held_until >= latest_deadline_unix + HOLD_PAST_DEADLINE.as_secs());
        }
    }

    #[test]
    fn a_relay_named_twice_is_used_once() {
        let given = [
            "--relays",
            "wss://a.example, wss://b.example,wss://a.example,wss://a.example",
        ]
        .map(String::from);
        let args = Args::parse(&given, &["relays"], &[]).unwrap();
        let Ok(parsed) = relays(&args) else {
            panic!("refused")
        };
        assert_eq!(parsed, ["wss://a.example", "wss://b.example"]);
    }

    #[test]
    fn relays_that_failed_their_check_are_dropped_and_operators_counted() {
        let relays: Vec<String> = [
            "wss://a.example",
            "wss://b.example",
            "wss://c.example",
            "wss://d.example",
        ]
        .map(String::from)
        .to_vec();
        let run_by = |key: Option<&str>| {
            Ok(RelayDocument {
                operator: key.map(String::from),
            })
        };
        // Two relays of one operator, one that names none, and one ruled out.
        let (usable, operators) = pick_relays(
            &relays,
            vec![
                run_by(Some("k1")),
                run_by(Some("k1")),
                Err("its NIP-11 document does not list NIP-40 (expiration)".to_string()),
                run_by(None),
            ],
        );
        assert_eq!(
            usable,
            ["wss://a.example", "wss://b.example", "wss://d.example"]
        );
        assert_eq!(operators, 2);
        let (usable, operators) =
            pick_relays(&relays, relays.iter().map(|_| Err("x".into())).collect());
        assert!(usable.is_empty());
        assert_eq!(operators, 0);
    }
}
