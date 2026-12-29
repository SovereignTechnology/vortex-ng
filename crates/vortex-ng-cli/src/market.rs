//! `vortex-ng orderbook` and `vortex-ng maker`: the commands that talk to relays and to a node.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use vortex_ng_bridge::announce::BridgeAddress;
use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_channel::Channel;
use vortex_ng_channel::set::{ChannelSet, DynChannel};
use vortex_ng_core::bitcoin::secp256k1::PublicKey;
use vortex_ng_core::bitcoin::{Address, Network, OutPoint};
use vortex_ng_core::bond::BondValueParams;
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_core::offer::{CjFee, Offer, Pit, RelativeFee};
use vortex_ng_core::protocol::{NOSTR_HOSTID, ONION_HOSTID};
use vortex_ng_irc::codec::Hostid;
use vortex_ng_irc::{IrcChannel, IrcConfig, IrcServer};
use vortex_ng_ln::funding::{ChannelKind, FUNDING_WINDOW, OpenRequest};
use vortex_ng_ln::lnd::Lnd;
use vortex_ng_maker::{Maker, MakerConfig};
use vortex_ng_node::{
    CONNECT_TIMEOUT, MAX_BOND_LOOKUPS, MakerReport, MakerService, OfferFee, OfferPolicy, UsedMaker,
    channel_network, fetch_orderbook_for, serve_maker,
};
use vortex_ng_nostr::client::{NickClient, unix_now};
use vortex_ng_nostr::keys::NickKeys;
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_onion::wire::is_v3_onion;
use vortex_ng_onion::{Directory, OnionChannel, OnionConfig, PeerPolicy, Serve};
use vortex_ng_round::avoid::AvoidLog;
use vortex_ng_round::coins::{confirmed_coins, open_pit_wallet};
use vortex_ng_round::mix::{self, MAX_GAP, MixNode, MixPlan};
use vortex_ng_round::round::{self, MAX_CHANNEL_WAIT, channel_kind_name, runtime};
use vortex_ng_round::{Host, MAX_MAKERS, Pays, Plan, Source, funding_pit, log_in, warn};
use vortex_ng_taker::{BondError, PODLE_MIN_CONFIRMATIONS, verify_bond};
use vortex_ng_wallet::file::WalletFile;
use vortex_ng_wallet::{MIXDEPTHS, PitWallet};

use crate::args::Args;
use crate::bridge::{Route, route};
use crate::seen_log::SeenLog;
use crate::tor::Way;
use crate::wallet::{failed, network_name, parse};
use crate::{Failure, lightning, secret, wallet};

/// The options that say how to reach the node.
pub(crate) const RPC_OPTIONS: [&str; 4] = [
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
        warn(format_args!(
            "{} usable relay(s) from {operators} operator(s): use at least three relays run by different operators, \
             so that no one of them sees every message or can stop the channel.",
            usable.len()
        ));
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
            Err(why) => warn(format_args!("not using {relay}: {why}")),
        }
    }
    (usable, keys.len() + unnamed)
}

/// Directory nodes a command may use at most.
pub(crate) const MAX_DIRECTORIES: usize = 16;

/// Where a command meets other peers: Nostr relays, JoinMarket's onion directory nodes (directly, or through
/// bridges over Nostr), IRC servers.
pub(crate) struct Meeting {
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
pub(crate) fn meeting(args: &Args) -> Result<Meeting, Failure> {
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
    pub(crate) fn allowed_on(&self, network: Network, proxied: bool) -> Result<(), Failure> {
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

/// The wallet file `--wallet` names.
fn wallet_path(args: &Args) -> Result<&Path, Failure> {
    Ok(Path::new(args.required("wallet").map_err(Failure::Usage)?))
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
    log_in(url, &auth, network)
}

/// [`node`] once more, for one that has restarted and has a new cookie. `None` when it cannot be reached yet, and
/// when its password was typed: that is not asked for again, and the login it made is used as it is.
pub(crate) fn node_again(args: &Args, network: Network) -> Option<CoreRpc> {
    (args.get("rpc-cookie-file").is_some() || args.get("rpc-password-file").is_some())
        .then(|| node(args, network).ok())
        .flatten()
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
            Err(BondError::Refused(_)) => "invalid".into(),
            Err(BondError::Unknown(_)) => "unverified".into(),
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
    let (pit_wallet, claims) = open_pit_wallet(wallet_path(&args)?, &file, pit)?;
    claims.check_writable().map_err(failed)?;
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
                "height {height}: nothing to offer ({liquidity} sat available to one round is too little; coins that \
                 another command, or an earlier run of this one, still holds do not count)"
            ),
            MakerReport::Trouble(why) => warn(format_args!("{why}")),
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

/// The pit's wallet from `file` as the chain has it now, and the height of that. Which of its addresses were paid is
/// taken down for `wallet addresses`, which does not look at the chain.
fn synced(args: &Args, file: &WalletFile, pit: Pit) -> Result<(PitWallet, u32), Failure> {
    let chain = node(args, file.network())?;
    let (mut wallet, claims) = open_pit_wallet(wallet_path(args)?, file, pit)?;
    let height = wallet.sync(&chain, file.birthday()).map_err(failed)?;
    if let Err(why) = claims.learn(&wallet) {
        eprintln!(
            "vortex-ng: which addresses were paid could not be written down ({why}): `wallet addresses` may show some \
             of them as new ones."
        );
    }
    Ok((wallet, height))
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
    let (pit_wallet, height) = synced(&args, &file, pit)?;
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
    let (pit_wallet, height) = synced(&args, &file, pit)?;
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

/// The channel `--open-channel <node key>[@host:port]` asks for, with `--channel-type` and `--public`, checked
/// against the round's pit: a taproot channel is funded in `tr0`, an anchors channel in `wsh0`. The capacity is
/// set from `--amount` later.
fn channel_to_open(args: &Args, spec: &str, pit: Pit) -> Result<OpenRequest, Failure> {
    let (key, address) = match spec.split_once('@') {
        Some((key, address)) => (key, Some(address)),
        None => (spec, None),
    };
    let peer = PublicKey::from_str(key)
        .map_err(|_| usage("`--open-channel` is <node key>[@host:port]"))?;
    if let Some(address) = address
        && (address.is_empty()
            || address.len() > 255
            || !address.contains(':')
            || address.contains(|c: char| c.is_whitespace() || c.is_control()))
    {
        return Err(usage("`--open-channel` is <node key>[@host:port]"));
    }
    let announce = args.flag("public");
    let kind = match args.get("channel-type") {
        None if announce => ChannelKind::Anchors,
        None | Some("taproot") => ChannelKind::Taproot,
        Some("anchors") => ChannelKind::Anchors,
        Some(_) => return Err(usage("`--channel-type` is taproot or anchors")),
    };
    if announce && kind == ChannelKind::Taproot {
        return Err(usage(
            "a taproot channel cannot be announced (LND refuses): `--public` needs `--channel-type anchors`",
        ));
    }
    let wanted = funding_pit(kind);
    if pit != wanted {
        return Err(usage(&format!(
            "a {} channel's funding output belongs in a `{}` round: add `--pit {}`",
            channel_kind_name(kind),
            wanted.prefix(),
            wanted.prefix()
        )));
    }
    Ok(OpenRequest {
        peer,
        peer_address: address.map(str::to_string),
        capacity_sat: 0,
        announce,
        kind,
    })
}

/// The options `coinjoin` takes with a value, besides those of the Bitcoin node and the LND node.
const COINJOIN_VALUED: [&str; 20] = [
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
    "min-confirmations",
    "open-channel",
    "channel-type",
];
/// The flags `coinjoin` takes.
const COINJOIN_FLAGS: [&str; 10] = [
    "yes",
    "allow-bondless-fees",
    "strict-routes",
    "from-closes",
    "from-lnd",
    "merge-closes",
    "direct",
    "sweep",
    "avoid-used",
    "public",
];

/// `vortex-ng coinjoin`: one CoinJoin as the taker.
pub(crate) fn coinjoin(rest: &[String]) -> Result<(), Failure> {
    coinjoin_round(rest, None).map(|_| ())
}

/// The command that runs a round, as the round asks it for things.
pub(crate) struct Command<'a> {
    pub(crate) args: &'a Args,
    pub(crate) network: Network,
    pub(crate) meeting: &'a Meeting,
    pub(crate) outbound: &'a Outbound,
}

impl Host for Command<'_> {
    fn lnd(&self) -> Result<Lnd, Failure> {
        lightning::connect(self.args, self.network)
    }

    fn confirm(&self) -> Result<(), Failure> {
        if !self.args.flag("yes") && !secret::confirm("Proceed?").map_err(failed)? {
            return Err(failed("not confirmed: nothing was sent"));
        }
        Ok(())
    }

    fn channels(&self, runtime: &tokio::runtime::Runtime) -> Result<ChannelSet, Failure> {
        let channel = channel_network(self.network);
        runtime.block_on(async {
            let route = route(
                channel,
                &self.meeting.bridges,
                &self.meeting.bridge_tokens,
                &self.meeting.directories,
                self.outbound,
            )
            .await?;
            let (client, _) = channels(
                channel,
                self.meeting,
                self.outbound,
                Role::Taker,
                Serve::None,
                route,
            )
            .await?;
            Ok(client)
        })
    }

    fn log_in_again(&self) -> Option<CoreRpc> {
        node_again(self.args, self.network)
    }
}

/// One CoinJoin as the taker, which must spend the coin `from`, if one is given; returns our CoinJoin output when
/// it went to this wallet (no `--destination`), and the makers that took part.
fn coinjoin_round(
    rest: &[String],
    from: Option<OutPoint>,
) -> Result<(Option<OutPoint>, Vec<UsedMaker>), Failure> {
    let mut valued = COINJOIN_VALUED.to_vec();
    valued.extend(RPC_OPTIONS);
    valued.extend(lightning::OPTIONS);
    let args = parse(rest, &valued, &COINJOIN_FLAGS)?;
    let sweep = args.flag("sweep");
    let opens_channel = args.get("open-channel").is_some();
    if opens_channel {
        let why = if sweep {
            Some(
                "`--open-channel` needs `--amount <capacity>`: a sweep's amount is not known in time",
            )
        } else if args.get("destination").is_some() {
            Some("`--open-channel` pays the channel's funding output: no `--destination`")
        } else if args.flag("from-lnd") {
            Some("`--open-channel` funds the channel from this wallet's coins: no `--from-lnd`")
        } else {
            None
        };
        if let Some(why) = why {
            return Err(usage(why));
        }
    } else if args.get("channel-type").is_some() || args.flag("public") {
        return Err(usage(
            "`--channel-type` and `--public` only go with `--open-channel`",
        ));
    }
    if sweep && args.flag("from-lnd") {
        return Err(usage(
            "`--sweep` spends a mixdepth of this wallet, `--from-lnd` the node's coins: one or the other",
        ));
    }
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
        if args.get("min-confirmations").is_some() {
            return Err(usage(
                "`--min-confirmations` is about this wallet's coins, `--from-lnd` spends the node's: one or the \
                 other",
            ));
        }
    } else if args.flag("merge-closes")
        || (!opens_channel
            && lightning::OPTIONS
                .iter()
                .any(|name| args.get(name).is_some()))
    {
        // Without this, a forgotten flag would spend this wallet's coins instead of the node's.
        return Err(usage(
            "`--lnd-*` only go with `--from-lnd` or `--open-channel`, `--merge-closes` with `--from-lnd`",
        ));
    }
    let meeting = meeting(&args)?;
    let (pit, _) = wallet::pit(&args)?;
    let pays = match (args.get("open-channel"), args.get("destination")) {
        (Some(spec), _) => Pays::Channel(channel_to_open(&args, spec, pit)?),
        (None, Some(text)) => Pays::Address(
            Address::from_str(text).map_err(|_| usage("`--destination` is not an address"))?,
        ),
        (None, None) => Pays::Wallet,
    };
    let given_amount = match (args.sats("amount").map_err(Failure::Usage)?, sweep) {
        (Some(amount), false) if amount > 0 => Some(amount),
        // Worked out from the mixdepth's coins once they are known, and again once the makers are.
        (None, true) => None,
        (Some(_), true) => return Err(usage("`--amount` or `--sweep`, not both")),
        _ => return Err(usage("`--amount <sats>` or `--sweep` is required")),
    };
    let makers = args
        .number("makers", 3, 1..=MAX_MAKERS as u32)
        .map_err(Failure::Usage)? as usize;
    // Off by default: going on with fewer makers than asked for is a smaller anonymity set.
    let min_makers = args
        .number("min-makers", makers as u32, 1..=makers as u32)
        .map_err(Failure::Usage)? as usize;
    let mixdepth = args
        .number("mixdepth", 0, 0..=MIXDEPTHS - 1)
        .map_err(Failure::Usage)?;
    let wait = args.number("wait", 15, 1..=600).map_err(Failure::Usage)?;
    if opens_channel && wait > MAX_CHANNEL_WAIT {
        return Err(usage(&format!(
            "`--open-channel` takes a `--wait` of at most {MAX_CHANNEL_WAIT}: the channel's peer waits {} \
             minutes for the whole round",
            FUNDING_WINDOW.as_secs() / 60
        )));
    }
    let fee_rate = match args.get("fee-rate") {
        Some(_) => Some(
            args.number("fee-rate", 1, 1..=10_000)
                .map_err(Failure::Usage)?,
        ),
        None => None,
    };
    if args.get("rpc-url").is_none() {
        return Err(usage("`--rpc-url` is required: a taker needs a node"));
    }

    let source = if args.flag("from-lnd") {
        Source::Lnd {
            merge: args.flag("merge-closes"),
        }
    } else if args.flag("from-closes") {
        Source::Closes
    } else {
        Source::Wallet
    };
    let plan = Plan {
        wallet: args.required("wallet").map_err(Failure::Usage)?.into(),
        pit,
        amount: given_amount,
        makers,
        min_makers,
        mixdepth,
        wait,
        fee_rate,
        max_maker_fee: args.sats("max-maker-fee").map_err(Failure::Usage)?,
        max_cost: None,
        allow_bondless_fees: args.flag("allow-bondless-fees"),
        strict_routes: args.flag("strict-routes"),
        avoid_used: args.flag("avoid-used"),
        // A mix round asks five, the depth makers want of a commitment, so none of its inputs is shallower, a
        // payment that arrived meanwhile included.
        min_confirmations: args
            .number("min-confirmations", 1, 1..=1000)
            .map_err(Failure::Usage)?,
        source,
        pays,
        spends: from,
        leave: Vec::new(),
        broadcast_by: None,
        holder: None,
    };

    let file = wallet::open(&args)?;
    let network = file.network();
    let way = Way::of(&args, Some(network))?;
    meeting.allowed_on(network, way.is_proxied())?;
    // Tor is found (or not) before anything is held, committed or asked.
    let outbound = way.outbound()?;
    let chain = node(&args, network)?;
    let command = Command {
        args: &args,
        network,
        meeting: &meeting,
        outbound: &outbound,
    };
    round::coinjoin(&plan, &file, chain, &command)
}

/// The options of `mix` that each of its rounds takes as they are.
const MIX_PASSED: [&str; 13] = [
    "wallet",
    "password-file",
    "relays",
    "directories",
    "bridge",
    "bridge-tokens",
    "irc",
    "pit",
    "makers",
    "fee-rate",
    "max-maker-fee",
    "wait",
    "proxy",
];
/// The flags of `mix` that each of its rounds takes as they are.
const MIX_FLAGS: [&str; 3] = ["allow-bondless-fees", "strict-routes", "direct"];

/// `--gap <min>-<max>`: whole minutes, at most a day, the first no larger than the second.
fn mix_gap(text: &str) -> Result<(u64, u64), Failure> {
    let wrong = || usage("`--gap` is <min>-<max>, in whole minutes up to 1440");
    let (low, high) = text.split_once('-').ok_or_else(wrong)?;
    let minutes = |part: &str| -> Result<u64, Failure> {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(wrong());
        }
        part.parse::<u64>()
            .ok()
            .filter(|m| *m <= MAX_GAP)
            .ok_or_else(wrong)
    };
    let (low, high) = (minutes(low)?, minutes(high)?);
    if low > high {
        return Err(wrong());
    }
    Ok((low, high))
}

/// `vortex-ng mix`: sweeps from mixdepth to mixdepth, each round leaving out the makers of the rounds before.
pub(crate) fn mix(rest: &[String]) -> Result<(), Failure> {
    let mut valued: Vec<&str> = MIX_PASSED.to_vec();
    valued.extend(["rounds", "from-mixdepth", "gap"]);
    valued.extend(RPC_OPTIONS);
    let mut flags: Vec<&str> = MIX_FLAGS.to_vec();
    flags.push("yes");
    let args = parse(rest, &valued, &flags)?;
    if args.get("password-file").is_none() {
        return Err(usage(
            "`mix` runs unattended between rounds: give the wallet password in `--password-file`",
        ));
    }
    if args.get("rounds").is_none() {
        return Err(usage("`--rounds <n>` is required"));
    }
    let rounds = args.number("rounds", 1, 1..=10).map_err(Failure::Usage)?;
    let from = args
        .number("from-mixdepth", 0, 0..=MIXDEPTHS - 1)
        .map_err(Failure::Usage)?;
    let (gap_low, gap_high) = mix_gap(args.get("gap").unwrap_or("5-30"))?;
    if args.get("rpc-url").is_none() {
        return Err(usage("`--rpc-url` is required: a taker needs a node"));
    }
    if args.get("rpc-user").is_some() && args.get("rpc-password-file").is_none() {
        return Err(usage(
            "`mix` runs unattended between rounds: with `--rpc-user`, give the node's password in \
             `--rpc-password-file`",
        ));
    }
    // Where the makers are met is read now, not after the first round's wait.
    let meeting = meeting(&args)?;
    let file = wallet::open(&args)?;
    let network = file.network();
    meeting.allowed_on(network, Way::of(&args, Some(network))?.is_proxied())?;
    let mut node = MixNode::new(network, || node(&args, network))?;
    let (pit, _) = wallet::pit(&args)?;
    let plan = MixPlan {
        wallet: args.required("wallet").map_err(Failure::Usage)?.into(),
        pit,
        rounds,
        from,
        gap: (gap_low, gap_high),
    };
    let avoid_log = AvoidLog::open(&plan.wallet).map_err(failed)?;

    let path: Vec<String> = (0..=rounds)
        .map(|k| ((from + k) % MIXDEPTHS).to_string())
        .collect();
    println!(
        "A mix of {rounds} sweep(s), mixdepth {}: each round with makers no round before it used, then a \
         wait for {PODLE_MIN_CONFIRMATIONS} confirmations and {gap_low}-{gap_high} minutes.",
        path.join(" -> ")
    );
    if !args.flag("yes") && !secret::confirm("Proceed?").map_err(failed)? {
        return Err(failed("not confirmed: nothing was sent"));
    }
    let mut passed: Vec<String> = Vec::new();
    for name in MIX_PASSED.iter().chain(RPC_OPTIONS.iter()) {
        if let Some(value) = args.get(name) {
            passed.extend([format!("--{name}"), value.to_string()]);
        }
    }
    for name in MIX_FLAGS {
        if args.flag(name) {
            passed.push(format!("--{name}"));
        }
    }
    mix::mix(&plan, &file, &mut node, &avoid_log, |mixdepth, previous| {
        let mut round = passed.clone();
        round.extend(
            ["--sweep", "--avoid-used", "--yes", "--mixdepth"]
                .map(String::from)
                .into_iter()
                .chain([mixdepth.to_string()])
                .chain([
                    "--min-confirmations".to_string(),
                    PODLE_MIN_CONFIRMATIONS.to_string(),
                ]),
        );
        coinjoin_round(&round, previous)
    })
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
    fn a_mix_passes_on_every_option_its_rounds_take() {
        // What a mix does not take: it sets these for each round itself, or they do not go with a sweep.
        let not_taken = [
            "amount",
            "min-makers",
            "mixdepth",
            "destination",
            "min-confirmations",
            "open-channel",
            "channel-type",
        ];
        for name in COINJOIN_VALUED {
            assert_ne!(
                MIX_PASSED.contains(&name),
                not_taken.contains(&name),
                "--{name}"
            );
        }
        let not_taken = [
            "yes",
            "from-closes",
            "from-lnd",
            "merge-closes",
            "sweep",
            "avoid-used",
            "public",
        ];
        for name in COINJOIN_FLAGS {
            assert_ne!(
                MIX_FLAGS.contains(&name),
                not_taken.contains(&name),
                "--{name}"
            );
        }
    }

    #[test]
    fn a_depth_asked_for_is_never_ignored() {
        let given = [
            "--from-lnd",
            "--mixdepth",
            "0",
            "--amount",
            "100000",
            "--min-confirmations",
            "6",
        ]
        .map(String::from);
        let refused = coinjoin_round(&given, None);
        assert!(
            matches!(&refused, Err(Failure::Usage(why)) if why.contains("`--min-confirmations`")),
            "the node's coins were taken at any depth"
        );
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
