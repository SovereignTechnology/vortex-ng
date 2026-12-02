//! `vortex-ng orderbook` and `vortex-ng maker`: the commands that talk to relays and to a node.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_channel::Channel;
use vortex_ng_channel::set::{ChannelSet, DynChannel};
use vortex_ng_core::bitcoin::secp256k1::PublicKey;
use vortex_ng_core::bitcoin::{Address, Network, OutPoint, ScriptBuf, Transaction, TxOut};
use vortex_ng_core::bond::BondValueParams;
use vortex_ng_core::lnclose::CloseEvidence;
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_core::offer::{CjFee, Offer, Pit, RelativeFee};
use vortex_ng_core::protocol::{NOSTR_HOSTID, ONION_HOSTID};
use vortex_ng_core::sig::InputSigner;
use vortex_ng_irc::codec::Hostid;
use vortex_ng_irc::{IrcChannel, IrcConfig, IrcServer};
use vortex_ng_ln::funding::{ChannelFunder, ChannelKind, OpenRequest, PendingChannel};
use vortex_ng_maker::{Maker, MakerConfig};
use vortex_ng_node::{
    Avoid, BeforeSigning, CONNECT_TIMEOUT, MAX_BOND_LOOKUPS, MakerReport, MakerService, NodeError,
    OfferFee, OfferPolicy, UsedMaker, channel_network, fetch_orderbook_for, run_taker_with,
    serve_maker,
};
use vortex_ng_nostr::client::{NickClient, unix_now};
use vortex_ng_nostr::keys::NickKeys;
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_onion::wire::is_v3_onion;
use vortex_ng_onion::{Directory, OnionChannel, OnionConfig, PeerPolicy, Serve};
use vortex_ng_taker::{
    ASSUMED_MAKER_INPUTS, Coin, DEFAULT_BONDLESS_ALLOWANCE, PODLE_MIN_CONFIRMATIONS,
    PODLE_MIN_PERCENT, TAKER_DUST_SAT, Taker, TakerConfig, TakerError, choose_coins,
    estimated_cost, least_sweep_amount, podle_for, verify_bond,
};
use vortex_ng_wallet::{MIXDEPTHS, PitWallet};

use crate::args::Args;
use crate::avoid::{AVOID_FOR_SECS, AvoidLog};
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

/// A coinjoin round that gathers offers for `wait` seconds: when it must end (`now`, plus the gathering, plus five
/// minutes for the round itself) and the Unix second its coins are held until. Both come from one moment, so
/// setting up the round's channels (connections, the relays' NIP-11 documents) comes out of the round's time.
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
const MAX_DIRECTORIES: usize = 16;

/// Where a command meets other peers: Nostr relays, JoinMarket's onion directory nodes, IRC servers.
struct Meeting {
    relays: Vec<String>,
    directories: Vec<Directory>,
    irc: Vec<IrcServer>,
}

impl Meeting {
    fn describe(&self) -> String {
        format!(
            "{} relay(s), {} directory node(s), {} IRC server(s)",
            self.relays.len(),
            self.directories.len(),
            self.irc.len()
        )
    }
}

/// IRC servers a command may use at most.
const MAX_IRC: usize = 4;

/// `--relays`, `--directories` and `--irc`: at least one of them.
fn meeting(args: &Args) -> Result<Meeting, Failure> {
    let relays = relays(args)?;
    let directories = match args.get("directories") {
        None => Vec::new(),
        Some(given) => {
            let parsed: Option<Vec<Directory>> = given.split(',').map(Directory::parse).collect();
            match parsed {
                Some(list) if !list.is_empty() && list.len() <= MAX_DIRECTORIES => list,
                _ => {
                    return Err(usage(
                        "`--directories` is one to sixteen host:port, separated by commas",
                    ));
                }
            }
        }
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
    if relays.is_empty() && directories.is_empty() && irc.is_empty() {
        return Err(usage(
            "give at least one of `--relays`, `--directories`, `--irc`",
        ));
    }
    Ok(Meeting {
        relays,
        directories,
        irc,
    })
}

impl Meeting {
    /// JoinMarket's onion directories and IRC are for regtest only in this pre-release (ADR 0007): nothing
    /// here has been tried on a live network. Outside regtest they also need Tor; that is checked first,
    /// so the rule is already in force on the day the regtest limit goes.
    fn allowed_on(&self, network: Network, proxied: bool) -> Result<(), Failure> {
        if (self.directories.is_empty() && self.irc.is_empty()) || network == Network::Regtest {
            return Ok(());
        }
        Err(failed(if proxied {
            "JoinMarket's onion directories and IRC are enabled on regtest only in this pre-release"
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
/// indexes). `serve` is what the onion channel serves; a taker's is `Serve::None`.
async fn channels(
    network: &str,
    meeting: &Meeting,
    outbound: &Outbound,
    role: Role,
    serve: Serve,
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
    if !meeting.directories.is_empty() {
        let config = OnionConfig {
            directories: meeting.directories.clone(),
            network: network.to_string(),
            timeout: Duration::from_secs(60),
            // A taker connects directly to makers that serve an onion; on regtest, where setups run without
            // Tor, to loopback addresses too.
            peers: if network == "regtest" {
                PeerPolicy::Local
            } else {
                PeerPolicy::Onion
            },
            // A maker serves the onion `--serve-onion` names, which the operator's Tor forwards to a loopback
            // port. Publishing one through Tor's control port is not offered yet. A loopback location is only
            // for joinmarket-clientserver's regtest testing mode: JoinMarket-NG's directories refuse a
            // location that is not a v3 onion.
            serve,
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
    if !meeting.directories.is_empty() {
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
        let (mut client, labels) =
            channels(channel, &meeting, &outbound, Role::Taker, Serve::None).await?;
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
        let (mut client, _) = channels(channel, &meeting, &outbound, Role::Maker, serve).await?;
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
/// The confirmed coins of `mixdepth` a round may spend: none another command holds, and with `--from-closes`
/// only those a channel close paid the wallet.
fn spendable_coins(
    args: &Args,
    pit_wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
    held: &HashSet<OutPoint>,
) -> Result<Vec<Coin>, Failure> {
    let mut candidates = confirmed_coins_with_origin(pit_wallet, mixdepth, height)?;
    // Coins another command on this wallet holds are not ours to spend.
    candidates.retain(|(coin, _)| !held.contains(&coin.utxo.outpoint));
    // Nor is a coinbase output under 100 blocks deep: it would make the round's whole transaction invalid, and a
    // sweep takes every coin of the mixdepth, so each try would fail the same way.
    let mut mature = Vec::with_capacity(candidates.len());
    for (coin, origin) in candidates {
        let coinbase = pit_wallet
            .from_coinbase(mixdepth, &coin.utxo.outpoint)
            .map_err(failed)?;
        if coin.spendable_now(coinbase) {
            mature.push((coin, origin));
        }
    }
    let mut candidates = mature;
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
    Ok(candidates.into_iter().map(|(coin, _)| coin).collect())
}

#[allow(clippy::too_many_arguments)]
fn wallet_coins(
    args: &Args,
    cfg: &TakerConfig,
    pit_wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
    log: &PodleLog,
    held: &HashSet<OutPoint>,
    sweep: bool,
) -> Result<(Vec<(OutPoint, TxOut)>, vortex_ng_core::podle::Podle), Failure> {
    let candidates = spendable_coins(args, pit_wallet, mixdepth, height, held)?;
    let chosen = if sweep {
        // Every coin: a sweep leaves nothing behind. The commitment comes from the largest that fits.
        let mut all = candidates;
        all.sort_by_key(|coin| Reverse(coin.utxo.txout.value));
        all
    } else {
        choose_coins(cfg, candidates).map_err(taker_failed)?
    };
    // Makers check the committed coin against the amount they are sent. A sweep's is known only once its makers
    // are (`Taker::start` checks the coin then), so here a coin is ruled out only when it cannot fit even the
    // least the sweep can come to.
    let commit_for = if sweep {
        least_sweep_amount(cfg, chosen.len())
    } else {
        cfg.amount
    };
    // A sweep takes every coin, so nothing has checked yet that one of them can carry the commitment.
    if !chosen.iter().any(|coin| coin.fit_to_commit(commit_for)) {
        return Err(failed(format!(
            "no coin to commit to: makers ask for one with {PODLE_MIN_CONFIRMATIONS} confirmations worth \
             {PODLE_MIN_PERCENT} % of the amount"
        )));
    }
    // The first commitment of the chosen coins that was never sent: three per coin (NUMS indices 0-2).
    let mut podle = None;
    'coins: for coin in chosen.iter().filter(|coin| coin.fit_to_commit(commit_for)) {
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
    let wanted = match kind {
        ChannelKind::Taproot => Pit::Tr0,
        ChannelKind::Anchors => Pit::Wsh0,
    };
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

fn channel_kind_name(kind: ChannelKind) -> &'static str {
    match kind {
        ChannelKind::Taproot => "taproot",
        ChannelKind::Anchors => "anchors",
    }
}

/// Where a round that opens a channel pays, in words.
fn channel_words(request: Option<&OpenRequest>) -> String {
    match request {
        Some(request) => format!(
            "a{} {} channel to {}",
            if request.announce {
                "n announced"
            } else {
                " private"
            },
            channel_kind_name(request.kind),
            &request.peer.to_string()[..16]
        ),
        None => String::new(),
    }
}

/// The open of a channel a round funds. Dropped before the peer has signed, the open is cancelled; after, the
/// pending channel stays unless [`Opening::abandon`] is called, since the transaction may have gone out.
struct Opening(Option<Box<dyn PendingChannel>>);

/// Let an open go whose verify did not succeed (so the taker never signed), saying what became of it.
fn let_go(open: Box<dyn PendingChannel>) {
    match open.cancel() {
        Ok(None) => {}
        Ok(Some(funding)) => println!(
            "The node went on with the open although its verify failed; the pending channel {funding} was \
             abandoned: its transaction was never signed."
        ),
        Err(e) => eprintln!("vortex-ng: the channel's open could not be cancelled: {e}"),
    }
}

impl Opening {
    /// The transaction `tx` never went out: let the channel go, cancelled before the peer signed, abandoned
    /// after.
    fn abandon(&mut self, tx: &Transaction) {
        let Some(open) = self.0.take() else {
            return;
        };
        if !open.verified() {
            let_go(open);
            return;
        }
        let vout = tx
            .output
            .iter()
            .position(|out| out.script_pubkey.as_script() == open.funding_script());
        let Some(vout) = vout else {
            eprintln!("vortex-ng: the transaction does not pay the channel: nothing to abandon");
            return;
        };
        let funding = OutPoint {
            txid: tx.compute_txid(),
            vout: vout as u32,
        };
        match open.abandon(funding) {
            Ok(()) => println!(
                "The channel's pending open was abandoned: its transaction never went out."
            ),
            Err(e) => {
                eprintln!("vortex-ng: the pending channel {funding} could not be abandoned: {e}")
            }
        }
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        if let Some(open) = self.0.take()
            && !open.verified()
        {
            let_go(open);
        }
    }
}

/// `vortex-ng coinjoin`: one CoinJoin as the taker.
pub(crate) fn coinjoin(rest: &[String]) -> Result<(), Failure> {
    coinjoin_round(rest).map(|_| ())
}

/// One CoinJoin as the taker; returns our CoinJoin output when it went to this wallet (no `--destination`), and
/// the makers that took part.
fn coinjoin_round(rest: &[String]) -> Result<(Option<OutPoint>, Vec<UsedMaker>), Failure> {
    let mut valued = vec![
        "wallet",
        "password-file",
        "relays",
        "directories",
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
        "open-channel",
        "channel-type",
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
            "sweep",
            "avoid-used",
            "public",
        ],
    )?;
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
    let (pit, pit_name) = wallet::pit(&args)?;
    let mut opening = match args.get("open-channel") {
        Some(spec) => Some(channel_to_open(&args, spec, pit)?),
        None => None,
    };
    let given_amount = match (args.sats("amount").map_err(Failure::Usage)?, sweep) {
        (Some(amount), false) if amount > 0 => Some(amount),
        // Worked out from the mixdepth's coins once they are known, and again once the makers are.
        (None, true) => None,
        (Some(_), true) => return Err(usage("`--amount` or `--sweep`, not both")),
        _ => return Err(usage("`--amount <sats>` or `--sweep` is required")),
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
    let given_max_maker_fee = args.sats("max-maker-fee").map_err(Failure::Usage)?;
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
    // Coins another command on this wallet holds (a maker's round, a joinstr pool) are not ours to spend.
    let held = claims.held_by_others().map_err(failed)?;
    // A sweep's coins: all of the mixdepth it may spend. The amount the offers are chosen for is what is left
    // after the most the makers may charge and the mining fee estimate; the round itself pays that or less.
    let swept = if sweep {
        let coins = spendable_coins(&args, &pit_wallet, mixdepth, height, &held)?;
        let total = coins.iter().fold(0u64, |sum, coin| {
            sum.saturating_add(coin.utxo.txout.value.to_sat())
        });
        if coins.is_empty() {
            return Err(failed(format!(
                "nothing confirmed to sweep in mixdepth {mixdepth}"
            )));
        }
        Some((coins.len(), total))
    } else {
        None
    };
    // Each maker's fee is bounded: 0.1 % of the amount, and no less than 2,000 sat, unless told otherwise.
    let rough_amount = given_amount.or(swept.map(|(_, total)| total)).unwrap_or(0);
    let max_maker_fee = given_max_maker_fee.unwrap_or_else(|| (rough_amount / 1000).max(2_000));
    let mut cfg = TakerConfig {
        pit,
        network,
        amount: rough_amount,
        makers,
        max_cjfee: max_maker_fee,
        fee_rate_sat_per_kwu,
        max_maker_utxos: 20,
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        // joinmarket-ng's default: a maker without a fidelity bond is taken only at a zero fee.
        bondless_require_zero_fee: !args.flag("allow-bondless-fees"),
        bond_params: BondValueParams::default(),
    };
    if let Some((count, total)) = swept {
        // Offers are chosen for the whole of it: the round's amount is the total less the fees the chosen
        // makers actually charge and the mining fee, worked out once they are known (`Taker::sweep`). Held
        // down to the total less the most they may charge, the difference would go to the miners.
        if total <= estimated_cost(&cfg, count, ASSUMED_MAKER_INPUTS) + TAKER_DUST_SAT {
            return Err(failed(format!(
                "mixdepth {mixdepth} holds {total} sat: too little to sweep once the makers and the mining \
                 fee are paid"
            )));
        }
        cfg.amount = total;
    }
    let amount = cfg.amount;
    let mut log = PodleLog::open(wallet_path).map_err(failed)?;
    let lnd = if args.flag("from-lnd") {
        Some(lightning::connect(&args, network)?)
    } else {
        None
    };
    let (inputs, podle, committed_sats) = match &lnd {
        Some(lnd) => {
            let merge = args.flag("merge-closes");
            let spend = lightning::Spend { merge, held: &held };
            let selection =
                lightning::select(lnd, &cfg, &pit_wallet, mixdepth, height, &log, spend)?;
            (
                selection.inputs,
                selection.podle,
                Some(selection.committed_sats),
            )
        }
        None => {
            let (inputs, podle) = wallet_coins(
                &args,
                &cfg,
                &pit_wallet,
                mixdepth,
                height,
                &log,
                &held,
                sweep,
            )?;
            (inputs, podle, None)
        }
    };

    // The channel's node, asked now so that a wrong option stops the command before anything is held.
    let channel_node = match &opening {
        Some(_) => Some(lightning::connect(&args, network)?),
        None => None,
    };
    let (mut cj_script, to) = match args.get("destination") {
        // The funding output is known once the node has opened the channel, after the confirmation.
        _ if opening.is_some() => (ScriptBuf::new(), channel_words(opening.as_ref())),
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
    let total: u64 = inputs.iter().map(|(_, out)| out.value.to_sat()).sum();
    if sweep {
        println!(
            "Sweep of mixdepth {mixdepth} ({} coin(s), {total} sat) in the {pit_name} pit with {makers} makers, to \
             {to}, with no change: the amount is what is left once the chosen makers and the mining fee are paid.",
            inputs.len()
        );
    } else {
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
    }
    if let Some(sats) = committed_sats {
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
    if let Some(request) = &opening
        && request.announce
    {
        println!(
            "The channel is announced: its funding output will be published as a channel with both nodes' \
             keys. The round's other outputs stay hidden; this one does not."
        );
    }
    if !args.flag("yes") && !secret::confirm("Proceed?").map_err(failed)? {
        return Err(failed("not confirmed: nothing was sent"));
    }
    // The channel's open: the node negotiates with its peer and names the output to pay. From here the peer
    // waits at most FUNDING_WINDOW for its funding transaction; if the round does not get that far, the open
    // is cancelled (`Opening`'s drop).
    let mut pending = Opening(None);
    if let (Some(request), Some(node)) = (opening.as_mut(), &channel_node) {
        request.capacity_sat = amount;
        let open = node
            .open_pending(request, network)
            .map_err(|e| failed(format!("the channel could not be opened: {e}")))?;
        cj_script = open.funding_script().to_owned();
        pending.0 = Some(open);
    }
    let cj_kept = cj_script.clone();

    // The node keeps these coins for the round; if the round fails, dropping the lease gives them back.
    let outpoints: Vec<OutPoint> = inputs.iter().map(|(outpoint, _)| *outpoint).collect();
    let lease = match &lnd {
        Some(lnd) => Some(lnd.lease(&outpoints).map_err(failed)?),
        None => None,
    };
    if let Some(lnd) = &lnd {
        lightning::check_before_round(lnd, &inputs)?;
    }
    // Held in `<wallet>.claims` for the round, so that a maker or a pool on this wallet puts none of them into
    // another transaction, until past the round's deadline (`round_window`).
    let (round_deadline, held_until) = round_window(wait, unix_now(), Instant::now());
    if !claims.hold_until(&outpoints, held_until).map_err(failed)? {
        return Err(failed(
            "another command on this wallet has just taken one of these coins: nothing was sent",
        ));
    }
    // From here the commitment counts as used, whatever becomes of the round.
    log.record(&podle.commitment()).map_err(failed)?;
    let signer: &dyn InputSigner = match &lnd {
        Some(lnd) => lnd,
        None => &pit_wallet,
    };
    let mut taker = Taker::new(
        cfg.clone(),
        mixdepth,
        inputs,
        podle,
        cj_script,
        change.clone(),
    )
    .and_then(|taker| taker.allow_fewer_makers(min_makers))
    .map_err(taker_failed)?;
    if args.flag("strict-routes") {
        taker = taker.require_first_hand();
    }
    if sweep {
        taker = taker.sweep();
    }
    let avoid_log = if args.flag("avoid-used") {
        Some(AvoidLog::open(wallet_path).map_err(failed)?)
    } else {
        None
    };
    let avoid = match &avoid_log {
        Some(log) => log.current().map_err(failed)?,
        None => Avoid::default(),
    };
    if !avoid.nicks.is_empty() || !avoid.bonds.is_empty() {
        println!(
            "Leaving out {} maker nick(s) and {} bond(s) used before (<wallet>.avoid).",
            avoid.nicks.len(),
            avoid.bonds.len()
        );
    }
    let channel = channel_network(network);
    // With a channel, the peer's funding_signed comes between the makers' signatures and ours.
    let mut funding_signed = |tx: &Transaction, prevouts: &[TxOut]| -> Result<(), String> {
        match pending.0.as_deref_mut() {
            Some(open) => open.verify(tx, prevouts).map_err(|e| e.to_string()),
            None => Ok(()),
        }
    };
    let round = runtime()?.block_on(async {
        let (mut client, _) =
            channels(channel, &meeting, &outbound, Role::Taker, Serve::None).await?;
        let gather = Duration::from_secs(wait.into());
        let round = run_taker_with(
            &mut taker,
            signer,
            &mut client,
            &chain,
            &cfg,
            gather,
            round_deadline,
            &avoid,
            opens_channel.then_some(&mut funding_signed as &mut BeforeSigning<'_>),
        )
        .await;
        client.shutdown().await;
        round.map_err(|e| match e {
            NodeError::Taker(e) => taker_failed(e),
            NodeError::Timeout => failed("the makers did not finish the round in time"),
            other => failed(other),
        })
    });
    // A round that did not finish lets its coins go at once, and its channel: nothing was broadcast.
    let (tx, used) = match round {
        Ok(round) => round,
        Err(e) => {
            let _ = claims.release(&outpoints);
            if let Some(unsigned) = taker.unsigned_tx() {
                pending.abandon(unsigned);
            }
            return Err(e);
        }
    };
    if let Err(why) = chain.test_accept(&tx).map_err(failed)? {
        let _ = claims.release(&outpoints);
        pending.abandon(&tx);
        return Err(failed(format!(
            "the node refuses the transaction ({why}): nothing was broadcast"
        )));
    }
    // The round's makers are kept out of later rounds before the transaction can go anywhere: once it may
    // be out, a mix must not choose them again. Not recorded, it is not broadcast.
    if let Some(log) = &avoid_log
        && let Err(e) = log.record(&used, unix_now().saturating_add(AVOID_FOR_SECS))
    {
        let _ = claims.release(&outpoints);
        return Err(failed(format!(
            "the round's makers could not be recorded ({e}): nothing was broadcast"
        )));
    }
    // A failed call does not prove the transaction did not get out, so the coins are never simply given
    // back from here: the node could pick one and conflict with it. The hold in `<wallet>.claims` runs out
    // by itself, and the node's lease is kept (a day, or until the coins are spent).
    let broadcast = chain.broadcast(&tx);
    if let Some(lease) = lease {
        if broadcast.is_ok() {
            lease.hold_until_spent();
        } else {
            lease.hold_for_a_day();
        }
    }
    let txid = broadcast.map_err(failed)?;
    let amount = taker.amount();
    let ours = args.get("destination").is_none().then(|| {
        tx.output
            .iter()
            .position(|out| out.script_pubkey == cj_kept)
            .map(|vout| OutPoint {
                txid,
                vout: vout as u32,
            })
    });
    let kept: u64 = tx
        .output
        .iter()
        .filter(|out| out.script_pubkey == change)
        .map(|out| out.value.to_sat())
        .sum();
    println!("Broadcast {txid}");
    if let Some(open) = pending.0.take() {
        // Funded: the channel's node waits for the confirmations; nothing is to be cancelled any more.
        if let Some(vout) = tx
            .output
            .iter()
            .position(|out| out.script_pubkey.as_script() == open.funding_script())
        {
            println!(
                "Channel funded: {txid}:{vout}, {} sat. The node opens it once the transaction confirms.",
                open.capacity_sat()
            );
        }
    }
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
    Ok((ours.flatten(), used))
}

/// The options of `mix` that each of its rounds takes as they are.
const MIX_PASSED: [&str; 11] = [
    "wallet",
    "password-file",
    "relays",
    "directories",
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
/// How often a mix looks at the node while it waits for a round's coin to confirm.
const MIX_POLL: Duration = Duration::from_secs(10);
/// The longest a mix waits for a round's coin to reach the confirmations the next round needs: a day of blocks,
/// for a transaction with a low fee.
const MIX_CONFIRM_LIMIT: Duration = Duration::from_secs(24 * 3600);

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
            .filter(|m| *m <= 1440)
            .ok_or_else(wrong)
    };
    let (low, high) = (minutes(low)?, minutes(high)?);
    if low > high {
        return Err(wrong());
    }
    Ok((low, high))
}

/// Waits until every coin of `coins` is [`PODLE_MIN_CONFIRMATIONS`] deep: the depth makers want of the coin a
/// round commits to. A coin that is not mined, or a chain with no new blocks, stops the mix after
/// [`MIX_CONFIRM_LIMIT`].
fn wait_deep(chain: &CoreRpc, coins: &[OutPoint]) -> Result<(), Failure> {
    let mut waited = Duration::ZERO;
    let mut told = false;
    loop {
        let mut shallow = None;
        for coin in coins {
            let depth = match chain.utxo(coin).map_err(failed)? {
                Some(utxo) if utxo.confirmations >= PODLE_MIN_CONFIRMATIONS => continue,
                Some(utxo) => format!("{} confirmation(s)", utxo.confirmations),
                None => "not on the node".to_string(),
            };
            shallow = Some((coin, depth));
            break;
        }
        let Some((coin, depth)) = shallow else {
            return Ok(());
        };
        if !told {
            println!(
                "Waiting for {coin} to reach {PODLE_MIN_CONFIRMATIONS} confirmations ({depth})."
            );
            told = true;
        }
        if waited >= MIX_CONFIRM_LIMIT {
            return Err(failed(format!(
                "{coin} is {depth} after {} hours: the mix stops here",
                MIX_CONFIRM_LIMIT.as_secs() / 3600
            )));
        }
        if !waited.is_zero() && waited.as_secs().is_multiple_of(1800) {
            println!("Still waiting for {coin}: {depth}.");
        }
        std::thread::sleep(MIX_POLL);
        waited += MIX_POLL;
    }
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
    let file = wallet::open(&args)?;
    let chain = node(&args, file.network())?;
    let (pit, _) = wallet::pit(&args)?;
    let avoid_log = AvoidLog::open(Path::new(args.required("wallet").map_err(Failure::Usage)?))
        .map_err(failed)?;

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
    // Round one waits as the later rounds do: until every coin of the starting mixdepth is deep enough for makers
    // to take a commitment to it. The sweep then takes them all, and one of them can carry the commitment.
    let starting: Vec<OutPoint> = {
        let (mut pit_wallet, _) = open_pit_wallet(&args, &file, pit)?;
        pit_wallet.sync(&chain, file.birthday()).map_err(failed)?;
        pit_wallet
            .utxos(from)
            .map_err(failed)?
            .into_iter()
            .map(|utxo| utxo.outpoint)
            .collect()
    };
    if starting.is_empty() {
        return Err(failed(format!(
            "mixdepth {from} holds no coin of this pit to sweep"
        )));
    }
    wait_deep(&chain, &starting)?;
    // Every maker and bond of this mix stays out of its later rounds, however long it runs: the ledger keeps one
    // for a week from its last record, so the makers of earlier rounds are recorded again before each round.
    let mut used_in_mix: Vec<UsedMaker> = Vec::new();
    for k in 0..rounds {
        let mixdepth = (from + k) % MIXDEPTHS;
        println!("Round {} of {rounds}: sweeping mixdepth {mixdepth}.", k + 1);
        if !used_in_mix.is_empty() {
            avoid_log
                .record(&used_in_mix, unix_now().saturating_add(AVOID_FOR_SECS))
                .map_err(|e| {
                    failed(format!(
                        "the mix's earlier makers could not be kept out: {e}"
                    ))
                })?;
        }
        let mut round = passed.clone();
        round.extend(
            ["--sweep", "--avoid-used", "--yes", "--mixdepth"]
                .map(String::from)
                .into_iter()
                .chain([mixdepth.to_string()]),
        );
        let (ours, used) = coinjoin_round(&round).map_err(|e| match e {
            Failure::Failed(why) => failed(format!(
                "round {} of {rounds} (mixdepth {mixdepth}): {why}",
                k + 1
            )),
            other => other,
        })?;
        used_in_mix.extend(used);
        if k + 1 == rounds {
            break;
        }
        let Some(coin) = ours else {
            return Err(failed(
                "the round paid no coin of this wallet to sweep next",
            ));
        };
        // The next round commits to this coin: makers want it five blocks deep.
        wait_deep(&chain, &[coin])?;
        let span = gap_high - gap_low + 1;
        let gap = gap_low + vortex_ng_core::tx::random_u64() % span;
        if gap > 0 {
            println!("Waiting {gap} minute(s) before the next round.");
            std::thread::sleep(Duration::from_secs(gap * 60));
        }
    }
    println!(
        "Mix done: the coins are in mixdepth {}.",
        path[rounds as usize]
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use vortex_ng_nostr::nip11::RelayDocument;

    use super::*;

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
