//! `vortex-ng orderbook` and `vortex-ng maker`: the commands that talk to relays and to a node.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use vortex_ng_bridge::announce::BridgeAddress;
use vortex_ng_chain::{Auth, ChainError, CoreRpc};
use vortex_ng_channel::Channel;
use vortex_ng_channel::set::{ChannelSet, DynChannel};
use vortex_ng_core::bitcoin::consensus::encode::serialize_hex;
use vortex_ng_core::bitcoin::secp256k1::PublicKey;
use vortex_ng_core::bitcoin::{
    Address, Network, OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid,
};
use vortex_ng_core::bond::BondValueParams;
use vortex_ng_core::lnclose::CloseEvidence;
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_core::offer::{CjFee, Offer, Pit, RelativeFee};
use vortex_ng_core::protocol::{NOSTR_HOSTID, ONION_HOSTID};
use vortex_ng_core::sig::InputSigner;
use vortex_ng_irc::codec::Hostid;
use vortex_ng_irc::{IrcChannel, IrcConfig, IrcServer};
use vortex_ng_ln::funding::{
    ChannelFunder, ChannelKind, FUNDING_WINDOW, OpenRequest, PendingChannel,
};
use vortex_ng_maker::{Maker, MakerConfig};
use vortex_ng_node::{
    Avoid, CONNECT_TIMEOUT, MAX_BOND_LOOKUPS, MakerReport, MakerService, NodeError, OfferFee,
    OfferPolicy, RoundSteps, UsedMaker, channel_network, fetch_orderbook_for, run_taker_with,
    serve_maker,
};
use vortex_ng_nostr::client::{NickClient, unix_now};
use vortex_ng_nostr::keys::NickKeys;
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_onion::wire::is_v3_onion;
use vortex_ng_onion::{Directory, OnionChannel, OnionConfig, PeerPolicy, Serve};
use vortex_ng_taker::{
    ASSUMED_MAKER_INPUTS, BondError, Coin, DEFAULT_BONDLESS_ALLOWANCE, PODLE_MIN_CONFIRMATIONS,
    PODLE_MIN_PERCENT, TAKER_DUST_SAT, Taker, TakerConfig, TakerError, choose_coins,
    estimated_cost, least_sweep_amount, podle_for, verify_bond,
};
use vortex_ng_wallet::{MIXDEPTHS, PitWallet, WalletError};

use crate::args::Args;
use crate::avoid::{AVOID_FOR_SECS, AvoidLog};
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
/// hold, their checks and the list of makers to leave out. They come out of the round's time, so past this the
/// round does not start.
const BEFORE_ROUND: Duration = Duration::from_secs(60);

/// The least time a round keeps for filling its makers and signing. With less left before its deadline (the node was
/// slow over the makers' bonds, or another command held the commitment log), no maker is filled.
const LEFT_TO_FILL: Duration = Duration::from_secs(180);

/// A coinjoin round that gathers offers for `wait` seconds: when it must end (`now`, plus the gathering, plus five
/// minutes for the round itself) and the Unix second its coins are held until. Both come from one moment, so
/// whatever runs between that moment and the round comes out of the round's time.
/// The hold ends [`HOLD_PAST_DEADLINE`] after the deadline at the earliest: `now_unix` is whole seconds, rounded
/// down, so one more second is added. In a round that opens a channel, the peer's signature may come after the
/// round's deadline, up to [`FUNDING_WINDOW`] after the open: the hold outlasts that too.
fn round_window(wait: u32, opens_channel: bool, now_unix: u64, now: Instant) -> (Instant, u64) {
    let round_time = Duration::from_secs(u64::from(wait) + 300);
    let busy = if opens_channel {
        round_time.max(FUNDING_WINDOW)
    } else {
        round_time
    };
    (
        now + round_time,
        now_unix + busy.as_secs() + HOLD_PAST_DEADLINE.as_secs() + 1,
    )
}

/// How often a node that does not answer at a round's end is asked again.
const ASK_AGAIN: Duration = Duration::from_secs(2);
/// Bitcoin Core's answer while it starts (`RPC_IN_WARMUP`).
const RPC_IN_WARMUP: i32 = -28;

/// Print a line where the reader of the output being gone must not stop the command: `println!` panics then.
fn say(text: impl std::fmt::Display) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

/// [`say`], for what goes to stderr.
fn warn(text: impl std::fmt::Display) {
    let _ = writeln!(std::io::stderr(), "vortex-ng: {text}");
}

/// Ask the node something at a round's end, through a restart of it: one that does not answer, or is still starting,
/// is logged in to again (a restarted node has a new cookie) and asked once more, until `ran_out`. Any answer it
/// gives is final. `log_in` is `None` when it cannot be reached yet: then the old login is tried on. Nothing is asked
/// again once `ran_out` says so: what is asked may be a broadcast, and the coins are only held until then.
fn ask_through_restart<T>(
    chain: &mut CoreRpc,
    log_in: impl Fn() -> Option<CoreRpc>,
    ran_out: impl Fn() -> bool,
    ask: impl Fn(&CoreRpc) -> Result<T, ChainError>,
) -> Result<T, ChainError> {
    let mut told = false;
    loop {
        let away = match ask(chain) {
            Err(
                e @ (ChainError::Transport(_)
                | ChainError::Rpc {
                    code: RPC_IN_WARMUP,
                    ..
                }),
            ) => e,
            answer => return answer,
        };
        if ran_out() {
            return Err(away);
        }
        if !told {
            warn(format_args!(
                "the node does not answer ({away}): waiting for it."
            ));
            told = true;
        }
        std::thread::sleep(ASK_AGAIN);
        if let Some(fresh) = log_in() {
            *chain = fresh;
        }
        // Asked right before the next attempt: the wait and the login have taken their time.
        if ran_out() {
            return Err(away);
        }
    }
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

/// `--min-confirmations`: a round spends only coins of this wallet at least this deep. A mix round asks five, the
/// depth makers want of a commitment, so none of its inputs is shallower, a payment that arrived meanwhile included.
fn least_confirmations(args: &Args) -> Result<u32, Failure> {
    args.number("min-confirmations", 1, 1..=1000)
        .map_err(Failure::Usage)
}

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
    let least = least_confirmations(args)?;
    candidates.retain(|(coin, _)| coin.confirmations >= least);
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

/// The coins of `mixdepth` for a round, and a commitment to one of them.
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
fn channel_words(request: &OpenRequest) -> String {
    format!(
        "a{} {} channel to {}",
        if request.announce {
            "n announced"
        } else {
            " private"
        },
        channel_kind_name(request.kind),
        &request.peer.to_string()[..16]
    )
}

/// Where `tx` pays `script`.
fn funding_at(tx: &Transaction, script: &Script) -> Option<OutPoint> {
    let vout = tx
        .output
        .iter()
        .position(|out| out.script_pubkey == *script)?;
    Some(OutPoint {
        txid: tx.compute_txid(),
        vout: u32::try_from(vout).ok()?,
    })
}

/// Where a round that opens a channel keeps its signed transaction, beside the wallet file: the channel can open
/// only with this one. It is written whole, or not at all, before anything is broadcast, so when there is none
/// this command has broadcast nothing, whatever stopped it and whoever saw its output.
fn funding_copy(wallet: &Path, txid: &Txid) -> PathBuf {
    let mut path = wallet.as_os_str().to_owned();
    path.push(format!(".funding-{txid}.hex"));
    PathBuf::from(path)
}

/// The channel a round opens, from the node's open until the round's transaction is out. Until
/// [`Opening::sending`] the command has neither broadcast the signed transaction nor kept a copy of it, so however
/// it ends, dropping this lets the channel go: cancelled before the peer signed, abandoned after. From then on it
/// is never let go, since the transaction may be out: a channel abandoned while its funding can still confirm loses
/// its coins.
struct Opening {
    open: Option<Box<dyn PendingChannel>>,
    sending: bool,
    /// The wallet file, which the signed transaction is kept beside ([`funding_copy`]).
    wallet: PathBuf,
}

impl Opening {
    /// No channel yet, for a round of the wallet file `wallet`.
    fn none(wallet: &Path) -> Opening {
        Opening {
            open: None,
            sending: false,
            wallet: wallet.to_owned(),
        }
    }

    fn channel(&mut self) -> Result<&mut Box<dyn PendingChannel>, String> {
        self.open
            .as_mut()
            .ok_or_else(|| "the round has no channel to fund".to_string())
    }

    /// Whether the node still has the open: an error when it, or the peer, has given it up.
    fn still_open(&mut self) -> Result<(), String> {
        self.channel()?.still_open().map_err(|e| e.to_string())
    }

    /// Have the peer sign for the round's transaction: only once it has may the taker sign.
    fn verify(&mut self, tx: &Transaction, prevouts: &[TxOut]) -> Result<(), String> {
        let copy = funding_copy(&self.wallet, &tx.compute_txid());
        let open = self.channel()?;
        if let Some(at) = funding_at(tx, open.funding_script()) {
            // Killed from here on, the command cannot let the channel go, and the node may hold it before this
            // command hears of it: so whoever stops the command knows by now where to look, and what to do.
            println!(
                "Asking the channel's peer to sign for {at}. If this command is stopped and the LND node lists a \
                 pending channel there, abandon that channel only if there is no {}: the signed transaction is \
                 kept there before it is broadcast.",
                copy.display()
            );
        }
        open.verify(tx, prevouts).map_err(|e| e.to_string())?;
        if let Some(funding) = open.funding() {
            println!("The channel is pending at {funding}: its peer has signed.");
        }
        Ok(())
    }

    /// The round's transaction `tx` is about to be broadcast: once a copy of it is kept, the channel stays, whatever
    /// happens. An error means that nothing may be broadcast. The channel stays then too (`self.sending`) unless
    /// there is surely no copy: whoever finds one may send it.
    fn sending(&mut self, tx: &Transaction) -> Result<(), String> {
        if self.open.is_none() {
            return Ok(());
        }
        let txid = tx.compute_txid();
        let copy = funding_copy(&self.wallet, &txid);
        if let Err(e) = crate::files::replace(&copy, &format!("{}\n", serialize_hex(tx))) {
            // It may be there all the same, when only its directory could not be synced. A look that fails does not
            // say that it is not.
            self.sending = !matches!(
                std::fs::symlink_metadata(&copy),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            );
            return Err(format!(
                "the signed transaction could not be kept in {} ({e})",
                copy.display()
            ));
        }
        self.sending = true;
        say(format_args!(
            "Broadcasting {txid}: from here the channel is not to be abandoned. The signed transaction is in {}, to \
             send by hand (`bitcoin-cli sendrawtransaction`) if this command is stopped and the node does not have \
             it. Delete the file once the channel is open.",
            copy.display()
        ));
        Ok(())
    }

    /// The transaction is out: the node waits for it to confirm. The channel's funding output and capacity.
    fn funded(&mut self) -> Option<(OutPoint, u64)> {
        let open = self.open.take()?;
        Some((open.funding()?, open.capacity_sat()))
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        let Some(open) = self.open.take() else {
            return;
        };
        match open.funding() {
            Some(funding) if self.sending => warn(format_args!(
                "the channel at {funding} stays pending on the LND node: this command did not see its transaction go \
                 out, but it may be out, or sent later, and if it confirms the channel opens. The signed transaction \
                 is in {}: send it by hand if the node has not taken it. Do not abandon the channel while it could \
                 confirm: its {} sat would be lost. Once another transaction that spends one of its inputs has \
                 confirmed, abandoning it is safe.",
                funding_copy(&self.wallet, &funding.txid).display(),
                open.capacity_sat()
            )),
            Some(funding) => match open.abandon() {
                Ok(()) => say(format_args!(
                    "The pending channel {funding} was abandoned: its transaction never went out."
                )),
                Err(e) => warn(format_args!(
                    "the pending channel {funding} could not be abandoned ({e}). Its transaction never went out, so \
                     it is safe to abandon by hand."
                )),
            },
            None => match open.cancel() {
                Ok(None) => {}
                Ok(Some(funding)) => say(format_args!(
                    "The node went on with the open although its verify failed; the pending channel {funding} was \
                     abandoned: its transaction was never signed."
                )),
                Err(e) => warn(format_args!(
                    "the channel's open could not be cancelled: {e}"
                )),
            },
        }
    }
}

/// The first `broadcast` of a round, unless `ran_out`: keeping a copy of the transaction and saying so may have taken
/// until the coins' hold or the node's lease was over, and another command may have picked the coins by then.
fn broadcast_in_time(
    ran_out: impl Fn() -> bool,
    broadcast: impl FnOnce() -> Result<Txid, ChainError>,
) -> Result<Txid, Failure> {
    if ran_out() {
        return Err(failed(
            "the coins' hold or the node's lease ran out just before the broadcast: this command did not \
             broadcast the transaction",
        ));
    }
    broadcast().map_err(failed)
}

/// The longest `--wait` of a round that opens a channel. The peer gives an open up [`FUNDING_WINDOW`] after it
/// accepted it; the round's window (`round_window`) and a minute for the peer's signature must fit in that.
const MAX_CHANNEL_WAIT: u32 = 120;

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

/// What a coinjoin does between its round's steps: it records the commitment as used right before the first maker
/// hears it, and has the peer of the channel it opens, if any, sign before the taker does.
struct Steps<'a> {
    log: &'a mut PodleLog,
    commitment: [u8; 32],
    /// Nothing is recorded, and no maker filled, from this moment on.
    by: Instant,
    channel: Option<&'a mut Opening>,
}

impl RoundSteps for Steps<'_> {
    /// Another command on this wallet may have used the commitment since it was picked (while the offers came in,
    /// say): then it is not sent. Nor is it for a channel whose open ended meanwhile.
    fn before_fill(&mut self) -> Result<(), String> {
        if let Some(channel) = self.channel.as_mut() {
            channel
                .still_open()
                .map_err(|e| format!("{e}: no maker was filled"))?;
        }
        if self.log.record(&self.commitment, self.by)? {
            return Ok(());
        }
        Err(
            "another command on this wallet has just used this commitment: no maker was filled, run it again \
             to pick another"
                .into(),
        )
    }

    fn before_signing(&mut self, unsigned: &Transaction, prevouts: &[TxOut]) -> Result<(), String> {
        match self.channel.as_mut() {
            Some(channel) => channel.verify(unsigned, prevouts),
            None => Ok(()),
        }
    }
}

/// `vortex-ng coinjoin`: one CoinJoin as the taker.
pub(crate) fn coinjoin(rest: &[String]) -> Result<(), Failure> {
    coinjoin_round(rest, None).map(|_| ())
}

/// The round goes on only if it spends `coin`, the one the round before it in a mix paid: the wallet can hold
/// others in the mixdepth, and a sweep of those alone would not carry the mix on.
fn spends(inputs: &[(OutPoint, TxOut)], coin: &OutPoint) -> Result<(), Failure> {
    if inputs.iter().any(|(outpoint, _)| outpoint == coin) {
        return Ok(());
    }
    Err(failed(format!(
        "{coin}, the coin of the round before, is not among the coins to spend now (another command on this wallet \
         spent it or holds it?): nothing was sent"
    )))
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
    let (pit, pit_name) = wallet::pit(&args)?;
    let opening = match args.get("open-channel") {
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
    let mut chain = node(&args, network)?;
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
    let (inputs, podle, committed) = match &lnd {
        Some(lnd) => {
            let merge = args.flag("merge-closes");
            let spend = lightning::Spend { merge, held: &held };
            let selection =
                lightning::select(lnd, &cfg, &pit_wallet, mixdepth, height, &log, spend)?;
            (selection.inputs, selection.podle, Some(selection.committed))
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
    // Checked on the very inputs that are held, looked up again and spent below.
    if let Some(coin) = &from {
        spends(&inputs, coin)?;
    }

    // The channel's node, asked now so that a wrong option stops the command before anything is held.
    let to_open = match opening {
        Some(request) => Some((
            lightning::connect(&args, network)?,
            OpenRequest {
                capacity_sat: amount,
                ..request
            },
        )),
        None => None,
    };
    // Where the round pays. A channel's funding output is known only once the node has opened the channel.
    let (cj_script, to) = match (&to_open, args.get("destination")) {
        (Some((_, request)), _) => (None, channel_words(request)),
        (None, Some(text)) => {
            let address = Address::from_str(text)
                .map_err(|_| usage("`--destination` is not an address"))?
                .require_network(network)
                .map_err(|_| {
                    failed(format!("{text} is not a {} address", network_name(network)))
                })?;
            (Some(address.script_pubkey()), text.to_string())
        }
        (None, None) => {
            let next = (mixdepth + 1) % MIXDEPTHS;
            let address = claims
                .fresh_address(&mut pit_wallet, next, false)
                .map_err(failed)?;
            (
                Some(address.script_pubkey()),
                format!("mixdepth {next} of this wallet"),
            )
        }
    };
    // Our CoinJoin output's script, when it stays in this wallet.
    let cj_kept = cj_script
        .clone()
        .filter(|_| args.get("destination").is_none());
    let change = match &lnd {
        Some(lnd) => lnd
            .next_change_script(network, pit == Pit::Tr0)
            .map_err(failed)?,
        None => claims
            .fresh_address(&mut pit_wallet, mixdepth, true)
            .map_err(failed)?
            .script_pubkey(),
    };
    let commitment = podle.commitment();
    let make_taker = |cj_script: ScriptBuf| -> Result<Taker, Failure> {
        let mut taker = Taker::new(
            cfg.clone(),
            mixdepth,
            inputs.clone(),
            podle.clone(),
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
        Ok(taker)
    };
    // The round's taker, made before anything is asked or sent: a destination of the wrong kind for the pit is
    // refused here, before the channels or the coins' hold. A round that opens a channel makes its own once the
    // node has named the output to pay.
    let made = cj_script.map(&make_taker).transpose()?;
    // A damaged avoid file stops the command here, before anything is asked or sent.
    let avoid_log = if args.flag("avoid-used") {
        Some(AvoidLog::open(wallet_path).map_err(failed)?)
    } else {
        None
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
        if sweep {
            // The amount is fixed when the makers are filled, and there is no change to give a fee back to.
            println!(
                "A sweep has no change, so the fee of each maker left out goes to the miners: at most {} sat.",
                max_maker_fee.saturating_mul((makers - min_makers) as u64)
            );
        }
    }
    if let Some((_, request)) = &to_open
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

    // Then the Lightning channel's open: the node agrees it with its peer and names the output to pay. It
    // comes right before the round's window, since the peer now waits FUNDING_WINDOW at most; and before the
    // coins' hold and the commitment's record, so that an open the peer refuses costs neither.
    let mut pending = Opening::none(wallet_path);
    let mut taker = match (made, &to_open) {
        (Some(taker), _) => taker,
        (None, Some((node, request))) => {
            let open = node
                .open_pending(request, network)
                .map_err(|e| failed(format!("the channel could not be opened: {e}")))?;
            let script = open.funding_script().to_owned();
            pending.open = Some(open);
            make_taker(script)?
        }
        (None, None) => return Err(failed("the round has nowhere to pay: nothing was sent")),
    };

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
    // their checks, the makers to leave out) come out of it and must be done by `ready_by`, or the round does not
    // start: so it keeps its time, and the hold and the node's lease outlast it.
    let start = Instant::now();
    let (round_deadline, held_until) = round_window(wait, opens_channel, unix_now(), start);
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
    // The coins were chosen before the channels connected, and a coin can be spent meanwhile: by another command
    // on this wallet whose hold has ended, or on the LND path by the node itself (its sweeper, say). Its lease
    // keeps the node from picking them from now on, but does not show they were unspent when it was taken. So
    // each coin the round spends, and the coin committed to, must still be unspent, as chosen; the node's
    // mempool counts. And as deep as asked: a reorganised chain can have taken blocks from above it.
    let least = least_confirmations(&args)?;
    for (outpoint, txout) in inputs.iter().chain(committed.iter()) {
        let still = chain.utxo(outpoint).map_err(failed);
        let unspent = matches!(&still, Ok(Some(utxo))
            if utxo.value == txout.value && utxo.script_pubkey == txout.script_pubkey);
        let deep = matches!(&still, Ok(Some(utxo)) if utxo.confirmations >= least);
        if !(unspent && deep) {
            let _ = claims.release(&claimed);
            return Err(match still {
                Err(e) => e,
                _ if unspent => failed(format!(
                    "coin {outpoint} is no longer {least} confirmation(s) deep (the chain reorganised): nothing \
                     was sent"
                )),
                _ => failed(format!(
                    "coin {outpoint} was spent since it was chosen: nothing was sent"
                )),
            });
        }
    }
    // The makers to leave out, read now that the channels are up: another command may have added some meanwhile.
    let avoid = match &avoid_log {
        Some(log) => match log.current() {
            Ok(avoid) => avoid,
            Err(why) => {
                let _ = claims.release(&claimed);
                return Err(failed(format!("{why}: nothing was sent")));
            }
        },
        None => Avoid::default(),
    };
    if !avoid.nicks.is_empty() || !avoid.bonds.is_empty() {
        println!(
            "Leaving out {} maker nick(s) and {} bond(s) used before (<wallet>.avoid).",
            avoid.nicks.len(),
            avoid.bonds.len()
        );
    }
    // Another command holding the wallet's files may have kept this one waiting for them, or the node been slow (and
    // a hold already over is not kept on disk).
    if unix_now() >= held_until || Instant::now() >= ready_by {
        let _ = claims.release(&claimed);
        return Err(failed(
            "the checks before the round took up its time (another command on this wallet, or a slow node): \
             nothing was sent",
        ));
    }
    // The commitment counts as used from the moment a maker is filled, whatever becomes of the round. One that ends
    // sooner (too few makers, a sweep too small for its coin) has cost none of the coin's three.
    let mut steps = Steps {
        log: &mut log,
        commitment,
        by: round_deadline - LEFT_TO_FILL,
        channel: opens_channel.then_some(&mut pending),
    };
    let signer: &dyn InputSigner = match &lnd {
        Some(lnd) => lnd,
        None => &pit_wallet,
    };
    let round = rt.block_on(async {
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
            &mut steps,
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
            let _ = claims.release(&claimed);
            return Err(e);
        }
    };
    // Every maker has signed by now, and a channel's peer: a node that is restarting is waited for, while the coins
    // are held.
    let ran_out = || {
        unix_now() >= held_until
            || lease
                .as_ref()
                .is_some_and(|lease| Instant::now() >= lease.expires())
    };
    let log_in_again = || {
        // A password typed at the start is not asked for again: the login it made is used as it is.
        (args.get("rpc-cookie-file").is_some() || args.get("rpc-password-file").is_some())
            .then(|| node(&args, network).ok())
            .flatten()
    };
    // Nothing is broadcast yet: a refusal, or a failed call, lets the coins go too.
    let accepted = ask_through_restart(&mut chain, log_in_again, ran_out, |chain| {
        chain.test_accept(&tx)
    });
    let refused = match accepted {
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
    // The round's makers are kept out of later rounds before the transaction can go anywhere: once it may
    // be out, a mix must not choose them again. Not recorded, it is not broadcast. This comes before the look at
    // the clock below, since another command may keep this one waiting for the file.
    if let Some(log) = &avoid_log
        && let Err(e) = log.record(&used, unix_now().saturating_add(AVOID_FOR_SECS))
    {
        let _ = claims.release(&claimed);
        return Err(failed(format!(
            "the round's makers could not be recorded ({e}): nothing was broadcast"
        )));
    }
    // The round, or the node's answers, may have run late: a broadcast after the coins' hold or the node's
    // lease ended could meet another spend of them. Nothing is broadcast yet, so they can still go back.
    if ran_out() {
        let _ = claims.release(&claimed);
        return Err(failed(
            "the coins' hold or the node's lease ran out before the broadcast: nothing was broadcast",
        ));
    }
    // Not kept, it is not broadcast: the channel could open only with this transaction, and whoever finds no copy
    // of it takes the channel for one to abandon. With surely no copy anywhere, the coins can still go back.
    let kept = pending.sending(&tx);
    if let Err(e) = &kept
        && !pending.sending
    {
        let _ = claims.release(&claimed);
        return Err(failed(format!("{e}: nothing was broadcast")));
    }
    // A failed call does not prove the transaction did not get out, so the coins are never simply given
    // back from here: the node could pick one and conflict with it. The hold in `<wallet>.claims` runs out
    // by itself, and the node's lease is kept (a day, or past the mempool's expiry). If the node does not
    // take the longer lease, the one it has runs on, and it may offer the coins again sooner. A channel the
    // round funds stays on its node for the same reason. All of this holds too when there may be a copy of the
    // transaction and it was not broadcast (the time ran out, or the copy may not last): whoever finds it may send it.
    let broadcast = match kept {
        Ok(()) => broadcast_in_time(ran_out, || {
            ask_through_restart(&mut chain, log_in_again, ran_out, |chain| {
                chain.broadcast(&tx)
            })
        }),
        Err(e) => Err(failed(format!(
            "{e}: this command did not broadcast the transaction"
        ))),
    };
    if let Some(lease) = lease {
        let held = if broadcast.is_ok() {
            lease.hold_past_mempool_expiry()
        } else {
            lease.hold_for_a_day()
        };
        if let Err(e) = held {
            warn(format_args!(
                "the node did not extend its lease on the round's coins ({e}): it may offer them for another spend \
                 within twenty minutes, before the round confirms."
            ));
        }
    }
    let txid = broadcast?;
    let amount = taker.amount();
    let ours = cj_kept.and_then(|kept| {
        tx.output
            .iter()
            .position(|out| out.script_pubkey == kept)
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
    // The round is done, so a reader gone from the output changes nothing about how it ended.
    say(format_args!("Broadcast {txid}"));
    if let Some((funding, capacity)) = pending.funded() {
        say(format_args!(
            "Channel funded: {funding}, {capacity} sat. The node opens it once the transaction confirms."
        ));
    }
    if taker.makers_in_round() < makers {
        say(format_args!(
            "{} of the {makers} makers asked for took part.",
            taker.makers_in_round()
        ));
    }
    // What the round cost, and how much of it the miners got: their part includes what the makers put towards it.
    say(format_args!(
        "{amount} sat to {to}; {} sat in maker and mining fees; {kept} sat change. The transaction pays {} sat \
         to the miners.",
        total.saturating_sub(amount).saturating_sub(kept),
        taker.mining_fee().unwrap_or(0)
    ));
    Ok((ours, used))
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
/// How often a mix looks at the node while it waits for a round's coin to confirm, or for the node itself.
const MIX_POLL: Duration = Duration::from_secs(10);
/// The longest a mix waits for a round's coin to reach the confirmations the next round needs (a day of blocks,
/// for a transaction with a low fee), or for a node that does not answer.
const MIX_WAIT_LIMIT: Duration = Duration::from_secs(24 * 3600);
/// Times in a row that a node which was there all along may fail a mix's wallet sync before the mix stops.
const MIX_SYNCS: u32 = 3;
/// How often a mix that waits says so.
const MIX_TELL: Duration = Duration::from_secs(30 * 60);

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

/// A mix's node, which may be away for a while: a mix runs for hours, and a node is restarted meanwhile. `connect`
/// logs in to it anew, since a restarted node has a new cookie; `poll` is how often it is asked again.
struct MixNode<C> {
    chain: CoreRpc,
    connect: C,
    poll: Duration,
    limit: Duration,
}

impl<C: Fn() -> Result<CoreRpc, Failure>> MixNode<C> {
    /// Wait until the node answers, logged in to again; whether it had to be waited for. One that is away for
    /// longer than the limit, or a login that cannot be tried at all, stops the mix.
    fn back(&mut self) -> Result<bool, Failure> {
        let started = Instant::now();
        let mut told: Option<Instant> = None;
        loop {
            let why = match (self.connect)() {
                Ok(chain) => {
                    self.chain = chain;
                    if told.is_some() {
                        println!("The node answers again.");
                    }
                    return Ok(told.is_some());
                }
                Err(Failure::Failed(why)) => why,
                Err(usage) => return Err(usage),
            };
            if started.elapsed() >= self.limit {
                return Err(failed(format!(
                    "the node did not answer for {} hours: the mix stops here ({why})",
                    self.limit.as_secs() / 3600
                )));
            }
            if told.is_none_or(|at| at.elapsed() >= MIX_TELL) {
                println!("The node does not answer ({why}): waiting for it.");
                told = Some(Instant::now());
            }
            std::thread::sleep(self.poll);
        }
    }

    /// Bring `wallet` up to the node's tip. A node that goes away meanwhile is waited for ([`MixNode::back`]), and
    /// the sync goes on from the blocks it got to, however often that happens. One that is there and still fails it
    /// (its old blocks pruned, say) stops the mix.
    fn sync(&mut self, wallet: &mut PitWallet, birthday: u32) -> Result<u32, Failure> {
        let mut failures = 0;
        loop {
            let why = match wallet.sync(&self.chain, birthday) {
                Err(WalletError::Source(why)) => why,
                done => return done.map_err(failed),
            };
            std::thread::sleep(self.poll);
            failures = if self.back()? { 0 } else { failures + 1 };
            if failures == MIX_SYNCS {
                return Err(failed(WalletError::Source(why)));
            }
            println!("The node failed while the wallet was read from it ({why}): trying again.");
        }
    }

    /// Waits until every coin of `coins` is [`PODLE_MIN_CONFIRMATIONS`] deep: the depth makers want of the coin a
    /// round commits to. With `skip_spent`, a coin the node no longer has (spent since) is waited for no more.
    /// Without it, a coin that had confirmed and is gone was spent by something else, which stops the mix; one
    /// that never confirmed is waited for (a node that restarts takes a while to read its mempool back). A coin
    /// that is not mined, or a chain with no new blocks, stops the mix after the limit; a node that does not answer
    /// is waited for ([`MixNode::back`]), and the time it was away does not count towards the coin's limit.
    fn wait_deep(&mut self, coins: &[OutPoint], skip_spent: bool) -> Result<(), Failure> {
        let mut confirmed: HashSet<OutPoint> = HashSet::new();
        let mut started = Instant::now();
        let mut told: Option<Instant> = None;
        loop {
            let mut shallow = None;
            for coin in coins {
                let depth = match self.chain.utxo(coin) {
                    Ok(Some(utxo)) if utxo.confirmations >= PODLE_MIN_CONFIRMATIONS => continue,
                    Ok(Some(utxo)) => {
                        if utxo.confirmations > 0 {
                            confirmed.insert(*coin);
                        }
                        format!("{} confirmation(s)", utxo.confirmations)
                    }
                    Ok(None) if skip_spent => continue,
                    Ok(None) if confirmed.contains(coin) => {
                        return Err(failed(format!(
                            "{coin}, the coin of the round before, was spent by something else (another command \
                             on this wallet?): the mix stops here"
                        )));
                    }
                    Ok(None) => "not on the node".to_string(),
                    Err(e) => {
                        let asked = Instant::now();
                        self.back()?;
                        started += asked.elapsed();
                        format!("not known ({e})")
                    }
                };
                shallow = Some((coin, depth));
                break;
            }
            let Some((coin, depth)) = shallow else {
                return Ok(());
            };
            if started.elapsed() >= self.limit {
                return Err(failed(format!(
                    "{coin}: {depth} after {} hours: the mix stops here",
                    self.limit.as_secs() / 3600
                )));
            }
            if told.is_none_or(|at| at.elapsed() >= MIX_TELL) {
                println!(
                    "Waiting for {coin} to reach {PODLE_MIN_CONFIRMATIONS} confirmations (now: {depth})."
                );
                told = Some(Instant::now());
            }
            std::thread::sleep(self.poll);
        }
    }
}

/// The coins a mix round's sweep takes from `mixdepth` now, chosen as `coinjoin --sweep` chooses them: confirmed,
/// of the pit, held by no other command, and no young mining reward.
fn round_coins(
    args: &Args,
    file: &vortex_ng_wallet::file::WalletFile,
    pit: Pit,
    node: &mut MixNode<impl Fn() -> Result<CoreRpc, Failure>>,
    mixdepth: u32,
) -> Result<Vec<OutPoint>, Failure> {
    let (mut pit_wallet, claims) = open_pit_wallet(args, file, pit)?;
    let height = node.sync(&mut pit_wallet, file.birthday())?;
    let held = claims.held_by_others().map_err(failed)?;
    Ok(spendable_coins(args, &pit_wallet, mixdepth, height, &held)?
        .into_iter()
        .map(|coin| coin.utxo.outpoint)
        .collect())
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
    let connect = || node(&args, network);
    let mut node = MixNode {
        chain: connect()?,
        connect,
        poll: MIX_POLL,
        limit: MIX_WAIT_LIMIT,
    };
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
    // Every maker and bond of this mix stays out of its later rounds, however long it runs: the ledger keeps one
    // for a week from its last record, so the makers of earlier rounds are recorded again before each round, and
    // once more after the last, for the week from there.
    let mut used_in_mix: Vec<UsedMaker> = Vec::new();
    let mut previous: Option<OutPoint> = None;
    for k in 0..rounds {
        let mixdepth = (from + k) % MIXDEPTHS;
        if let Some(coin) = previous {
            // The coin the last round paid to this mixdepth: until it confirms, the wallet does not count it.
            node.wait_deep(&[coin], false)?;
            let span = gap_high - gap_low + 1;
            let gap = gap_low + vortex_ng_core::tx::random_u64() % span;
            if gap > 0 {
                println!("Waiting {gap} minute(s) before the next round.");
                std::thread::sleep(Duration::from_secs(gap * 60));
            }
        }
        // Every coin this round sweeps is five deep, the depth makers want of a commitment: the coins the sweep
        // would take now (none another command holds) are waited for, any spent meanwhile dropped, and the round
        // takes no coin shallower than that (`--min-confirmations`), a payment that arrived meanwhile included.
        // The node may have gone away during the gap.
        node.back()?;
        let coins = round_coins(&args, &file, pit, &mut node, mixdepth)?;
        if coins.is_empty() {
            return Err(failed(format!(
                "round {} of {rounds}: mixdepth {mixdepth} holds no coin of this pit to sweep",
                k + 1
            )));
        }
        node.wait_deep(&coins, true)?;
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
                .chain([mixdepth.to_string()])
                .chain([
                    "--min-confirmations".to_string(),
                    PODLE_MIN_CONFIRMATIONS.to_string(),
                ]),
        );
        let (ours, used) = coinjoin_round(&round, previous).map_err(|e| match e {
            Failure::Failed(why) => failed(format!(
                "round {} of {rounds} (mixdepth {mixdepth}): {why}",
                k + 1
            )),
            other => other,
        })?;
        used_in_mix.extend(used);
        if k + 1 == rounds {
            // The mix itself is done, and each of these is in the ledger from its own round.
            if let Err(e) =
                avoid_log.record(&used_in_mix, unix_now().saturating_add(AVOID_FOR_SECS))
            {
                eprintln!(
                    "vortex-ng: the mix's makers could not be kept out for a week from now ({e}): those of its \
                     earlier rounds may be used again sooner."
                );
            }
            break;
        }
        let Some(coin) = ours else {
            return Err(failed(
                "the round paid no coin of this wallet to sweep next",
            ));
        };
        previous = Some(coin);
    }
    println!(
        "Mix done: the coins are in mixdepth {}.",
        path[rounds as usize]
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use vortex_ng_core::bitcoin::BlockHash;
    use vortex_ng_core::bitcoin::blockdata::constants::genesis_block;
    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_ln::funding::FundingError;
    use vortex_ng_nostr::nip11::RelayDocument;

    use super::*;

    #[test]
    fn a_round_of_a_mix_spends_the_coin_of_the_round_before() {
        let coin = |byte: u8| OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout: 0,
        };
        let input = |byte: u8| (coin(byte), TxOut::NULL);
        assert!(spends(&[input(1), input(2)], &coin(2)).is_ok());
        // It was spent, and others are left in the mixdepth: the round does not go on with those.
        let refused = spends(&[input(1), input(3)], &coin(2));
        assert!(
            matches!(&refused, Err(Failure::Failed(why)) if why.contains("the coin of the round before")),
            "a sweep went on without the mix's coin"
        );
    }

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

    /// A pending channel that notes how it was let go.
    struct FakePending {
        script: ScriptBuf,
        funding: Option<OutPoint>,
        /// The node has given the open up.
        given_up: bool,
        peer_signs: bool,
        ended: Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    impl PendingChannel for FakePending {
        fn funding_script(&self) -> &Script {
            &self.script
        }
        fn capacity_sat(&self) -> u64 {
            1_000_000
        }
        fn still_open(&mut self) -> Result<(), FundingError> {
            if self.given_up {
                return Err(FundingError("the node gave the open up".into()));
            }
            Ok(())
        }
        fn verify(&mut self, tx: &Transaction, _: &[TxOut]) -> Result<(), FundingError> {
            if !self.peer_signs {
                return Err(FundingError("the peer went away".into()));
            }
            self.funding = Some(OutPoint {
                txid: tx.compute_txid(),
                vout: 0,
            });
            Ok(())
        }
        fn funding(&self) -> Option<OutPoint> {
            self.funding
        }
        fn cancel(self: Box<Self>) -> Result<Option<OutPoint>, FundingError> {
            self.ended.lock().unwrap().push("cancelled");
            Ok(None)
        }
        fn abandon(self: Box<Self>) -> Result<(), FundingError> {
            self.ended.lock().unwrap().push("abandoned");
            Ok(())
        }
    }

    #[test]
    fn a_rounds_channel_is_let_go_unless_its_transaction_may_be_out() {
        let tx = Transaction {
            version: vortex_ng_core::bitcoin::transaction::Version::TWO,
            lock_time: vortex_ng_core::bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-opening-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("wallet.json");
        let copy = funding_copy(&wallet, &tx.compute_txid());
        // How the round's channel ends, given what the round did with it before the command returned.
        let after = |peer_signs: bool, round: &dyn Fn(&mut Opening)| {
            let ended = Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut pending = Opening {
                open: Some(Box::new(FakePending {
                    script: ScriptBuf::new(),
                    funding: None,
                    given_up: false,
                    peer_signs,
                    ended: Arc::clone(&ended),
                })),
                sending: false,
                wallet: wallet.clone(),
            };
            round(&mut pending);
            drop(pending);
            ended.lock().unwrap().clone()
        };
        // The round failed before every maker had signed, or the peer did not sign: cancelled.
        assert_eq!(after(true, &|_| {}), ["cancelled"]);
        assert_eq!(
            after(false, &|pending| assert!(pending.verify(&tx, &[]).is_err())),
            ["cancelled"]
        );
        // The peer signed and the command stopped short of the broadcast, whatever stopped it: abandoned.
        assert_eq!(
            after(true, &|pending| pending.verify(&tx, &[]).unwrap()),
            ["abandoned"]
        );
        // None of these left a copy of the transaction, which says that a channel is to stay.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        // The broadcast was tried and its call failed, or was not made in time: the transaction may be out, or be
        // sent by whoever finds the copy, so the channel stays.
        assert!(
            after(true, &|pending| {
                pending.verify(&tx, &[]).unwrap();
                pending.sending(&tx).unwrap();
                let kept = std::fs::read_to_string(&copy).unwrap();
                assert_eq!(kept.trim_end(), serialize_hex(&tx));
            })
            .is_empty()
        );
        // The transaction is out: the channel stays, and is named.
        assert!(
            after(true, &|pending| {
                pending.verify(&tx, &[]).unwrap();
                pending.sending(&tx).unwrap();
                let funding = OutPoint {
                    txid: tx.compute_txid(),
                    vout: 0,
                };
                assert_eq!(pending.funded(), Some((funding, 1_000_000)));
            })
            .is_empty()
        );
        std::fs::remove_file(&copy).unwrap();
        // No copy can be kept, so nothing may be broadcast: the channel is let go.
        let in_the_way = PathBuf::from(format!("{}.new", copy.display()));
        std::fs::create_dir(&in_the_way).unwrap();
        let not_kept = |pending: &mut Opening| {
            pending.verify(&tx, &[]).unwrap();
            assert!(
                pending
                    .sending(&tx)
                    .unwrap_err()
                    .contains("could not be kept")
            );
        };
        assert_eq!(after(true, &not_kept), ["abandoned"]);
        assert!(!copy.exists());
        // Unless a copy is there all the same (its directory was not synced, say), which tells the operator to leave
        // the channel: it stays, and so does the copy.
        std::fs::write(&copy, serialize_hex(&tx)).unwrap();
        assert!(after(true, &not_kept).is_empty());
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), serialize_hex(&tx));
        // A look that fails is no proof that there is none.
        let no_directory = |pending: &mut Opening| {
            pending.wallet = copy.join("wallet.json");
            not_kept(pending);
        };
        assert!(after(true, &no_directory).is_empty());
        // A round without a channel has none to verify for, nothing to keep, and nothing to say.
        let mut none = Opening::none(&wallet);
        assert!(none.verify(&tx, &[]).is_err());
        none.sending(&tx).unwrap();
        assert_eq!(none.funded(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_round_is_not_broadcast_once_its_coins_hold_is_over() {
        let late = broadcast_in_time(|| true, || panic!("broadcast after the coins' hold"));
        assert!(matches!(late, Err(Failure::Failed(why)) if why.contains("ran out")));
        let txid = Txid::from_byte_array([7; 32]);
        assert!(broadcast_in_time(|| false, || Ok(txid)).is_ok_and(|sent| sent == txid));
    }

    #[test]
    fn a_round_that_opens_a_channel_fits_in_the_peers_wait() {
        let (now, now_unix) = (Instant::now(), 1_800_000_000);
        let (deadline, _) = round_window(MAX_CHANNEL_WAIT, true, now_unix, now);
        // A minute is left for the peer's signature after the makers' last one.
        assert!(deadline + Duration::from_secs(60) <= now + FUNDING_WINDOW);
        // The peer may sign as late as the end of its window, whatever the round's: the coins are still held then,
        // with a minute to broadcast.
        for wait in [1, 15, MAX_CHANNEL_WAIT] {
            let (_, held_until) = round_window(wait, true, now_unix, now);
            assert!(
                held_until > now_unix + FUNDING_WINDOW.as_secs() + 60,
                "{wait}"
            );
        }
    }

    #[test]
    fn a_channel_given_up_while_the_offers_came_in_costs_no_commitment() {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-steps-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("wallet.json");
        let mut log = PodleLog::open(&wallet).unwrap();
        let mut before_fill = |given_up: bool| {
            let mut pending = Opening {
                open: Some(Box::new(FakePending {
                    script: ScriptBuf::new(),
                    funding: None,
                    given_up,
                    peer_signs: true,
                    ended: Arc::default(),
                })),
                sending: false,
                wallet: wallet.clone(),
            };
            Steps {
                log: &mut log,
                commitment: [7; 32],
                by: Instant::now() + Duration::from_secs(60),
                channel: Some(&mut pending),
            }
            .before_fill()
        };
        assert!(before_fill(true).unwrap_err().contains("gave the open up"));
        assert!(!PodleLog::open(&wallet).unwrap().contains(&[7; 32]));
        // With the open still there the commitment is used, and once only.
        before_fill(false).unwrap();
        assert!(PodleLog::open(&wallet).unwrap().contains(&[7; 32]));
        assert!(before_fill(false).unwrap_err().contains("just used"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_nodes_restart_does_not_throw_a_finished_round_away() {
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        let start = Instant::now();
        let ran_out = || start.elapsed() >= Duration::from_secs(80);
        // The node restarts after its first answer about a coin, and then takes a new cookie only.
        let node = RestartingNode::start(4, false);
        let MixNode {
            mut chain, connect, ..
        } = node.mix_node(Duration::from_secs(20));
        assert_eq!(chain.utxo(&coin).unwrap().unwrap().confirmations, 1);
        let found = ask_through_restart(
            &mut chain,
            || connect().ok(),
            ran_out,
            |chain| chain.utxo(&coin),
        );
        assert_eq!(found.unwrap().unwrap().confirmations, 5);
        // An answer is final, also one that makes no sense: it is not asked for again.
        let asked = AtomicUsize::new(0);
        let odd = ask_through_restart(
            &mut chain,
            || connect().ok(),
            ran_out,
            |chain| {
                asked.fetch_add(1, Ordering::SeqCst);
                chain.block(&BlockHash::all_zeros())
            },
        );
        assert!(matches!(odd, Err(ChainError::Parse(_))), "{odd:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        // A node that stays away is given up once the coins' hold is over.
        let node = RestartingNode::start(usize::MAX, false);
        let MixNode {
            mut chain, connect, ..
        } = node.mix_node(Duration::from_secs(20));
        assert!(chain.utxo(&coin).is_ok());
        let gone = ask_through_restart(
            &mut chain,
            || connect().ok(),
            || true,
            |chain| chain.utxo(&coin),
        );
        assert!(matches!(gone, Err(ChainError::Transport(_))), "{gone:?}");
        // Nor is it asked again when the login took until then, though that is when it came back: what is asked may
        // be a broadcast.
        let node = RestartingNode::start(1, false);
        let MixNode {
            mut chain, connect, ..
        } = node.mix_node(Duration::from_secs(20));
        assert!(chain.utxo(&coin).is_ok());
        let asked = AtomicUsize::new(0);
        let until = Instant::now() + ASK_AGAIN + Duration::from_secs(1);
        let late = ask_through_restart(
            &mut chain,
            || {
                std::thread::sleep(until.saturating_duration_since(Instant::now()));
                connect().ok()
            },
            || Instant::now() >= until,
            |chain| {
                asked.fetch_add(1, Ordering::SeqCst);
                chain.utxo(&coin)
            },
        );
        assert!(matches!(late, Err(ChainError::Transport(_))), "{late:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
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

    /// A node on regtest that answers what a waiting mix asks, one request per connection. After the first
    /// `gettxout` (one confirmation) it restarts: `away` connections are dropped, and it then takes only the
    /// new cookie it wrote to its cookie file, and says the coin is five deep, or `gone`.
    struct RestartingNode {
        url: String,
        cookie_file: PathBuf,
        /// Requests refused for the old cookie once the node was back.
        refused: Arc<AtomicUsize>,
        dir: PathBuf,
    }

    impl RestartingNode {
        fn start(away: usize, gone: bool) -> RestartingNode {
            let dir = std::env::temp_dir().join(format!(
                "vortex-ng-mix-node-{}-{:016x}",
                std::process::id(),
                vortex_ng_core::tx::random_u64()
            ));
            std::fs::create_dir(&dir).unwrap();
            let cookie_file = dir.join(".cookie");
            std::fs::write(&cookie_file, "__cookie__:first").unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let refused = Arc::new(AtomicUsize::new(0));
            let (file, count) = (cookie_file.clone(), Arc::clone(&refused));
            std::thread::spawn(move || {
                let mut cookie = "__cookie__:first";
                let mut to_drop = 0;
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    if to_drop > 0 {
                        to_drop -= 1;
                        continue;
                    }
                    let restarted = cookie != "__cookie__:first";
                    let depth = match (restarted, gone) {
                        (false, _) => Some(1),
                        (true, false) => Some(5),
                        (true, true) => None,
                    };
                    match answer(stream, cookie, depth) {
                        Some(true) if !restarted => {
                            cookie = "__cookie__:second";
                            std::fs::write(&file, cookie).unwrap();
                            to_drop = away;
                        }
                        Some(_) => {}
                        None => {
                            count.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });
            RestartingNode {
                url,
                cookie_file,
                refused,
                dir,
            }
        }

        fn mix_node(&self, limit: Duration) -> MixNode<impl Fn() -> Result<CoreRpc, Failure>> {
            let given = [
                "--rpc-url",
                &self.url,
                "--rpc-cookie-file",
                self.cookie_file.to_str().unwrap(),
            ]
            .map(String::from);
            let connect = move || {
                let args = Args::parse(&given, &RPC_OPTIONS, &[]).unwrap();
                node(&args, Network::Regtest)
            };
            let Ok(chain) = connect() else {
                panic!("the first login")
            };
            MixNode {
                chain,
                connect,
                poll: Duration::from_millis(20),
                limit,
            }
        }
    }

    impl Drop for RestartingNode {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Answer one request, a coin being `depth` deep, or gone: whether it asked for a coin, or `None` when its
    /// login was refused.
    fn answer(stream: std::net::TcpStream, cookie: &str, depth: Option<u32>) -> Option<bool> {
        use std::io::{BufRead, BufReader, Read, Write};
        use vortex_ng_core::bitcoin::base64::Engine;
        use vortex_ng_core::bitcoin::base64::engine::general_purpose::STANDARD;
        let login = format!("authorization: basic {}", STANDARD.encode(cookie));
        let (mut length, mut let_in) = (0, false);
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        loop {
            let mut line = String::new();
            // A client that went away without a request has asked for nothing.
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return Some(false);
            }
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                length = n.parse().unwrap();
            }
            let_in |= line.eq_ignore_ascii_case(&login);
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let mut stream = stream;
        if !let_in {
            let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
            return None;
        }
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let coin = request["method"] == "gettxout";
        let result = if coin {
            depth.map_or(serde_json::Value::Null, |depth| {
                serde_json::json!({"confirmations": depth, "value": 0.001, "coinbase": false,
                    "scriptPubKey": {"hex": "0014751e76e8199196d454941c45d1b3a323f1433bd6"}})
            })
        } else if request["method"] == "getblockhash" {
            serde_json::json!(genesis_block(Network::Regtest).block_hash())
        } else {
            serde_json::json!({"chain": "regtest", "blocks": 200})
        };
        let text =
            serde_json::json!({"result": result, "error": null, "id": request["id"]}).to_string();
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}",
                text.len()
            )
            .as_bytes(),
        );
        Some(coin)
    }

    #[test]
    fn a_waiting_mix_rides_out_its_nodes_restart() {
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        // Each failed call opens two connections (the client tries a second one): a few polls find nobody.
        let node = RestartingNode::start(8, false);
        let mut waiting = node.mix_node(Duration::from_secs(20));
        if let Err(Failure::Failed(why) | Failure::Usage(why)) = waiting.wait_deep(&[coin], false) {
            panic!("the mix stopped: {why}");
        }
        // The node took only its new cookie, so the mix logged in again.
        assert!(matches!(waiting.chain.tip_height(), Ok(200)));
        let refused = node.refused.load(Ordering::SeqCst);
        assert!(refused <= 1, "{refused} tries with the old cookie");
    }

    #[test]
    fn a_mix_syncs_its_wallet_through_its_nodes_restart() {
        // The BIP84 test mnemonic (a public test vector, not anyone's wallet).
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = vortex_ng_wallet::Seed::from_mnemonic(words, "", Network::Regtest).unwrap();
        let wallet = || PitWallet::new(&seed, Pit::Sw0).unwrap();
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        let node = RestartingNode::start(8, false);
        let mut waiting = node.mix_node(Duration::from_secs(20));
        // The node goes away once it has answered this. The wallet is newer than its tip, so no block is read.
        assert!(waiting.chain.utxo(&coin).is_ok());
        assert!(waiting.chain.tip_height().is_err());
        if let Err(Failure::Failed(why) | Failure::Usage(why)) = waiting.sync(&mut wallet(), 201) {
            panic!("the mix stopped: {why}");
        }
        assert!(matches!(waiting.chain.tip_height(), Ok(200)));
        // A node that answers and has no block to give is not away: the mix stops, and does not wait a day.
        let Err(Failure::Failed(why)) = waiting.sync(&mut wallet(), 1) else {
            panic!("a block came from nowhere")
        };
        assert!(why.contains("block source"), "{why}");
    }

    #[test]
    fn only_a_node_that_is_there_and_fails_stops_a_mixs_sync() {
        use std::cell::Cell;
        // The BIP84 test mnemonic (a public test vector, not anyone's wallet).
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = vortex_ng_wallet::Seed::from_mnemonic(words, "", Network::Regtest).unwrap();
        // Logged in to, and gone again before it is asked for anything.
        let gone = || {
            // Nothing listens on port 1.
            let auth = Auth::UserPass("user".into(), "password".into());
            CoreRpc::new("http://127.0.0.1:1", &auth, Duration::from_secs(5)).unwrap()
        };
        let node = RestartingNode::start(0, false);
        let real = node.mix_node(Duration::from_secs(20)).connect;
        let logins = Cell::new(0);
        let mix = |outages: bool| {
            logins.set(0);
            let mut waiting = MixNode {
                chain: gone(),
                connect: || {
                    logins.set(logins.get() + 1);
                    match logins.get() {
                        n if outages && n % 2 == 1 => Err(failed("away")),
                        n if outages && n > 2 * MIX_SYNCS + 2 => real(),
                        _ => Ok(gone()),
                    }
                },
                poll: Duration::from_millis(5),
                limit: Duration::from_secs(20),
            };
            let synced = waiting.sync(&mut PitWallet::new(&seed, Pit::Sw0).unwrap(), 201);
            (synced, logins.get())
        };
        // More outages than failures allowed, each waited for: the sync still gets there.
        assert!(matches!(mix(true), (Ok(_), n) if n == 2 * MIX_SYNCS + 4));
        // With the node there each time it is looked for, it stops.
        assert!(matches!(mix(false), (Err(Failure::Failed(_)), MIX_SYNCS)));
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
    fn a_mix_stops_when_its_coin_was_spent_elsewhere() {
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        // Seen with a confirmation, then gone: it was spent, and no wait brings it back.
        let node = RestartingNode::start(0, true);
        let mut waiting = node.mix_node(Duration::from_secs(20));
        let Err(Failure::Failed(why)) = waiting.wait_deep(&[coin], false) else {
            panic!("the coin is gone")
        };
        assert!(why.contains("spent by something else"), "{why}");
        // A round that only wants to know which of its coins are left goes on without it.
        assert!(matches!(waiting.wait_deep(&[coin], true), Ok(())));
        // One that never confirmed may only be missing from a mempool being read back: waited for, to the limit.
        waiting.limit = Duration::from_millis(100);
        let Err(Failure::Failed(why)) = waiting.wait_deep(&[coin], false) else {
            panic!("the coin never came")
        };
        assert!(why.contains("not on the node"), "{why}");
    }

    #[test]
    fn a_mix_does_not_wait_for_ever_for_its_node() {
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        let node = RestartingNode::start(usize::MAX, false);
        let mut waiting = node.mix_node(Duration::from_millis(300));
        let Err(Failure::Failed(why)) = waiting.wait_deep(&[coin], false) else {
            panic!("the node never came back")
        };
        assert!(why.contains("the mix stops here"), "{why}");
    }

    #[test]
    fn a_coinjoins_coins_stay_held_past_its_deadline() {
        let (now, now_unix) = (Instant::now(), 1_800_000_000);
        for wait in [1, 15, 600] {
            let (deadline, held_until) = round_window(wait, false, now_unix, now);
            // A round whose steps and gathering keep to their time still has a minute to look at the bonds before
            // it is too late to fill its makers.
            let filled = now + BEFORE_ROUND + Duration::from_secs(wait.into());
            assert!(deadline - LEFT_TO_FILL >= filled + Duration::from_secs(60));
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
