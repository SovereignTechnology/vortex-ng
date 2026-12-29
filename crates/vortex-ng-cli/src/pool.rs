//! `vortex-ng pools`, `vortex-ng pool join` and `vortex-ng pool create`: joinstr pools (ADR 0006), from this
//! wallet, beside a `vortex-ng maker` on the same wallet if one runs (issue #51).
//!
//! A pool spends one coin of the wallet worth its denomination plus 500 to 5000 sats, and pays one output of
//! the denomination less a share of the mining fee to the next mixdepth. The coin is held in
//! `<wallet>.claims` until twenty minutes after the pool closes, so a maker or a `coinjoin` on the same wallet never
//! puts it into a round of theirs, and the output address is taken there, so no other round pays it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use vortex_ng_chain::{ChainError, ChainLookup, CoreRpc, Utxo};
use vortex_ng_core::bitcoin::hex::DisplayHex;
use vortex_ng_core::bitcoin::secp256k1::SecretKey;
use vortex_ng_core::bitcoin::{Amount, Network, OutPoint, Transaction, Txid};
use vortex_ng_core::offer::Pit;
use vortex_ng_core::tx::random_bytes;
use vortex_ng_joinstr::pool::Pool;
use vortex_ng_joinstr::rules;
use vortex_ng_joinstr::session::{Finished, MAX_PEERS, Peer, SessionError, can_be_shown};
use vortex_ng_maker::SIGNED_HOLD;
use vortex_ng_node::NodeError;
use vortex_ng_node::joinstr::{
    Hosting, LONGEST_OPEN, RoundTimes, Sought, join_pool, list_pools, pool_client, run_pool,
    same_relay, shown,
};
use vortex_ng_nostr::client::unix_now;
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_round::claims::Claims;
use vortex_ng_round::round::{ask_through_restart, runtime};
use vortex_ng_round::warn;
use vortex_ng_taker::COINBASE_MATURITY;
use vortex_ng_wallet::bdk_wallet::LocalOutput;
use vortex_ng_wallet::{MIXDEPTHS, PitWallet};

use crate::args::Args;
use crate::market::{node, node_again, relays};
use crate::tor::Way;
use crate::wallet::{failed, network_name, parse};
use crate::{Failure, secret, wallet};

/// How far back announcements are read. One that is older is not found, though its pool may still be open: joinstr sets
/// no maximum. A pool comes on the list on its last day ([`LONGEST_OPEN`]), so one that was announced longer than this
/// before that day is never on it. All the pools of the other vortex-ng peers close within a day.
const LOOKBACK: u64 = 7 * 86_400;
/// How long a joiner waits for the pool's credentials. A creator may keep the last place for somebody else for a minute
/// and a half, more than once, and answers one request after another, each through Tor.
const JOIN_WAIT: Duration = Duration::from_secs(300);
/// How long after the last output the recovery round starts if inputs are still missing, in a pool that has not closed
/// by then. The Electrum plugin gives them as long, up to the closing: its users pick their coins by hand, and a round
/// that did not wait for them would have fewer peers.
const INPUT_WAIT: Duration = Duration::from_secs(1_800);
/// Up to how long our signature waits before it goes out. Our input waits for twice to six times as long
/// ([`RoundTimes::spread`]). The others wait minutes for them.
const SPREAD: Duration = Duration::from_secs(10);
/// How long after a pool closes its round may still finish.
const AFTER_CLOSE: u64 = 600;
/// How long before the end of a coin's hold its pool round stops asking the node, in seconds. A try that is under way
/// then can take minutes, and when the round has failed, the coin is held for longer ([`after_a_failed_round`]): both
/// have to be over before another command can take it.
const LAST_ANSWER: u64 = 420;
/// Seconds a coin is held while the user reads what is about to happen to it.
const WHILE_ASKING: u64 = 600;
/// How old the best block of a node that has caught up may be, in seconds. Three hours without a block are not to be
/// expected in the life of the chain.
const BEHIND: u64 = 3 * 3_600;

fn usage(why: &str) -> Failure {
    Failure::Usage(why.into())
}

/// The open pools on `relays` that are `sought`, one per pool key. All the relays are looked at at once, for `wait`.
fn gather_pools(
    relays: &[String],
    outbound: &Outbound,
    wait: Duration,
    sought: &Sought,
) -> Result<Vec<Pool>, Failure> {
    let since = unix_now().saturating_sub(LOOKBACK);
    let mut answers = runtime()?.block_on(async {
        let mut looking = JoinSet::new();
        for (n, relay) in relays.iter().cloned().enumerate() {
            let (outbound, sought) = (outbound.clone(), sought.clone());
            looking.spawn(async move {
                let pools = list_pools(&relay, &outbound, since, wait, false, &sought).await;
                (n, relay, pools)
            });
        }
        looking.join_all().await
    });
    answers.sort_by_key(|(n, ..)| *n);
    merged(answers.into_iter().map(|(_, relay, pools)| (relay, pools)))
}

/// What the relays answered, put together, the first one's word on a pool counting. One that fails is named, and the
/// others' pools are there all the same.
fn merged(
    answers: impl IntoIterator<Item = (String, Result<Vec<Pool>, NodeError>)>,
) -> Result<Vec<Pool>, Failure> {
    let mut pools: Vec<Pool> = Vec::new();
    let mut answered = false;
    for (relay, found) in answers {
        match found {
            Ok(found) => {
                answered = true;
                for pool in found {
                    if !pools.iter().any(|p| p.public_key == pool.public_key) {
                        pools.push(pool);
                    }
                }
            }
            Err(e) => warn(format_args!("no pools from {relay}: {e}")),
        }
    }
    if answered {
        Ok(pools)
    } else {
        Err(failed("none of the relays named answered"))
    }
}

/// `pool` in one line. Its id and its relay are a stranger's text.
fn describe(pool: &Pool, now: i64) -> String {
    format!(
        "pool {} (key {}): {} sat, {} peers, {} sat/vB, closes in {} min, on {}",
        shown(&pool.id),
        pool.public_key,
        pool.denom_sats(),
        pool.peers,
        pool.fee_rate,
        (pool.timeout - now).max(0) / 60,
        shown(&pool.relay)
    )
}

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// `vortex-ng pools`: the open joinstr pools on the relays named.
pub(crate) fn pools(rest: &[String]) -> Result<(), Failure> {
    let args = parse(rest, &["relays", "wait", "proxy"], &["direct"])?;
    let relays = relays(&args)?;
    if relays.is_empty() {
        return Err(usage(
            "give the relays to look on: `--relays <url[,url...]>`",
        ));
    }
    let wait = args.number("wait", 10, 1..=600).map_err(Failure::Usage)?;
    let outbound = Way::of(&args, None)?.outbound()?;
    let wait = Duration::from_secs(wait.into());
    let pools = gather_pools(&relays, &outbound, wait, &Sought::All)?;
    let now = now();
    for pool in &pools {
        println!("{}", describe(pool, now));
    }
    println!(
        "{} open pool(s) over Tor that close within a day, for {MAX_PEERS} peers at most and without an aut-ct \
         requirement",
        pools.len()
    );
    Ok(())
}

/// The node of a pool's round. That may last for hours, and a node that restarts meanwhile has a new cookie: one that
/// does not answer is logged in to again, and asked once more.
struct RoundNode<'a> {
    rpc: RefCell<CoreRpc>,
    args: &'a Args,
    network: Network,
}

impl RoundNode<'_> {
    fn ask<T>(&self, ask: impl Fn(&CoreRpc) -> Result<T, ChainError>) -> Result<T, String> {
        let mut rpc = self.rpc.borrow_mut();
        let mut answer = ask(&rpc);
        let answered = matches!(
            answer,
            Ok(_) | Err(ChainError::Rpc { .. } | ChainError::Parse(_))
        );
        if !answered && let Some(again) = node_again(self.args, self.network) {
            *rpc = again;
            answer = ask(&rpc);
        }
        answer.map_err(|e| e.to_string())
    }

    /// Ask one question, as [`ask_through_restart`] does. A node that does not answer is waited for until `until`, and
    /// no question begins after that.
    fn ask_until<T>(
        &mut self,
        until: u64,
        ask: impl Fn(&CoreRpc) -> Result<T, ChainError>,
    ) -> Option<Result<T, ChainError>> {
        let log_in = || node_again(self.args, self.network);
        let ran_out = || unix_now() >= until;
        if ran_out() {
            return None;
        }
        ask_through_restart(self.rpc.get_mut(), self.network, log_in, ran_out, ask)
    }

    /// Whether the node has the transaction of `finished` ([`Finished::is_out`]). Each question is one of its own for
    /// [`RoundNode::ask_until`].
    fn has(&mut self, finished: &Finished, until: u64) -> Option<Result<bool, ChainError>> {
        let found =
            finished.is_out(
                |output| match self.ask_until(until, |node| node.utxo(output)) {
                    Some(answer) => answer.map(|output| output.is_some()).map_err(Some),
                    None => Err(None),
                },
            );
        match found {
            Ok(found) => Some(Ok(found)),
            Err(why) => why.map(Err),
        }
    }

    /// Broadcast the transaction of a finished round, if the node does not have it already: every peer may broadcast
    /// it. The node shows that it does by an output of it ([`Finished::is_out`]). One that does not answer is waited
    /// for until `until` ([`asked_until`]).
    fn publish(
        &mut self,
        finished: &Finished,
        our_coin: &OutPoint,
        until: u64,
    ) -> Result<(), Failure> {
        let over = || {
            failed(
                "the node could not be asked while our coin was sure to be held: this command did not broadcast the \
                 pool's transaction",
            )
        };
        let there = self.has(finished, until);
        if there.ok_or_else(over)?.map_err(failed)? {
            return Ok(());
        }
        let accepted = self.ask_until(until, |node| node.test_accept(&finished.tx));
        let why = match accepted.ok_or_else(over)?.map_err(failed)? {
            Ok(()) => match self.ask_until(until, |node| node.broadcast(&finished.tx)) {
                Some(Ok(_)) => return Ok(()),
                // It says no, and no try before that was lost.
                Some(Err(e @ ChainError::Rpc { .. })) => e.to_string(),
                // The node may have taken it and passed it on. Only an output of it shows that: that there is none
                // proves nothing.
                Some(Err(e)) => format!(
                    "{e}: the transaction {} may be out all the same",
                    finished.tx.compute_txid()
                ),
                None => return Err(over()),
            },
            Err(why) => {
                format!("the node refuses the pool's transaction ({why}): it was not broadcast")
            }
        };
        // Another peer may have been quicker, with this transaction or with the other one the round can end in.
        match self.has(finished, until) {
            Some(Ok(true)) => return Ok(()),
            Some(Ok(false)) => {}
            _ => return Err(failed(why)),
        }
        match self.ask_until(until, |node| node.utxo(our_coin)) {
            Some(Ok(None)) => Err(failed(SessionError::OurCoin)),
            _ => Err(failed(why)),
        }
    }
}

impl ChainLookup for RoundNode<'_> {
    fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
        self.ask(|node| node.utxo(outpoint))
    }
    fn tip_height(&self) -> Result<u32, String> {
        self.ask(CoreRpc::tip_height)
    }
    fn block_time(&self, height: u32) -> Result<u32, String> {
        self.ask(|node| node.block_time(height))
    }
}

/// What both `pool join` and `pool create` start from: the wallet, its node, and a coin to put in.
struct Setup<'a> {
    network: Network,
    wallet: PitWallet,
    node: RoundNode<'a>,
    claims: Claims,
    mixdepth: u32,
    /// How the pool's relay is reached.
    outbound: Outbound,
}

/// Refuse a node on `network` whose best block is too old at `now` (unix time): it has not caught up with the network
/// and does not have the newer coins of the other peers. The round would leave those out, and the recovery round
/// completes only when all of its peers leave out the same ones. On regtest blocks come when somebody makes one.
fn caught_up(node: &impl ChainLookup, network: Network, now: u64) -> Result<(), Failure> {
    if network == Network::Regtest {
        return Ok(());
    }
    let best = node.tip_height().and_then(|tip| node.block_time(tip));
    let age = now.saturating_sub(best.map_err(failed)?.into());
    if age <= BEHIND {
        return Ok(());
    }
    Err(failed(format!(
        "the node's best block is {} hours old: it has to catch up with the network before a pool round",
        age / 3_600
    )))
}

fn setup(args: &Args) -> Result<Setup<'_>, Failure> {
    let (pit, _) = wallet::pit(args)?;
    // Nearly all the coins in a pool are of that kind. One of another kind would most likely be the only one in the
    // transaction, and so would the output of that kind: everybody could see for ever that they belong together.
    if pit != Pit::Sw0 {
        return Err(failed(
            "joinstr pools are made of P2WPKH coins, and one of another kind would give away which output is yours: \
             use the sw0 pit",
        ));
    }
    let mixdepth = args
        .number("mixdepth", 0, 0..=MIXDEPTHS - 1)
        .map_err(Failure::Usage)?;
    if args.get("rpc-url").is_none() {
        return Err(usage("`--rpc-url` is required: a pool round needs a node"));
    }
    let wallet_path = Path::new(args.required("wallet").map_err(Failure::Usage)?);
    let file = wallet::open(args)?;
    let network = file.network();
    // The way out is settled (and Tor found) before the node is asked anything.
    let outbound = Way::of(args, Some(network))?.outbound()?;
    let chain = node(args, network)?;
    caught_up(&chain, network, unix_now())?;
    let mut pit_wallet = PitWallet::new(&file.seed().map_err(failed)?, pit).map_err(failed)?;
    // Past every address a command on this wallet handed out, so that the sync watches them too.
    let claims = Claims::open(wallet_path).map_err(failed)?;
    claims.apply(&mut pit_wallet).map_err(failed)?;
    pit_wallet.sync(&chain, file.birthday()).map_err(failed)?;
    Ok(Setup {
        network,
        wallet: pit_wallet,
        node: RoundNode {
            rpc: RefCell::new(chain),
            args,
            network,
        },
        claims,
        mixdepth,
        outbound,
    })
}

/// What speaks against putting `coin` into a pool, if anything does. `from` is the transaction it comes from.
fn objection(
    coin: &OutPoint,
    from: Option<&Transaction>,
    node: &impl ChainLookup,
) -> Result<Option<&'static str>, String> {
    if from.is_some_and(|tx| !can_be_shown(tx)) {
        return Ok(Some(
            "the transaction it comes from is too large to be shown to the others in a message",
        ));
    }
    // The wallet learns of this only from a block.
    let Some(utxo) = node.utxo(coin)? else {
        return Ok(Some("another transaction has spent it already"));
    };
    // No block takes the round's transaction before that.
    let young = utxo.coinbase && utxo.confirmations < COINBASE_MATURITY;
    Ok(young.then_some("it is a mining reward that is not 100 blocks deep yet"))
}

/// The smallest of `coins` that fits into a pool and that there is no `objection` to. If there is none, it says how many
/// that fit did not count, and why, in sentences to go after another one.
fn smallest(
    coins: impl IntoIterator<Item = LocalOutput>,
    low: i64,
    high: i64,
    objection: impl Fn(&LocalOutput) -> Result<Option<&'static str>, String>,
) -> Result<Result<LocalOutput, String>, String> {
    let value = |u: &LocalOutput| i64::try_from(u.txout.value.to_sat()).unwrap_or(i64::MAX);
    let mut fitting: Vec<_> = coins
        .into_iter()
        .filter(|u| u.chain_position.is_confirmed() && (low..=high).contains(&value(u)))
        .collect();
    fitting.sort_by_key(|u| u.txout.value);
    let mut objections = BTreeMap::new();
    for coin in fitting {
        match objection(&coin)? {
            Some(why) => *objections.entry(why).or_insert(0) += 1,
            None => return Ok(Ok(coin)),
        }
    }
    let told = objections
        .iter()
        .map(|(why, times)| format!(" {times} of that size did not count: {why}."));
    Ok(Err(told.collect()))
}

/// The smallest coin of `mixdepth` that fits `denomination` (sats), and that nobody else holds, with the key a
/// registration signs it with.
fn coin_for(
    setup: &Setup,
    denomination: i64,
) -> Result<(OutPoint, vortex_ng_core::bitcoin::TxOut, SecretKey), Failure> {
    let held = setup.claims.held_by_others().map_err(failed)?;
    let coins = setup.wallet.utxos(setup.mixdepth).map_err(failed)?;
    let low = denomination.saturating_add(rules::INPUT_SLACK_MIN);
    let high = denomination.saturating_add(rules::INPUT_SLACK_MAX);
    let free = coins.into_iter().filter(|u| !held.contains(&u.outpoint));
    let chosen = smallest(free, low, high, |coin| {
        let from = setup.wallet.created_by(setup.mixdepth, &coin.outpoint);
        let from = from.map_err(|e| e.to_string())?;
        objection(&coin.outpoint, from.as_ref(), &setup.node)
    });
    let utxo = chosen.map_err(failed)?.map_err(|others| {
        failed(format!(
            "no confirmed coin of {low} to {high} sat in mixdepth {} that another command does not hold.{others} \
             `vortex-ng coinjoin --amount {} --mixdepth <m>` leaves one in mixdepth m + 1",
            setup.mixdepth,
            denomination.saturating_add((rules::INPUT_SLACK_MIN + rules::INPUT_SLACK_MAX) / 2)
        ))
    })?;
    let keys = setup
        .wallet
        .utxo_keys(setup.mixdepth, &utxo)
        .map_err(failed)?;
    Ok((utxo.outpoint, utxo.txout, *keys.auth()))
}

/// Hold `coin` for this process until `until`, unless another command has it.
fn hold(claims: &Claims, coin: OutPoint, until: u64) -> Result<(), Failure> {
    if claims.hold_until(&[coin], until).map_err(failed)? {
        return Ok(());
    }
    Err(failed(
        "another command on this wallet has just taken that coin",
    ))
}

/// Until when a coin that goes into `pool` is held: [`SIGNED_HOLD`] past the end of its round.
fn held_for(pool: &Pool) -> u64 {
    u64::try_from(pool.timeout)
        .unwrap_or(0)
        .saturating_add(AFTER_CLOSE + SIGNED_HOLD)
}

/// Until when the node is asked about a round of `pool`: [`LAST_ANSWER`] before the coin's hold ends, and after the
/// round's end all the same.
fn asked_until(pool: &Pool) -> u64 {
    held_for(pool).saturating_sub(LAST_ANSWER)
}

/// Refuse to go on when `pool` has closed, because nobody can join it any more (R1.6), or when our `coin` is gone. The
/// question may have stood for hours, and the pool's answer has taken its time.
fn still_stands(pool: &Pool, coin: &OutPoint, node: &impl ChainLookup) -> Result<(), Failure> {
    if !pool.open_at(now()) {
        return Err(failed("the pool has closed meanwhile"));
    }
    if node.utxo(coin).map_err(failed)?.is_none() {
        return Err(failed("something else has spent that coin meanwhile"));
    }
    Ok(())
}

/// Let go of `coin` when `step` failed.
fn or_let_go<T>(claims: &Claims, coin: OutPoint, step: Result<T, Failure>) -> Result<T, Failure> {
    if step.is_err()
        && let Err(why) = claims.release(&[coin])
    {
        eprintln!(
            "vortex-ng: the coin's hold could not be ended ({why}): if it stands, the other commands on this wallet \
             leave the coin alone until {} minutes after the pool closes at the latest.",
            (AFTER_CLOSE + SIGNED_HOLD) / 60
        );
    }
    step
}

/// Show what is about to happen to `coin`, ask, and hold it for as long as a peer may use the signed input that is
/// to go out: from here on nothing has to run for that, so it stands when this command is stopped or killed too.
/// While the question stands the hold is a short one, since a command ended there has sent nothing. Then the coin is
/// looked at once more: another command may have had it meanwhile, and spent it.
fn hold_and_confirm(
    setup: &Setup,
    args: &Args,
    pool: &Pool,
    coin: OutPoint,
    value: u64,
    role: &str,
) -> Result<(), Failure> {
    hold(&setup.claims, coin, unix_now().saturating_add(WHILE_ASKING))?;
    let next = (setup.mixdepth + 1) % MIXDEPTHS;
    println!("{role} {}", describe(pool, now()));
    println!(
        "Puts in {coin} ({value} sat) from mixdepth {}; pays {} sat to mixdepth {next} of this wallet, if the \
         pool fills. Relays see when somebody writes to the pool's key; every peer holds that key and can read \
         every pool message; a pool without aut-ct has no defence against one party taking many places. If inputs \
         stay missing, the peers who are left can finish without the others: when that is only you and one more, they \
         know which output is yours. So does whoever runs the relay when nobody else in the pool uses vortex-ng, since \
         it can tell the messages of one program from those of another, or when it joins the pool itself and keeps the \
         others' inputs from you.",
        setup.mixdepth,
        rules::output_amount(pool.denomination, pool.fee_rate, pool.peers)
    );
    if setup.outbound.is_direct() {
        println!(
            "Without Tor all of it comes from this machine's address: whoever runs the relay only has to join the \
             pool to know which output is yours."
        );
    }
    println!(
        "If you go on, no other command on this wallet takes the coin until {} minutes after the pool closes, also \
         when this one is stopped. It is free at once only when this one fails before the coin's signature is out.",
        (AFTER_CLOSE + SIGNED_HOLD) / 60
    );
    if !args.flag("yes") && !secret::confirm("Proceed?").map_err(failed)? {
        return Err(failed("not confirmed: nothing was sent"));
    }
    hold(&setup.claims, coin, held_for(pool))?;
    still_stands(pool, &coin, &setup.node)
}

/// Let go of a failed round's coin at once, or, when our signed input may be out (`registered`), hold it for as long
/// as `pool` asks for ([`held_for`]), and for [`SIGNED_HOLD`] from now at least: the other peers can still finish the
/// round with it, and another transaction with the coin would be a second signed spend of it. Returns what to say about
/// it.
fn after_a_failed_round(
    claims: &Claims,
    coin: OutPoint,
    pool: &Pool,
    registered: bool,
) -> Result<Option<String>, String> {
    if !registered {
        return claims.release(&[coin]).map(|()| None);
    }
    let least = |now: u64| held_for(pool).max(now.saturating_add(SIGNED_HOLD));
    let Some(until) = claims.hold_to(&[coin], least)? else {
        return Err("another command on this wallet has taken the coin already".into());
    };
    Ok(Some(format!(
        "vortex-ng: our signed input may be with the other peers, and one of them may finish the round, or has done \
         so: no command on this wallet takes the coin for the next {} minutes.",
        until.saturating_sub(unix_now()).div_ceil(60)
    )))
}

/// Our peer in `pool`: `coin` in, shown with the transaction it comes from, a fresh address of the next mixdepth out.
fn our_peer(
    setup: &mut Setup,
    pool: &Pool,
    coin: (OutPoint, vortex_ng_core::bitcoin::TxOut, SecretKey),
) -> Result<Peer, Failure> {
    let (outpoint, txout, key) = coin;
    let next = (setup.mixdepth + 1) % MIXDEPTHS;
    let address = setup
        .claims
        .fresh_address(&mut setup.wallet, next, false)
        .map_err(failed)?;
    let previous = setup.wallet.created_by(setup.mixdepth, &outpoint);
    let peer =
        Peer::new(pool.clone(), setup.network, address, outpoint, txout, key).map_err(failed)?;
    Ok(peer.showing(previous.map_err(failed)?))
}

/// Run our peer in `pool` to the end, check and broadcast the transaction. The coin's hold stays until it runs
/// out when the transaction went out (by then the node shows the coin spent); for one that did not, see
/// [`after_a_failed_round`].
fn run_and_broadcast(
    mut setup: Setup,
    pool: &Pool,
    pool_key: SecretKey,
    hosting: bool,
    coin: (OutPoint, vortex_ng_core::bitcoin::TxOut, SecretKey),
) -> Result<(), Failure> {
    let outpoint = coin.0;
    let ours = our_peer(&mut setup, pool, coin);
    let mut peer = or_let_go(&setup.claims, outpoint, ours)?;
    match round(&mut setup, pool, pool_key, hosting, &mut peer) {
        Ok((txid, outputs, paid)) => {
            println!(
                "Broadcast {txid}: {outputs} peers, {} sat each",
                paid.to_sat()
            );
            Ok(())
        }
        Err(e) => {
            match after_a_failed_round(&setup.claims, outpoint, pool, peer.has_registered()) {
                Ok(None) => {}
                Ok(Some(held)) => eprintln!("{held}"),
                Err(why) => eprintln!("vortex-ng: the coin's hold could not be changed: {why}"),
            }
            Err(e)
        }
    }
}

/// `peer`'s round in `pool`, from its registration to the broadcast: the txid, the number of outputs, and what each
/// pays.
fn round(
    setup: &mut Setup,
    pool: &Pool,
    pool_key: SecretKey,
    hosting: bool,
    peer: &mut Peer,
) -> Result<(Txid, usize, Amount), Failure> {
    let next = (setup.mixdepth + 1) % MIXDEPTHS;
    let closes = u64::try_from(pool.timeout).unwrap_or(0);
    let ends = closes + AFTER_CLOSE;
    let at = |time: u64| Instant::now() + Duration::from_secs(time.saturating_sub(unix_now()));
    let times = RoundTimes {
        input_wait: INPUT_WAIT,
        closes: at(closes),
        spread: SPREAD,
        until: at(ends),
        ends,
    };
    let finished = runtime()?.block_on(async {
        let mut client = pool_client(&pool_key, &pool.relay, &setup.outbound)
            .await
            .map_err(failed)?;
        if hosting {
            client
                .announce(&pool.announcement())
                .await
                .map_err(failed)?;
            println!("pool {} announced on {}", pool.id, pool.relay);
        }
        let host = hosting.then_some(Hosting {
            pool,
            key: &pool_key,
            autct: None,
        });
        let fresh = || setup.claims.fresh_address(&mut setup.wallet, next, false);
        let round = run_pool(peer, &mut client, host, &setup.node, fresh, times)
            .await
            .map_err(failed);
        client.shutdown().await;
        round
    })?;
    let coin = peer.our_coin().0;
    setup.node.publish(&finished, &coin, asked_until(pool))?;
    let Finished { tx, ours, .. } = finished;
    let paid = tx.output.first().map_or(Amount::ZERO, |o| o.value);
    Ok((ours.txid, tx.output.len(), paid))
}

const WALLET_OPTIONS: [&str; 10] = [
    "wallet",
    "password-file",
    "pit",
    "mixdepth",
    "relays",
    "proxy",
    "rpc-url",
    "rpc-cookie-file",
    "rpc-user",
    "rpc-password-file",
];

/// The one of `pools` that is `sought`, which the user calls `wanted`.
fn chosen(pools: &[Pool], wanted: &str, sought: &Sought) -> Result<Pool, Failure> {
    let matching: Vec<&Pool> = pools.iter().filter(|pool| sought.is(pool)).collect();
    match matching.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(failed(format!(
            "no open pool {wanted} on those relays, or none that this command joins: it has to close within a day, \
             be reached over Tor, take {MAX_PEERS} peers at most and ask for no aut-ct proof{}",
            match sought {
                Sought::Id(_) => {
                    ". A relay with many pools may leave some of them out: with its key in place of its id, it is \
                     found all the same"
                }
                Sought::Key(_) | Sought::All => "",
            }
        ))),
        several => {
            let keys: Vec<&str> = several.iter().map(|p| p.public_key.as_str()).collect();
            Err(failed(format!(
                "several pools are called {wanted}: name one by its key ({})",
                keys.join(", ")
            )))
        }
    }
}

/// The way to `pool`'s relay. One that is not among `relays`, the ones we named, is a stranger's choice.
fn way_to(pool: &Pool, relays: &[String], outbound: &Outbound) -> Outbound {
    if relays.iter().any(|relay| same_relay(relay, &pool.relay)) {
        outbound.clone()
    } else {
        outbound.for_strangers()
    }
}

/// `vortex-ng pool join`: join an open pool with a coin of this wallet.
pub(crate) fn join(rest: &[String]) -> Result<(), Failure> {
    let mut valued = WALLET_OPTIONS.to_vec();
    valued.extend(["pool", "wait"]);
    let args = parse(rest, &valued, &["yes", "direct"])?;
    let wanted = args.required("pool").map_err(Failure::Usage)?.to_string();
    let relays = relays(&args)?;
    if relays.is_empty() {
        return Err(usage(
            "give the relays the pool is on: `--relays <url[,url...]>`",
        ));
    }
    let wait = args.number("wait", 10, 1..=600).map_err(Failure::Usage)?;
    let mut setup = setup(&args)?;
    let wait = Duration::from_secs(wait.into());
    let sought = Sought::named(&wanted);
    let pools = gather_pools(&relays, &setup.outbound, wait, &sought)?;
    let pool = chosen(&pools, &wanted, &sought)?;
    setup.outbound = way_to(&pool, &relays, &setup.outbound);
    let coin = coin_for(&setup, pool.denom_sats())?;
    let admitted = || {
        let value = coin.1.value.to_sat();
        hold_and_confirm(&setup, &args, &pool, coin.0, value, "Joining")?;
        println!(
            "asking the pool's creator for a place, for {} minutes at the most",
            JOIN_WAIT.as_secs() / 60
        );
        let pool_key = runtime()?
            .block_on(join_pool(&pool, &setup.outbound, JOIN_WAIT, None))
            .map_err(failed)?;
        still_stands(&pool, &coin.0, &setup.node)?;
        Ok(pool_key)
    };
    let pool_key = or_let_go(&setup.claims, coin.0, admitted())?;
    println!("admitted to pool {}", shown(&pool.id));
    run_and_broadcast(setup, &pool, pool_key, false, coin)
}

/// `vortex-ng pool create`: announce a pool and take part in it with a coin of this wallet.
pub(crate) fn create(rest: &[String]) -> Result<(), Failure> {
    let mut valued = WALLET_OPTIONS.to_vec();
    valued.extend(["denomination", "peers", "fee-rate", "expires"]);
    let args = parse(rest, &valued, &["yes", "direct"])?;
    let relays = relays(&args)?;
    let Some(relay) = relays.first().cloned() else {
        return Err(usage("give the relay to announce on: `--relays <url>`"));
    };
    let Some(denomination) = args.sats("denomination").map_err(Failure::Usage)? else {
        return Err(usage("`--denomination <sats>` is required"));
    };
    let denomination_btc = denomination as f64 / 100_000_000.0;
    if denomination == 0
        || rules::denom_sats(denomination_btc) != i64::try_from(denomination).unwrap_or(-1)
    {
        return Err(usage("`--denomination` is a positive amount in satoshis"));
    }
    let peers = args.number("peers", 0, 2..=100).map_err(Failure::Usage)?;
    if peers == 0 {
        return Err(usage(
            "`--peers <n>` is required: how many peers the pool takes, ourselves included",
        ));
    }
    let fee_rate = args
        .number("fee-rate", 1, 1..=1_000)
        .map_err(Failure::Usage)?;
    let expires = args
        .number("expires", 3_600, 60..=LONGEST_OPEN)
        .map_err(Failure::Usage)?;
    let setup = setup(&args)?;
    let coin = coin_for(&setup, i64::try_from(denomination).unwrap_or(i64::MAX))?;
    let pool_key = SecretKey::from_slice(&random_bytes::<32>()).map_err(failed)?;
    let id = random_bytes::<8>().to_lower_hex_string();
    let pool = Pool::create(
        &pool_key,
        &id,
        denomination_btc,
        peers,
        now() + i64::from(expires),
        &relay,
        f64::from(fee_rate),
    )
    .map_err(failed)?;
    let value = coin.1.value.to_sat();
    let confirmed = hold_and_confirm(&setup, &args, &pool, coin.0, value, "Creating");
    or_let_go(&setup.claims, coin.0, confirmed)?;
    let network = network_name(setup.network);
    println!(
        "hosting pool {id} on {network}; waiting for {} more peers",
        peers - 1
    );
    run_and_broadcast(setup, &pool, pool_key, true, coin)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use vortex_ng_core::bitcoin::absolute::LockTime;
    use vortex_ng_core::bitcoin::base64::Engine;
    use vortex_ng_core::bitcoin::base64::engine::general_purpose::STANDARD;
    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_core::bitcoin::transaction::Version;
    use vortex_ng_core::bitcoin::{BlockHash, ScriptBuf, TxOut};
    use vortex_ng_core::tx::random_u64;
    use vortex_ng_wallet::bdk_wallet::KeychainKind;
    use vortex_ng_wallet::bdk_wallet::chain::{BlockId, ChainPosition, ConfirmationBlockTime};

    use super::*;

    fn pool(byte: u8, id: &str, relay: &str) -> Pool {
        let key = SecretKey::from_slice(&[byte; 32]).unwrap();
        Pool::create(&key, id, 0.001, 3, 2_000_000_000, relay, 2.5).unwrap()
    }

    fn why<T>(result: Result<T, Failure>) -> String {
        match result {
            Ok(_) => panic!("it did not fail"),
            Err(Failure::Usage(why) | Failure::Failed(why)) => why,
        }
    }

    #[test]
    fn a_pool_is_shown_without_what_its_creator_smuggled_in() {
        let id = format!("x\u{1b}[2J\n{}", "y".repeat(500));
        let pool = pool(7, &id, "wss://relay.example/\r\u{202e}");
        let line = describe(&pool, 1_999_999_000);
        assert!(line.chars().all(|c| c.is_ascii() && !c.is_control()));
        assert!(
            line.starts_with("pool x\\u{1b}[2J\\ny") && line.len() < 500,
            "{line}"
        );
        assert!(line.ends_with("on wss://relay.example/\\r\\u{202e}"));
    }

    #[test]
    fn a_relay_that_only_the_pool_names_is_a_strangers() {
        let named = ["wss://a.example", "ws://127.0.0.1:7777/"].map(String::from);
        for (relay, strange) in [
            ("wss://a.example/", false),
            ("ws://127.0.0.1:7777", false),
            ("wss://b.example", true),
        ] {
            let way = way_to(&pool(1, "x", relay), &named, &Outbound::Direct);
            assert_eq!(matches!(way, Outbound::DirectRouted), strange, "{relay}");
        }
    }

    #[test]
    fn a_pool_is_entered_with_a_sw0_coin_only() {
        let said = |given: &[&str]| {
            let given: Vec<String> = given.iter().map(|arg| arg.to_string()).collect();
            why(setup(&Args::parse(&given, &WALLET_OPTIONS, &[]).unwrap()))
        };
        for pit in ["tr0", "wsh0"] {
            assert!(said(&["--pit", pit]).ends_with("use the sw0 pit"), "{pit}");
        }
        // That one is meant when none is named.
        for sw0 in [&["--pit", "sw0"][..], &[]] {
            assert!(said(sw0).contains("--rpc-url"));
        }
    }

    #[test]
    fn a_pool_is_named_by_what_is_shown_of_it() {
        let chosen = |pools: &[Pool], wanted: &str| chosen(pools, wanted, &Sought::named(wanted));
        let long = "y".repeat(500);
        let pools = [
            pool(1, "plain", "wss://a"),
            pool(2, "caf\u{e9}", "wss://a"),
            pool(3, &format!("{long}1"), "wss://a"),
            pool(4, &format!("{long}2"), "wss://a"),
        ];
        let key = pools[2].public_key.clone();
        for (wanted, found) in [
            ("plain", 0),
            ("caf\u{e9}", 1),
            ("caf\\u{e9}", 1),
            (&format!("{long}2"), 3),
            (&key, 2),
        ] {
            assert_eq!(chosen(&pools, wanted).ok(), Some(pools[found].clone()));
        }
        // What is shown of two is the same: their keys tell them apart.
        let several = why(chosen(&pools, &shown(&pools[2].id)));
        assert!(several.contains(&key) && several.contains(&pools[3].public_key));
        // An id may be longer than a key and look like one.
        let long = "ab".repeat(40);
        let long_one = [pool(3, &long, "wss://relay.example")];
        assert_eq!(chosen(&long_one, &long).ok(), Some(long_one[0].clone()));
        let other = why(chosen(&pools, "other"));
        assert!(other.starts_with("no open pool other") && other.contains("with its key"));
        // Somebody announces a pool under the id of another, and one more whose id is that one's key.
        let honest = pool(1, "plain", "wss://a");
        let imitated = [
            pool(5, &honest.public_key, "wss://a"),
            pool(6, "plain", "wss://a"),
            honest.clone(),
        ];
        assert!(why(chosen(&imitated, "plain")).contains(&honest.public_key));
        for key in [honest.public_key.clone(), honest.public_key.to_uppercase()] {
            assert_eq!(chosen(&imitated, &key).ok(), Some(honest.clone()));
            // The same when that pool is not there.
            let gone = why(chosen(&imitated[..2], &key));
            assert!(gone.starts_with("no open pool") && !gone.contains("with its key"));
        }
    }

    #[test]
    fn a_relay_that_fails_does_not_hide_the_pools_of_the_others() {
        let relay = |name: &str, found| (name.to_string(), found);
        let [one, two, three] = [1, 2, 3].map(|n| pool(n, "p", "wss://b"));
        // Another relay's word on a pool that is known already.
        let changed = pool(2, "other terms", "wss://c");
        let found = merged([
            relay("wss://a", Err(NodeError::Timeout)),
            relay("wss://b", Ok(vec![one.clone(), two.clone()])),
            relay("wss://c", Ok(vec![changed, three.clone()])),
        ]);
        assert_eq!(found.ok(), Some(vec![one, two, three]));
        // None at all is an answer; no answer is none.
        let none = merged([relay("wss://a", Ok(Vec::new()))]);
        assert_eq!(none.ok(), Some(Vec::new()));
        let failed = merged(["wss://a", "wss://b"].map(|a| relay(a, Err(NodeError::Timeout))));
        assert!(why(failed).contains("none of the relays"));
    }

    /// A chain of blocks made at these times.
    struct Blocks(Vec<u64>);

    impl ChainLookup for Blocks {
        fn utxo(&self, _: &OutPoint) -> Result<Option<Utxo>, String> {
            Ok(None)
        }
        fn tip_height(&self) -> Result<u32, String> {
            let tip = self.0.len().checked_sub(1).ok_or("no answer")?;
            Ok(u32::try_from(tip).unwrap())
        }
        fn block_time(&self, height: u32) -> Result<u32, String> {
            let time = self.0.get(height as usize).ok_or("no such block")?;
            Ok(u32::try_from(*time).unwrap())
        }
    }

    #[test]
    fn a_node_that_is_behind_is_refused() {
        let now = 1_800_000_000;
        let old = now - BEHIND - 1;
        for (made, taken) in [
            ([old, now], true),
            ([old, now - BEHIND], true),
            ([now, old], false),
            // Miners may date a block up to two hours ahead.
            ([old, now + 7_200], true),
        ] {
            let node = Blocks(made.to_vec());
            let on = |network| caught_up(&node, network, now).is_ok();
            assert_eq!(on(Network::Signet), taken, "{made:?}");
            assert!(on(Network::Regtest));
        }
        assert!(caught_up(&Blocks(Vec::new()), Network::Signet, now).is_err());
    }

    /// A node that has a mining reward with so many confirmations.
    struct Reward(u32);

    impl ChainLookup for Reward {
        fn utxo(&self, _: &OutPoint) -> Result<Option<Utxo>, String> {
            Ok(Some(Utxo {
                value: Amount::from_sat(1),
                script_pubkey: ScriptBuf::new(),
                confirmations: self.0,
                coinbase: true,
            }))
        }
        fn tip_height(&self) -> Result<u32, String> {
            Err("not asked for".into())
        }
        fn block_time(&self, _: u32) -> Result<u32, String> {
            Err("not asked for".into())
        }
    }

    #[test]
    fn a_young_mining_reward_does_not_go_into_a_pool() {
        let coin = OutPoint::new(Txid::all_zeros(), 0);
        let old_enough = |deep| objection(&coin, None, &Reward(deep)).unwrap().is_none();
        assert!(!old_enough(99));
        assert!(old_enough(100));
    }

    /// A node that has these coins and no others.
    struct Has(Vec<OutPoint>);

    impl ChainLookup for Has {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
            Ok(self.0.contains(outpoint).then(|| Utxo {
                value: Amount::from_sat(1),
                script_pubkey: ScriptBuf::new(),
                confirmations: 1,
                coinbase: false,
            }))
        }
        fn tip_height(&self) -> Result<u32, String> {
            Err("not asked for".into())
        }
        fn block_time(&self, _: u32) -> Result<u32, String> {
            Err("not asked for".into())
        }
    }

    /// Coin number `byte` of the wallet, worth `value` sats.
    fn wallet_coin(byte: u8, value: u64, confirmed: bool) -> LocalOutput {
        let anchor = ConfirmationBlockTime {
            block_id: BlockId {
                height: 1,
                hash: BlockHash::all_zeros(),
            },
            confirmation_time: 1,
        };
        LocalOutput {
            outpoint: OutPoint::new(Txid::from_byte_array([byte; 32]), 0),
            txout: TxOut {
                value: Amount::from_sat(value),
                script_pubkey: ScriptBuf::new(),
            },
            keychain: KeychainKind::External,
            is_spent: false,
            derivation_index: byte.into(),
            chain_position: if confirmed {
                ChainPosition::Confirmed {
                    anchor,
                    transitively: None,
                }
            } else {
                ChainPosition::Unconfirmed {
                    first_seen: None,
                    last_seen: None,
                }
            },
        }
    }

    #[test]
    fn the_smallest_coin_that_fits_and_is_still_there_goes_into_a_pool() {
        let coins = [
            wallet_coin(1, 100_499, true),
            wallet_coin(2, 105_000, true),
            wallet_coin(3, 100_500, true),
            wallet_coin(4, 100_501, false),
            wallet_coin(5, 100_600, true),
            wallet_coin(6, 105_001, true),
        ];
        let chosen = |spent: &[usize]| {
            let left = coins.iter().enumerate().filter(|(n, _)| !spent.contains(n));
            let node = Has(left.map(|(_, coin)| coin.outpoint).collect());
            let against = |coin: &LocalOutput| objection(&coin.outpoint, None, &node);
            let coin = smallest(coins.clone(), 100_500, 105_000, against).unwrap();
            coin.map(|coin| coin.derivation_index)
        };
        assert_eq!(chosen(&[]), Ok(3));
        assert_eq!(chosen(&[2]), Ok(5));
        assert_eq!(chosen(&[2, 4]), Ok(2));
        let why = " 3 of that size did not count: another transaction has spent it already.";
        assert_eq!(chosen(&[1, 2, 4]), Err(why.to_string()));
        // A node that does not answer settles nothing.
        let against = |coin: &LocalOutput| objection(&coin.outpoint, None, &Unreachable);
        assert!(smallest(coins, 100_500, 105_000, against).is_err());
        assert_eq!(smallest([], 0, 1, against), Ok(Err(String::new())));
    }

    #[test]
    fn a_coin_from_a_transaction_too_large_to_be_shown_does_not_go_into_a_pool() {
        let coin = wallet_coin(1, 100_500, true).outpoint;
        let from = |outputs: usize| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut::NULL; outputs],
        };
        for (outputs, fits) in [(1, true), (10_000, false)] {
            let why = objection(&coin, Some(&from(outputs)), &Has(vec![coin])).unwrap();
            assert_eq!(why.is_none(), fits, "{why:?}");
        }
    }

    /// A node that does not answer.
    struct Unreachable;

    impl ChainLookup for Unreachable {
        fn utxo(&self, _: &OutPoint) -> Result<Option<Utxo>, String> {
            Err("no answer".into())
        }
        fn tip_height(&self) -> Result<u32, String> {
            Err("no answer".into())
        }
        fn block_time(&self, _: u32) -> Result<u32, String> {
            Err("no answer".into())
        }
    }

    #[test]
    fn a_pool_that_has_closed_and_a_coin_that_is_gone_are_not_gone_on_with() {
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let coin = OutPoint::new(Txid::all_zeros(), 0);
        let after = |closes: i64, node: Has| {
            let relay = "wss://relay.example";
            let pool = Pool::create(&key, "p", 0.001, 2, now() + closes, relay, 1.0).unwrap();
            still_stands(&pool, &coin, &node)
        };
        assert!(after(60, Has(vec![coin])).is_ok());
        assert!(why(after(0, Has(vec![coin]))).contains("closed"));
        assert!(why(after(60, Has(Vec::new()))).contains("spent"));
    }

    #[test]
    fn a_coin_is_let_go_of_only_when_a_step_failed() {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-pool-hold-{}-{:016x}",
            std::process::id(),
            random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("wallet.json");
        let (ours, other) = (
            Claims::open(&wallet).unwrap(),
            Claims::open(&wallet).unwrap(),
        );
        let coin = OutPoint::new(Txid::all_zeros(), 0);
        assert!(ours.hold_until(&[coin], unix_now() + 60).unwrap());
        assert!(or_let_go(&ours, coin, Ok(())).is_ok());
        assert!(other.held_by_others().unwrap().contains(&coin));
        let failure = or_let_go::<()>(&ours, coin, Err(failed("a step")));
        assert_eq!(why(failure), "a step");
        assert!(other.held_by_others().unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What a node answers the question number `n` (from 0) of a method, or its error.
    type Says = fn(method: &str, n: usize) -> Result<Value, i32>;

    /// In place of an error: the node hangs up without a word.
    const HANGS_UP: i32 = 0;

    /// A node on regtest that lets in only the login its cookie file holds. It leaves a connection open for the next
    /// question, as Bitcoin Core does.
    struct FakeNode {
        dir: PathBuf,
        url: String,
        /// The methods it was asked for, and "refused" for a login it did not take.
        asked: Arc<Mutex<Vec<String>>>,
        /// The connections it has left open.
        open: Arc<Mutex<Vec<TcpStream>>>,
    }

    impl FakeNode {
        fn start(says: Says) -> FakeNode {
            let dir = std::env::temp_dir().join(format!(
                "vortex-ng-pool-node-{}-{:016x}",
                std::process::id(),
                random_u64()
            ));
            std::fs::create_dir(&dir).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let asked = Arc::<Mutex<Vec<String>>>::default();
            let open = Arc::<Mutex<Vec<TcpStream>>>::default();
            let node = FakeNode {
                dir,
                url,
                asked: Arc::clone(&asked),
                open: Arc::clone(&open),
            };
            node.restart();
            let cookie = node.cookie();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let stream = stream.unwrap();
                    open.lock().unwrap().push(stream.try_clone().unwrap());
                    let (cookie, asked) = (cookie.clone(), Arc::clone(&asked));
                    std::thread::spawn(move || {
                        while FakeNode::answers(&stream, &cookie, &asked, says) {}
                        let _ = stream.shutdown(Shutdown::Both);
                    });
                }
            });
            node
        }

        /// Answer the next question on `stream`, and note in `asked` which it was. Whether there may be another one.
        fn answers(
            mut stream: &TcpStream,
            cookie: &Path,
            asked: &Mutex<Vec<String>>,
            says: Says,
        ) -> bool {
            let mut reader = BufReader::new(stream);
            let mut head = Vec::new();
            loop {
                let mut line = String::new();
                // Whoever asked is gone, or was cut off.
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return false;
                }
                let line = line.trim_end().to_ascii_lowercase();
                if line.is_empty() {
                    break;
                }
                head.push(line);
            }
            let length = (head.iter()).find_map(|line| line.strip_prefix("content-length: "));
            let mut body = vec![0; length.unwrap().parse().unwrap()];
            reader.read_exact(&mut body).unwrap();
            let cookie = std::fs::read_to_string(cookie).unwrap_or_default();
            let login = format!("authorization: basic {}", STANDARD.encode(cookie));
            let mut asked = asked.lock().unwrap();
            let (status, text) = if head.contains(&login.to_ascii_lowercase()) {
                let request: Value = serde_json::from_slice(&body).unwrap();
                let method = request["method"].as_str().unwrap().to_string();
                let n = asked.iter().filter(|m| **m == method).count();
                let said = says(&method, n);
                asked.push(method);
                let (result, error) = match said {
                    Ok(result) => (result, Value::Null),
                    Err(HANGS_UP) => return false,
                    Err(code) => (Value::Null, json!({"code": code, "message": "no"})),
                };
                let answer = json!({"result": result, "error": error, "id": request["id"]});
                ("200 OK", answer.to_string())
            } else {
                asked.push("refused".to_string());
                ("401 Unauthorized", String::new())
            };
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}", text.len());
            let answer = format!("{head}\r\n\r\n{text}");
            stream.write_all(answer.as_bytes()).is_ok()
        }

        fn cookie(&self) -> PathBuf {
            self.dir.join(".cookie")
        }

        /// From here on it takes a new password only, as Bitcoin Core does. Whoever was connected is cut off.
        fn restart(&self) {
            let login = format!("__cookie__:{:016x}", random_u64());
            std::fs::write(self.cookie(), login).unwrap();
            for stream in self.open.lock().unwrap().drain(..) {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }

        /// What a pool command is told about it.
        fn args(&self) -> Args {
            let cookie = self.cookie();
            let given = [
                "--rpc-url",
                &self.url,
                "--rpc-cookie-file",
                cookie.to_str().unwrap(),
            ];
            Args::parse(&given.map(String::from), &WALLET_OPTIONS, &[]).unwrap()
        }

        /// What it was asked since the last time. How often it had to name its network is up to the client.
        fn asked(&self) -> Vec<String> {
            let mut asked = std::mem::take(&mut *self.asked.lock().unwrap());
            asked.retain(|method| method != INFO);
            asked
        }
    }

    impl Drop for FakeNode {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn round_node(args: &Args) -> RoundNode<'_> {
        let network = Network::Regtest;
        let Ok(rpc) = node(args, network) else {
            panic!("the first login")
        };
        RoundNode {
            rpc: RefCell::new(rpc),
            args,
            network,
        }
    }

    const INFO: &str = "getblockchaininfo";
    const COIN: &str = "gettxout";
    const TEST: &str = "testmempoolaccept";
    const SEND: &str = "sendrawtransaction";

    fn regtest() -> Value {
        json!({"chain": "regtest", "blocks": 200})
    }

    /// `gettxout`'s answer about a coin that is there.
    fn there() -> Value {
        json!({"confirmations": 0, "value": 0.001, "coinbase": false, "scriptPubKey": {"hex": "00"}})
    }

    #[test]
    fn a_node_that_restarts_during_the_round_is_logged_in_to_again() {
        let fake = FakeNode::start(|method, _| {
            Ok(if method == INFO {
                regtest()
            } else {
                Value::Null
            })
        });
        let args = fake.args();
        let node = round_node(&args);
        let coin = OutPoint::new(Txid::all_zeros(), 0);
        assert_eq!(node.utxo(&coin), Ok(None));
        assert_eq!(fake.asked(), [COIN]);
        fake.restart();
        for asked in [vec!["refused", COIN], vec![COIN]] {
            assert_eq!(node.utxo(&coin), Ok(None));
            assert_eq!(fake.asked(), asked);
        }
        // One that is not back yet is not waited for here: the round goes on, and asks again.
        std::fs::remove_file(fake.cookie()).unwrap();
        assert!(node.utxo(&coin).unwrap_err().contains("unreachable"));
        fake.restart();
        assert_eq!(node.utxo(&coin), Ok(None));
        // A password typed at the start is not asked for again.
        let given = ["--rpc-url", &fake.url, "--rpc-user", "me"].map(String::from);
        let typed = Args::parse(&given, &WALLET_OPTIONS, &[]).unwrap();
        assert!(node_again(&typed, Network::Regtest).is_none());
    }

    #[test]
    fn a_coin_is_still_held_when_its_node_is_asked_for_the_last_time() {
        let pool = pool(1, "a", "ws://relay.test");
        let closes = u64::try_from(pool.timeout).unwrap();
        // The round itself may go on until then.
        assert!(asked_until(&pool) > closes + AFTER_CLOSE);
        // What can follow: a pause of two seconds, a login, and a question on the old one. Each of the two has a minute
        // to connect and one for the answer. The host's name may have to be looked up, too.
        assert!(asked_until(&pool) + 2 + 2 * 120 + 60 < held_for(&pool));
    }

    #[test]
    fn a_node_is_asked_nothing_once_the_time_for_it_is_over() {
        let there: Says = |method, _| Ok(if method == INFO { regtest() } else { there() });
        let fake = FakeNode::start(there);
        let args = fake.args();
        let mut node = round_node(&args);
        fake.asked.lock().unwrap().clear();
        let our_coin = OutPoint::new(Txid::all_zeros(), 1);
        let done = node.publish(&a_finished_round(), &our_coin, unix_now());
        assert!(why(done).contains("could not be asked"));
        // Not even for its network.
        assert!(fake.asked.lock().unwrap().is_empty());
        let done = node.publish(&a_finished_round(), &our_coin, unix_now() + 60);
        assert!(done.is_ok());
    }

    /// A finished round, the output of its transaction that pays us, and no coins.
    fn a_finished_round() -> Finished {
        Finished {
            tx: Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: Vec::new(),
                output: vec![TxOut {
                    value: Amount::from_sat(1),
                    script_pubkey: Default::default(),
                }],
            },
            ours: OutPoint::new(Txid::all_zeros(), 0),
            coins: Vec::new(),
        }
    }

    #[test]
    fn a_broadcast_whose_answer_is_lost_is_repeated_and_nothing_else() {
        let our_coin = OutPoint::new(Txid::all_zeros(), 1);
        // Two answers are lost.
        let returns: Says = |method, n| match method {
            INFO => Ok(regtest()),
            TEST => Ok(json!([{"allowed": true}])),
            SEND if n < 2 => Err(HANGS_UP),
            SEND => Ok(json!(Txid::all_zeros().to_string())),
            _ => Ok(Value::Null),
        };
        // It does not say in time. Our output is not there then, and our coin is.
        let stays_away: Says = |method, n| match method {
            INFO => Ok(regtest()),
            TEST => Ok(json!([{"allowed": true}])),
            SEND => Err(HANGS_UP),
            _ if n < 2 => Ok(Value::Null),
            _ => Ok(there()),
        };
        for (says, held, sent, told) in [
            (returns, 60, 3, None),
            // The questions before it take less than a second. After it there is a pause of two.
            (stays_away, 2, 1, Some("may be out all the same")),
        ] {
            let fake = FakeNode::start(says);
            let args = fake.args();
            let done = round_node(&args).publish(&a_finished_round(), &our_coin, unix_now() + held);
            let asked = fake.asked();
            let times = |what: &str| asked.iter().filter(|method| *method == what).count();
            assert_eq!(times(TEST), 1, "{asked:?}");
            assert_eq!(times(SEND), sent, "{asked:?}");
            match told {
                None => assert!(done.is_ok()),
                Some(told) => assert!(why(done).contains(told)),
            }
        }
    }

    #[test]
    fn a_round_whose_payment_is_spent_already_is_done_all_the_same() {
        let mut finished = a_finished_round();
        let theirs = finished.tx.output[0].clone();
        finished.tx.output.push(theirs);
        // Ours is not there, and the next one is.
        let found: Says = |method, n| match method {
            INFO => Ok(regtest()),
            _ if n == 0 => Ok(Value::Null),
            _ => Ok(there()),
        };
        // Neither is. When the second answer is lost, only that question is asked again.
        let lost: Says = |method, n| match method {
            INFO => Ok(regtest()),
            TEST => Ok(json!([{"allowed": true}])),
            SEND => Ok(json!(Txid::all_zeros().to_string())),
            _ if n == 1 => Err(HANGS_UP),
            _ if n < 3 => Ok(Value::Null),
            _ => Ok(there()),
        };
        for (says, asked) in [
            (found, vec![COIN; 2]),
            (lost, vec![COIN, COIN, COIN, TEST, SEND]),
        ] {
            let fake = FakeNode::start(says);
            let args = fake.args();
            let our_coin = OutPoint::new(Txid::all_zeros(), 1);
            let done = round_node(&args).publish(&finished, &our_coin, unix_now() + 60);
            assert!(done.is_ok());
            assert_eq!(fake.asked(), asked);
        }
    }

    #[test]
    fn a_finished_round_is_broadcast_once_and_may_be_by_another() {
        let finished = a_finished_round();
        let our_coin = OutPoint::new(Txid::all_zeros(), 1);
        let fine: Says = |method, _| {
            Ok(match method {
                INFO => regtest(),
                TEST => json!([{"allowed": true}]),
                SEND => json!(Txid::all_zeros().to_string()),
                _ => Value::Null,
            })
        };
        let by_another: Says = |method, _| Ok(if method == INFO { regtest() } else { there() });
        // The last question is about our coin.
        let refused: Says = |method, n| {
            Ok(match method {
                INFO => regtest(),
                TEST => json!([{"allowed": false, "reject-reason": "too poor"}]),
                _ if n < 2 => Value::Null,
                _ => there(),
            })
        };
        let paid_already: Says = |method, _| {
            Ok(match method {
                INFO => regtest(),
                TEST => json!([{"allowed": false, "reject-reason": "spent"}]),
                _ => Value::Null,
            })
        };
        let overtaken: Says = |method, n| {
            Ok(match method {
                INFO => regtest(),
                TEST => json!([{"allowed": false, "reject-reason": "spent"}]),
                _ if n == 0 => Value::Null,
                _ => there(),
            })
        };
        let overtaken_late: Says = |method, n| match method {
            INFO => Ok(regtest()),
            TEST => Ok(json!([{"allowed": true}])),
            SEND => Err(-25),
            _ if n == 0 => Ok(Value::Null),
            _ => Ok(there()),
        };
        for (says, asked, told) in [
            (fine, vec![COIN, TEST, SEND], None),
            (by_another, vec![COIN], None),
            (
                refused,
                vec![COIN, TEST, COIN, COIN],
                Some("(too poor): it was not broadcast"),
            ),
            (
                paid_already,
                vec![COIN, TEST, COIN, COIN],
                Some("another peer has finished the round"),
            ),
            (overtaken, vec![COIN, TEST, COIN], None),
            (overtaken_late, vec![COIN, TEST, SEND, COIN], None),
        ] {
            let fake = FakeNode::start(says);
            let args = fake.args();
            let mut node = round_node(&args);
            let done = node.publish(&finished, &our_coin, unix_now() + 60);
            assert_eq!(fake.asked(), asked);
            match told {
                None => assert!(done.is_ok()),
                Some(told) => assert!(why(done).contains(told)),
            }
        }
        // A node that restarts just then is waited for, while there is time.
        let fake = FakeNode::start(fine);
        let args = fake.args();
        for (held, asked) in [(0, Vec::new()), (60, vec!["refused", COIN, TEST, SEND])] {
            fake.restart();
            let mut node = round_node(&args);
            fake.restart();
            let done = node.publish(&finished, &our_coin, unix_now() + held);
            assert_eq!(fake.asked(), asked);
            assert_eq!(done.is_ok(), held > 0);
        }
    }

    #[test]
    fn a_coin_we_signed_for_stays_held_after_a_failed_round() {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-cli-pool-{}-{:016x}",
            std::process::id(),
            random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("wallet.json");
        let ours = Claims::open(&wallet).unwrap();
        let other = Claims::open(&wallet).unwrap();
        let coin = OutPoint {
            txid: Txid::from_byte_array([1; 32]),
            vout: 0,
        };
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let open_until =
            |closes| Pool::create(&key, "p", 0.001, 2, closes, "wss://relay.example", 1.0).unwrap();
        let closing = open_until(now() + 30);
        // Our input never went out: the coin is free at once.
        assert!(ours.hold_until(&[coin], unix_now() + 60).unwrap());
        assert_eq!(after_a_failed_round(&ours, coin, &closing, false), Ok(None));
        assert!(other.held_by_others().unwrap().is_empty());
        // It did: held, and for longer than the round's own hold.
        let until = || -> u64 {
            let file = std::fs::read_to_string(dir.join("wallet.json.claims")).unwrap();
            file.trim().rsplit(' ').next().unwrap().parse().unwrap()
        };
        assert!(ours.hold_until(&[coin], unix_now() + 60).unwrap());
        let said = |pool: &Pool| {
            let said = after_a_failed_round(&ours, coin, pool, true);
            said.unwrap().unwrap()
        };
        let text = said(&closing);
        assert!(text.contains("the next 21 minutes"), "{text}");
        assert_eq!(until(), held_for(&closing));
        assert!(other.held_by_others().unwrap().contains(&coin));
        // A pool that is open for hours yet can finish until then, without us.
        let closes = now() + 36_000;
        let open = open_until(closes);
        hold(&ours, coin, held_for(&open)).unwrap();
        let text = said(&open);
        assert!(text.contains("the next 620 minutes"), "{text}");
        let ends = u64::try_from(closes).unwrap() + AFTER_CLOSE;
        assert_eq!(until(), ends + SIGNED_HOLD);
        // The broadcast took until long after the close.
        ours.release(&[coin]).unwrap();
        let mut closed = open_until(now() + 30);
        closed.timeout = now() - 3_600;
        let text = said(&closed);
        assert!(text.contains("the next 10 minutes"), "{text}");
        assert!(until() >= unix_now() + SIGNED_HOLD - 60);
        // The same when another command has the claims file for a while just then.
        ours.release(&[coin]).unwrap();
        let file = std::fs::File::open(dir.join("wallet.json.claims")).unwrap();
        file.lock().unwrap();
        let freed = std::thread::scope(|scope| {
            let held = scope.spawn(|| after_a_failed_round(&ours, coin, &closed, true));
            std::thread::sleep(Duration::from_secs(3));
            let freed = unix_now();
            file.unlock().unwrap();
            assert!(held.join().unwrap().unwrap().is_some());
            freed
        });
        assert!(until() >= freed + SIGNED_HOLD);
        // Our own hold had run out, and another command has the coin: nothing is said to be held.
        ours.release(&[coin]).unwrap();
        assert!(other.hold_until(&[coin], unix_now() + 60).unwrap());
        assert!(after_a_failed_round(&ours, coin, &closing, true).is_err());
        assert!(hold(&ours, coin, unix_now() + 60).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
