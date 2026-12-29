//! One CoinJoin as the taker, and what keeps its coins and its channel safe.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vortex_ng_chain::{ChainError, CoreRpc};
use vortex_ng_channel::Channel;
use vortex_ng_channel::set::ChannelSet;
use vortex_ng_core::bitcoin::consensus::encode::serialize_hex;
use vortex_ng_core::bitcoin::{
    FeeRate, Network, OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid,
};
use vortex_ng_core::bond::BondValueParams;
use vortex_ng_core::offer::Pit;
use vortex_ng_core::sig::InputSigner;
use vortex_ng_ln::funding::{
    ChannelFunder, ChannelKind, FUNDING_WINDOW, OpenRequest, PendingChannel,
};
use vortex_ng_node::{Avoid, NodeError, RoundSteps, UsedMaker, run_taker_with};
use vortex_ng_nostr::client::unix_now;
use vortex_ng_taker::{
    ASSUMED_MAKER_INPUTS, DEFAULT_BONDLESS_ALLOWANCE, TAKER_DUST_SAT, Taker, TakerConfig,
    choose_coins, estimated_cost,
};
use vortex_ng_wallet::MIXDEPTHS;
use vortex_ng_wallet::file::WalletFile;

use crate::avoid::{AVOID_FOR_SECS, AvoidLog};
use crate::claims::Claims;
use crate::coins::{
    Pick, choose_unspent, commit_to_one, confirmed_coins, open_pit_wallet, outpoints_of,
    spendable_coins, taker_failed,
};
use crate::podle_log::PodleLog;
use crate::{Failure, Host, Pays, Plan, Source, Stage, failed, lnd, network_name, warn};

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

/// The most a round pays for mining on the word of the node alone, in sat/vB. A node can be wrong and fees can shoot
/// up, and neither a mix nor `--yes` asks anybody: above this, the rate has to be given.
const MOST_ESTIMATED: u64 = 100;

/// The rate of a round's mining fee, in sat per 1,000 weight units: the one `given` in sat/vB, or the node's estimate.
fn mining_fee_rate(
    given: Option<u32>,
    estimate: impl FnOnce() -> Result<Option<FeeRate>, ChainError>,
) -> Result<u64, Failure> {
    if let Some(sat_per_vb) = given {
        return Ok(u64::from(sat_per_vb) * 250);
    }
    let Some(rate) = estimate().map_err(failed)? else {
        return Err(failed(
            "the node has no fee estimate: give `--fee-rate <sat/vB>`",
        ));
    };
    let rate = rate.to_sat_per_kwu();
    if rate > MOST_ESTIMATED * 250 {
        return Err(failed(format!(
            "the node estimates a mining fee of {} sat/vB, and more than {MOST_ESTIMATED} is not paid on its word \
             alone: give `--fee-rate <sat/vB>`",
            rate.div_ceil(250)
        )));
    }
    Ok(rate.max(250))
}

/// How long a round that gathers offers for `wait` seconds may take: the gathering, and five minutes for the rest.
fn round_time(wait: u32) -> Duration {
    Duration::from_secs(u64::from(wait) + 300)
}

/// The last Unix second at which a round that gathers offers for `wait` seconds starts, if it may broadcast nothing
/// after `by` ([`Plan::broadcast_by`]).
pub fn last_start(by: u64, wait: u32) -> u64 {
    by.saturating_sub(round_time(wait).as_secs())
}

/// Whether a round that may broadcast nothing after `by` still has its whole time at `now_unix`.
fn time_left(by: Option<u64>, wait: u32, now_unix: u64) -> Result<(), Failure> {
    if by.is_some_and(|by| now_unix > last_start(by, wait)) {
        return Err(failed(
            "too little time is left before the round's transaction would have to be out: nothing was sent",
        ));
    }
    Ok(())
}

/// The coins that a round as `plan` says must not spend: those that another command on the wallet holds (a maker's round,
/// a joinstr pool), and those that the program which runs it wants left alone.
fn not_to_spend(claims: &Claims, plan: &Plan) -> Result<HashSet<OutPoint>, String> {
    let mut held = claims.held_by_others()?;
    held.extend(&plan.leave);
    Ok(held)
}

/// Whether a round may broadcast nothing any more at `now_unix`: its coins are held for it until `held_until`, and the
/// program that runs it may have set an earlier end ([`Plan::broadcast_by`]).
fn time_is_up(now_unix: u64, held_until: u64, by: Option<u64>) -> bool {
    now_unix >= held_until || by.is_some_and(|by| now_unix >= by)
}

/// The most each maker may charge in a round that may cost `most` sat in all: an equal share of what the mining fee is
/// estimated to leave when `coins` of ours go in, and never over `each`.
fn maker_cap(most: u64, each: u64, cfg: &TakerConfig, coins: usize) -> Result<u64, Failure> {
    let free_makers = TakerConfig {
        max_cjfee: 0,
        ..cfg.clone()
    };
    let mining = estimated_cost(&free_makers, coins, ASSUMED_MAKER_INPUTS);
    let left = most.checked_sub(mining).ok_or_else(|| {
        failed(format!(
            "the mining fee alone is estimated at {mining} sat, and the round may cost {most} sat: nothing was sent"
        ))
    })?;
    Ok(each.min(left / (cfg.makers as u64).max(1)))
}

/// What the round's owner may pay for it, checked on the transaction itself before anything is signed.
struct CostLimit {
    /// In sat, makers and miners together.
    most: u64,
    /// What our coins going in are worth.
    spent: u64,
    /// The scripts that pay us: the CoinJoin output's and the change's.
    ours: [ScriptBuf; 2],
}

impl CostLimit {
    fn check(&self, tx: &Transaction) -> Result<(), String> {
        let back = tx
            .output
            .iter()
            .filter(|out| self.ours.contains(&out.script_pubkey))
            .fold(0u64, |sum, out| sum.saturating_add(out.value.to_sat()));
        let cost = self.spent.saturating_sub(back);
        if cost > self.most {
            return Err(format!(
                "the round would cost {cost} sat in maker and mining fees, over the {} sat it may: nothing was signed",
                self.most
            ));
        }
        Ok(())
    }
}

/// A coinjoin round that gathers offers for `wait` seconds: when it must end (`now`, plus the gathering, plus five
/// minutes for the round itself) and the Unix second its coins are held until. Both come from one moment, so
/// whatever runs between that moment and the round comes out of the round's time.
/// The hold ends [`HOLD_PAST_DEADLINE`] after the deadline at the earliest: `now_unix` is whole seconds, rounded
/// down, so one more second is added. In a round that opens a channel, the peer's signature may come after the
/// round's deadline, up to [`FUNDING_WINDOW`] after the open: the hold outlasts that too.
/// A round that would not have its whole time before `by` ([`Plan::broadcast_by`]) gets none.
fn round_window(
    wait: u32,
    opens_channel: bool,
    by: Option<u64>,
    now_unix: u64,
    now: Instant,
) -> Result<(Instant, u64), Failure> {
    time_left(by, wait, now_unix)?;
    let round_time = round_time(wait);
    let busy = if opens_channel {
        round_time.max(FUNDING_WINDOW)
    } else {
        round_time
    };
    Ok((
        now + round_time,
        now_unix + busy.as_secs() + HOLD_PAST_DEADLINE.as_secs() + 1,
    ))
}

/// How often a node that does not answer at a round's end is asked again.
const ASK_AGAIN: Duration = Duration::from_secs(2);

/// Bitcoin Core's answer while it starts (`RPC_IN_WARMUP`).
const RPC_IN_WARMUP: i32 = -28;

/// Ask the node something at a round's end, through a restart of it: one that does not answer, or is still starting,
/// is logged in to again (Bitcoin Core has a new cookie after a restart) and asked once more, until `ran_out`. Any
/// answer it gives is final. `log_in` is `None` when it cannot be reached yet: then the old login is tried on.
/// Whichever login it is, the node has to say that it is on `network` each time before it is asked. One that does not
/// say, or is on another, is waited for as if it were away. Nothing is asked once `ran_out` says so: what is asked may
/// be a broadcast, and the coins are not sure to be held for longer. `ask` makes one call, so that its error tells what
/// became of the question.
///
/// `None` when the node surely did nothing with the question. [`ChainError::Transport`] when a try may have got there
/// and no answer settles it. Any other error is the node's answer, and no earlier try was lost.
pub fn ask_through_restart<T>(
    chain: &mut CoreRpc,
    network: Network,
    log_in: impl Fn() -> Option<CoreRpc>,
    ran_out: impl Fn() -> bool,
    ask: impl Fn(&CoreRpc) -> Result<T, ChainError>,
) -> Option<Result<T, ChainError>> {
    let mut unanswered = None;
    let mut told = None;
    loop {
        let there = chain.require(network);
        // Looked at only now, when the node has just answered: the question then goes out on that connection, with
        // nothing left to wait for, or not at all.
        let over = ran_out();
        let away = match there {
            Err(e) => e,
            Ok(()) if over => return unanswered.map(Err),
            Ok(()) => match chain.at_once(&ask) {
                Err(e @ ChainError::Transport(_)) => {
                    unanswered = Some(e.clone());
                    e
                }
                // It has not been asked, or does nothing yet since it is still starting.
                Err(
                    e @ (ChainError::NotSent(_)
                    | ChainError::OtherNetwork { .. }
                    | ChainError::Rpc {
                        code: RPC_IN_WARMUP,
                        ..
                    }),
                ) => e,
                // A no does not settle what became of a try before it: a node that was killed after it had passed a
                // transaction on may know nothing of it any more.
                Err(e) if unanswered.is_some() => {
                    return Some(Err(ChainError::Transport(format!(
                        "no answer at first, and then {e}"
                    ))));
                }
                answer => return Some(answer),
            },
        };
        if told.as_ref() != Some(&away) {
            warn(format_args!("the node is not ready ({away})."));
            told = Some(away);
        }
        if over || ran_out() {
            return unanswered.map(Err);
        }
        std::thread::sleep(ASK_AGAIN);
        if let Some(fresh) = log_in() {
            *chain = fresh;
        }
    }
}

/// A runtime for what a command does over the network.
pub fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(failed)
}

/// The kind of channel as the command line and its messages name it.
pub fn channel_kind_name(kind: ChannelKind) -> &'static str {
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
fn paid_at(tx: &Transaction, script: &Script) -> Option<OutPoint> {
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
pub fn funding_copy(wallet: &Path, txid: &Txid) -> PathBuf {
    let mut path = wallet.as_os_str().to_owned();
    path.push(format!(".funding-{txid}.hex"));
    PathBuf::from(path)
}

/// Keep the signed transaction `tx`, which funds a channel, in its file beside the wallet file `wallet`
/// ([`funding_copy`]). Nobody broadcasts it before that. An error says where it could not be kept.
pub fn keep_funding(wallet: &Path, tx: &Transaction) -> Result<PathBuf, String> {
    let copy = funding_copy(wallet, &tx.compute_txid());
    match crate::files::replace(&copy, &format!("{}\n", serialize_hex(tx))) {
        Ok(()) => Ok(copy),
        Err(e) => Err(format!(
            "the signed transaction could not be kept in {} ({e})",
            copy.display()
        )),
    }
}

/// The channel a round opens, from the node's open until the round's transaction is out. Until
/// [`Opening::sending`] the signed transaction has gone nowhere but to the owner's Bitcoin node, which is asked whether
/// it would take it. So however the round ends, dropping this lets the channel go: cancelled before the peer signed,
/// abandoned after. From then on it is never let go, since the transaction may be out: a channel abandoned while its
/// funding can still confirm loses its coins.
struct Opening<'a> {
    open: Option<Box<dyn PendingChannel>>,
    /// The signed transaction has left the round, or is about to: the channel stays.
    sending: bool,
    /// It is in its file beside the wallet ([`funding_copy`]).
    kept: bool,
    /// The wallet file.
    wallet: PathBuf,
    /// The program that runs the round.
    host: &'a dyn Host,
}

impl<'a> Opening<'a> {
    /// No channel yet, for a round of the wallet file `wallet` that `host` runs.
    fn none(wallet: &Path, host: &'a dyn Host) -> Opening<'a> {
        Opening {
            open: None,
            sending: false,
            kept: false,
            wallet: wallet.to_owned(),
            host,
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
        let host = self.host;
        let open = self.channel()?;
        if let Some(at) = paid_at(tx, open.funding_script()) {
            // Killed from here on, the command cannot let the channel go, and the node may hold it before this
            // command hears of it: so whoever stops the command knows by now where to look, and what to do.
            host.say(format_args!(
                "Asking the channel's peer to sign for {at}. If this command is stopped and the LND node lists a \
                 pending channel there, abandon that channel only if there has been no {}, and no such file \
                 ending in .new: the signed transaction is kept there before it is broadcast.",
                copy.display()
            ));
        }
        open.verify(tx, prevouts).map_err(|e| e.to_string())?;
        if let Some(funding) = open.funding() {
            host.say(format_args!(
                "The channel is pending at {funding}: its peer has signed."
            ));
        }
        Ok(())
    }

    /// The signed transaction `tx` leaves the round here, to be broadcast next: from now on the channel stays, whatever
    /// happens. `paid` is the output of it that stays in the wallet, if one does. The program that runs the round hears
    /// of it first ([`Stage::Broadcasting`]), then it is kept beside the wallet. An error from either means that nothing
    /// may be broadcast. The channel stays then too: a disk that failed to write a file cannot be trusted to say that
    /// there is none, and whoever finds the transaction may send it.
    fn sending(&mut self, tx: &Transaction, paid: Option<OutPoint>) -> Result<(), String> {
        self.sending = true;
        let stage = Stage::Broadcasting {
            tx,
            funding: self.funding(),
            kept: paid,
        };
        self.host
            .reached(stage)
            .map_err(|e| format!("{e}: the round did not broadcast its transaction"))?;
        if self.open.is_none() {
            return Ok(());
        }
        let copy = keep_funding(&self.wallet, tx)
            .map_err(|e| format!("{e}: the round did not broadcast it"))?;
        self.kept = true;
        self.host.say(format_args!(
            "Broadcasting {}: from here the channel is not to be abandoned. The signed transaction is in {}, to \
             send by hand (`bitcoin-cli sendrawtransaction`) if this command is stopped and the node does not have \
             it. Delete the file once the channel is open.",
            tx.compute_txid(),
            copy.display()
        ));
        Ok(())
    }

    /// Send `tx` with `send`, if [`Opening::sending`] lets it go.
    fn send<T>(
        &mut self,
        tx: &Transaction,
        kept: Option<OutPoint>,
        send: impl FnOnce() -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        self.sending(tx, kept).map_err(failed)?;
        send()
    }

    /// The channel's funding output, once its peer has signed for it.
    fn funding(&self) -> Option<OutPoint> {
        self.open.as_ref().and_then(|open| open.funding())
    }

    /// The transaction is out: the node waits for it to confirm. The channel's funding output and capacity.
    fn funded(&mut self) -> Option<(OutPoint, u64)> {
        let open = self.open.take()?;
        Some((open.funding()?, open.capacity_sat()))
    }
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        let Some(open) = self.open.take() else {
            return;
        };
        let host = self.host;
        match open.funding() {
            Some(funding) if self.kept => host.warn(format_args!(
                "the channel at {funding} stays pending on the LND node: this command did not see its transaction go \
                 out, but it may be out, or sent later, and if it confirms the channel opens. Look for the signed \
                 transaction in {}, and send it by hand if the node has not taken it. Do not abandon the channel \
                 while it could confirm: its {} sat would be lost. Once another transaction that spends one of its inputs has \
                 confirmed, abandoning it is safe.",
                funding_copy(&self.wallet, &funding.txid).display(),
                open.capacity_sat()
            )),
            Some(funding) if self.sending => host.warn(format_args!(
                "the channel at {funding} stays pending on the LND node: this command did not broadcast its \
                 transaction, but could not write it down as it should either. Abandon the channel by hand only if \
                 there is no {}, and no such file ending in .new: whoever finds the transaction there can send it, \
                 and the channel's {} sat would be lost.",
                funding_copy(&self.wallet, &funding.txid).display(),
                open.capacity_sat()
            )),
            Some(funding) => match open.abandon() {
                Ok(()) => host.say(format_args!(
                    "The pending channel {funding} was abandoned: its transaction never went out."
                )),
                Err(e) => host.warn(format_args!(
                    "the pending channel {funding} could not be abandoned ({e}). Its transaction never went out, so \
                     it is safe to abandon by hand."
                )),
            },
            None => match open.cancel() {
                Ok(None) => {}
                Ok(Some(funding)) => host.say(format_args!(
                    "The node went on with the open although its verify failed; the pending channel {funding} was \
                     abandoned: its transaction was never signed."
                )),
                Err(e) => host.warn(format_args!(
                    "the channel's open could not be cancelled: {e}"
                )),
            },
        }
    }
}

/// How the broadcast of `tx` ended, which is `sent` as [`ask_through_restart`] tells it.
fn broadcast_end(
    sent: Option<Result<Txid, ChainError>>,
    tx: &Transaction,
) -> Result<Txid, Failure> {
    match sent {
        Some(Ok(txid)) => Ok(txid),
        // The node says no, and no try before was lost.
        Some(Err(e @ ChainError::Rpc { .. })) => Err(failed(e)),
        Some(Err(e)) => Err(failed(format!(
            "{e}: the transaction {} may be out all the same",
            tx.compute_txid()
        ))),
        // The node was away until then, or keeping the copy and saying so took that long. Another command may have
        // picked the coins since.
        None => Err(failed(
            "the coins' hold, the node's lease or the round's own time ran out just before the broadcast: this \
             command did not broadcast the transaction",
        )),
    }
}

/// The longest a round that opens a channel may gather offers, in seconds. The peer gives an open up
/// [`FUNDING_WINDOW`] after it accepted it; the round's window (`round_window`) and a minute for the peer's
/// signature must fit in that.
pub const MAX_CHANNEL_WAIT: u32 = 120;

/// What a coinjoin does between its round's steps: it records the commitment as used right before the first maker
/// hears it, and has the peer of the channel it opens, if any, sign before the taker does.
struct Steps<'a, 'h> {
    log: &'a mut PodleLog,
    commitment: [u8; 32],
    /// Nothing is recorded, and no maker filled, from this moment on.
    by: Instant,
    channel: Option<&'a mut Opening<'h>>,
    limit: Option<CostLimit>,
    /// Tells the program that runs the round how far it has come.
    reached: &'a (dyn Fn(Stage<'_>) -> Result<(), String> + Sync),
}

impl RoundSteps for Steps<'_, '_> {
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
        // Before the peer signs: up to here the open is only cancelled.
        if let Some(limit) = &self.limit {
            limit.check(unsigned)?;
        }
        let Some(channel) = self.channel.as_mut() else {
            return Ok(());
        };
        // Without an output for the channel there is nothing to tell, and `verify` refuses the transaction.
        let funding = paid_at(unsigned, channel.channel()?.funding_script());
        if let Some(funding) = funding {
            (self.reached)(Stage::AskingPeer { funding })?;
        }
        channel.verify(unsigned, prevouts)?;
        match funding {
            Some(funding) => (self.reached)(Stage::PeerSigned { funding }),
            None => Ok(()),
        }
    }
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

/// One CoinJoin as the taker, as `plan` says, with the coins of the wallet `file` (read from `plan.wallet`) and the
/// node `chain`; returns our CoinJoin output when it went to this wallet ([`Pays::Wallet`]), and the makers that took
/// part. Nodes on another network than the wallet's are refused before anything is read from them or held.
///
/// It blocks, on a runtime of its own: call it from a thread that is not running async tasks.
pub fn coinjoin(
    plan: &Plan,
    file: &WalletFile,
    mut chain: CoreRpc,
    host: &impl Host,
) -> Result<(Option<OutPoint>, Vec<UsedMaker>), Failure> {
    plan.check()?;
    let Plan {
        pit,
        makers,
        min_makers,
        mixdepth,
        wait,
        ..
    } = *plan;
    let pit_name = pit.prefix();
    let sweep = plan.amount.is_none();
    let opens_channel = matches!(plan.pays, Pays::Channel(_));
    let from_lnd = matches!(plan.source, Source::Lnd { .. });
    let pick = Pick {
        least: plan.min_confirmations,
        closes_only: plan.source == Source::Closes,
        only: match plan.source {
            Source::Coin(coin) => Some(coin),
            _ => None,
        },
    };
    let wallet_path = plan.wallet.as_path();
    let network = file.network();
    time_left(plan.broadcast_by, wait, unix_now())?;
    chain.require(network).map_err(failed)?;
    let own_lnd = || lnd::on_network(host.lnd()?, network);
    let (mut pit_wallet, claims) = open_pit_wallet(wallet_path, file, pit)?;
    let claims = match &plan.holder {
        Some(name) => claims.held_as(name).map_err(failed)?,
        None => claims,
    };
    let height = pit_wallet.sync(&chain, file.birthday()).map_err(failed)?;
    let fee_rate_sat_per_kwu = mining_fee_rate(plan.fee_rate, || chain.estimate_fee_rate(3))?;
    // A coin that a transaction in no block yet spends goes in there too, once it is chosen (`choose_unspent`): it would
    // only end the round further down.
    let mut held = not_to_spend(&claims, plan).map_err(failed)?;
    // A sweep's coins: all of the mixdepth it may spend. The amount the offers are chosen for is what is left
    // after the most the makers may charge and the mining fee estimate; the round itself pays that or less.
    let to_sweep = if sweep {
        let coins = choose_unspent(host, &chain, mixdepth, &mut held, |held| {
            let coins = spendable_coins(pick, &pit_wallet, mixdepth, height, held)?;
            let all = outpoints_of(&coins);
            Ok((coins, all))
        })?;
        if coins.is_empty() {
            let there = confirmed_coins(&pit_wallet, mixdepth, height)?.len();
            let mut why = format!("nothing confirmed to sweep in mixdepth {mixdepth}");
            if there > 0 {
                why += &format!(
                    " now: each of the {there} coin(s) there is spent by a transaction in no block yet, held by \
                     another command on this wallet, or not deep enough"
                );
            }
            return Err(failed(why));
        }
        Some(coins)
    } else {
        None
    };
    let swept = to_sweep.as_ref().map(|coins| {
        let total = coins.iter().fold(0u64, |sum, coin| {
            sum.saturating_add(coin.utxo.txout.value.to_sat())
        });
        (coins.len(), total)
    });
    // Each maker's fee is bounded: 0.1 % of the amount, and no less than 2,000 sat, unless told otherwise.
    let rough_amount = plan.amount.or(swept.map(|(_, total)| total)).unwrap_or(0);
    let mut max_maker_fee = plan
        .max_maker_fee
        .unwrap_or_else(|| (rough_amount / 1000).max(2_000));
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
        bondless_require_zero_fee: !plan.allow_bondless_fees,
        bond_params: BondValueParams::default(),
    };
    if let Some(most) = plan.max_cost {
        // The coins of a round that is no sweep are not chosen yet: with one, the least it can cost.
        let coins = swept.map_or(1, |(count, _)| count);
        max_maker_fee = maker_cap(most, max_maker_fee, &cfg, coins)?;
        cfg.max_cjfee = max_maker_fee;
    }
    if let Some((count, total)) = swept {
        // Offers are chosen for the whole of it: the round's amount is the total less the fees the chosen
        // makers actually charge and the mining fee, worked out once they are known (`Taker::sweep`). Held
        // down to the total less the most they may charge, the difference would go to the miners.
        let costs = estimated_cost(&cfg, count, ASSUMED_MAKER_INPUTS);
        if total <= costs.saturating_add(TAKER_DUST_SAT) {
            return Err(failed(format!(
                "mixdepth {mixdepth} holds {total} sat: too little to sweep once the makers and the mining \
                 fee are paid"
            )));
        }
        cfg.amount = total;
    }
    let amount = cfg.amount;
    let mut log = PodleLog::open(wallet_path).map_err(failed)?;
    let lnd = if from_lnd { Some(own_lnd()?) } else { None };
    let (inputs, podle, committed) = match &lnd {
        Some(lnd) => {
            let merge = plan.source == Source::Lnd { merge: true };
            let selection = choose_unspent(host, &chain, mixdepth, &mut held, |held| {
                let spend = lnd::Spend { merge, held };
                let selection = lnd::select(lnd, &cfg, &pit_wallet, mixdepth, height, &log, spend)?;
                let committed = vec![selection.committed.0];
                Ok((selection, committed))
            })?;
            (selection.inputs, selection.podle, Some(selection.committed))
        }
        None => {
            let chosen = match to_sweep {
                Some(coins) => coins,
                None => choose_unspent(host, &chain, mixdepth, &mut held, |held| {
                    let candidates = spendable_coins(pick, &pit_wallet, mixdepth, height, held)?;
                    let coins = choose_coins(&cfg, candidates).map_err(taker_failed)?;
                    let chosen = outpoints_of(&coins);
                    Ok((coins, chosen))
                })?,
            };
            // Only now: a spent coin whose commitments are used up must not end a round that has others.
            let (inputs, podle) = commit_to_one(&cfg, &pit_wallet, mixdepth, &log, chosen, sweep)?;
            (inputs, podle, None)
        }
    };
    // Checked on the very inputs that are held, looked up again and spent below.
    if let Some(coin) = &plan.spends {
        spends(&inputs, coin)?;
    }
    if let Some(most) = plan.max_cost {
        // Each coin more than assumed above costs a mining fee of its own, which comes out of the makers' share.
        max_maker_fee = maker_cap(most, max_maker_fee, &cfg, inputs.len())?;
        cfg.max_cjfee = max_maker_fee;
    }

    // The channel's node, asked now so that a wrong option stops the command before anything is held.
    let to_open = match &plan.pays {
        Pays::Channel(request) => Some((
            own_lnd()?,
            OpenRequest {
                capacity_sat: amount,
                ..request.clone()
            },
        )),
        Pays::Wallet | Pays::Address(_) => None,
    };
    // Where the round pays. A channel's funding output is known only once the node has opened the channel.
    let (cj_script, to) = match &plan.pays {
        Pays::Channel(request) => (None, channel_words(request)),
        Pays::Address(address) => {
            let text = address.assume_checked_ref().to_string();
            let address = address.clone().require_network(network).map_err(|_| {
                failed(format!("{text} is not a {} address", network_name(network)))
            })?;
            (Some(address.script_pubkey()), text)
        }
        Pays::Wallet => {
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
        .filter(|_| matches!(plan.pays, Pays::Wallet));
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
        if plan.strict_routes {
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
    let made = cj_script.clone().map(&make_taker).transpose()?;
    // A damaged avoid file stops the command here, before anything is asked or sent.
    let avoid_log = if plan.avoid_used {
        Some(AvoidLog::open(wallet_path).map_err(failed)?)
    } else {
        None
    };
    let total: u64 = inputs.iter().map(|(_, out)| out.value.to_sat()).sum();
    if sweep {
        host.say(format_args!(
            "Sweep of {} ({} coin(s), {total} sat) in the {pit_name} pit with {makers} makers, to {to}, with no \
             change: the amount is what is left once the chosen makers and the mining fee are paid.",
            match pick.only {
                Some(coin) => format!("{coin} in mixdepth {mixdepth}"),
                None => format!("mixdepth {mixdepth}"),
            },
            inputs.len()
        ));
    } else {
        host.say(format_args!(
            "CoinJoin of {amount} sat in the {pit_name} pit with {makers} makers, from {} ({} coin(s), \
         {total} sat), to {to}.",
            if lnd.is_some() {
                "the LND node's channel closes".to_string()
            } else if pick.closes_only {
                format!("mixdepth {mixdepth}, channel closes only")
            } else {
                format!("mixdepth {mixdepth}")
            },
            inputs.len(),
        ));
    }
    if let Some((_, coin)) = &committed {
        let sats = coin.value.to_sat();
        host.say(format_args!(
            "Change goes back to the LND node. The node cannot prove a commitment, so one comes from a \
             {sats} sat coin of mixdepth {mixdepth}: the makers see that coin, and can link it to this round."
        ));
    }
    host.say(format_args!(
        "Each maker's fee is at most {max_maker_fee} sat; mining fee rate {} sat/vB; makers without a \
         fidelity bond {}.",
        fee_rate_sat_per_kwu.div_ceil(250),
        if cfg.bondless_require_zero_fee {
            "only at a zero fee"
        } else {
            "may charge a fee"
        }
    ));
    if min_makers < makers {
        host.say(format_args!(
            "If makers fail, the round goes on with as few as {min_makers}: a smaller anonymity set."
        ));
        if sweep {
            // The amount is fixed when the makers are filled, and there is no change to give a fee back to.
            host.say(format_args!(
                "A sweep has no change, so the fee of each maker left out goes to the miners: at most {} sat.",
                max_maker_fee.saturating_mul((makers - min_makers) as u64)
            ));
        }
    }
    if let Some((_, request)) = &to_open
        && request.announce
    {
        host.say(format_args!(
            "The channel is announced: its funding output will be published as a channel with both nodes' \
             keys. The round's other outputs stay hidden; this one does not."
        ));
    }
    host.confirm()?;

    // The channels first. Reaching the directories (through bridges, trying one after another) takes time of
    // its own, which neither the node's lease, the coins' hold nor the round's deadline should spend; and a
    // channel that cannot be reached, or a bridge that cannot be used, costs neither the coins nor the
    // commitment.
    let rt = runtime()?;
    let _in_runtime = rt.enter();
    let mut client = host.channels(&rt)?;
    channels_allowed(network, &client)?;
    // Reaching the makers may have taken long, and the channel's peer is asked next.
    time_left(plan.broadcast_by, wait, unix_now())?;

    // Then the Lightning channel's open: the node agrees it with its peer and names the output to pay. It
    // comes right before the round's window, since the peer now waits FUNDING_WINDOW at most; and before the
    // coins' hold and the commitment's record, so that an open the peer refuses costs neither.
    let mut pending = Opening::none(wallet_path, host);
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
        lnd::check_before_round(lnd, &inputs)?;
    }
    // One window for the whole round, from here (`round_window`). The steps before the round (the coins' hold,
    // their checks, the makers to leave out) come out of it and must be done by `ready_by`, or the round does not
    // start: so it keeps its time, and the hold and the node's lease outlast it. The open and the lease may have
    // taken long too: a round that could no longer broadcast in time ends here, and its channel is cancelled.
    let start = Instant::now();
    let (round_deadline, held_until) =
        round_window(wait, opens_channel, plan.broadcast_by, unix_now(), start)?;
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
    let least = plan.min_confirmations;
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
        host.say(format_args!(
            "Leaving out {} maker nick(s) and {} bond(s) used before (<wallet>.avoid).",
            avoid.nicks.len(),
            avoid.bonds.len()
        ));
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
    let cj_paid = match &pending.open {
        Some(open) => open.funding_script().to_owned(),
        None => cj_script.unwrap_or_default(),
    };
    let reached = |stage: Stage<'_>| host.reached(stage);
    let mut steps = Steps {
        log: &mut log,
        commitment,
        by: round_deadline - LEFT_TO_FILL,
        channel: opens_channel.then_some(&mut pending),
        limit: plan.max_cost.map(|most| CostLimit {
            most,
            spent: total,
            ours: [cj_paid, change.clone()],
        }),
        reached: &reached,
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
        time_is_up(unix_now(), held_until, plan.broadcast_by)
            || lease
                .as_ref()
                .is_some_and(|lease| Instant::now() >= lease.expires())
    };
    let too_late = || {
        failed(
            "the coins' hold, the node's lease or the round's own time ran out before the broadcast: nothing was \
             broadcast",
        )
    };
    let log_in_again = || host.log_in_again();
    // Nothing is broadcast yet: a refusal, or a failed call, lets the coins go too.
    let accepted = ask_through_restart(&mut chain, network, log_in_again, ran_out, |chain| {
        chain.test_accept(&tx)
    });
    let refused = match accepted {
        Some(Ok(Ok(()))) => None,
        Some(Ok(Err(why))) => Some(failed(format!(
            "the node refuses the transaction ({why}): nothing was broadcast"
        ))),
        Some(Err(e)) => Some(failed(format!("{e}: nothing was broadcast"))),
        None => Some(too_late()),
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
        return Err(too_late());
    }
    // A failed call does not prove the transaction did not get out, so the coins are never simply given
    // back from here: the node could pick one and conflict with it. The hold in `<wallet>.claims` runs out
    // by itself, and the node's lease is kept (a day, or past the mempool's expiry). If the node does not
    // take the longer lease, the one it has runs on, and it may offer the coins again sooner. A channel the
    // round funds stays on its node for the same reason. All of this holds from the moment somebody else may have the
    // transaction, broadcast or not, since whoever finds it may send it. Not kept, it is not broadcast: the channel
    // could open only with this transaction, and whoever finds no copy takes the channel for one to abandon.
    let kept = cj_kept.and_then(|script| paid_at(&tx, &script));
    let broadcast = pending.send(&tx, kept, || {
        let sent = ask_through_restart(&mut chain, network, log_in_again, ran_out, |chain| {
            chain.broadcast(&tx)
        });
        broadcast_end(sent, &tx)
    });
    if let Some(lease) = lease {
        let held = if broadcast.is_ok() {
            lease.hold_past_mempool_expiry()
        } else {
            lease.hold_for_a_day()
        };
        if let Err(e) = held {
            host.warn(format_args!(
                "the node did not extend its lease on the round's coins ({e}): it may offer them for another spend \
                 within twenty minutes, before the round confirms."
            ));
        }
    }
    let txid = broadcast?;
    let amount = taker.amount();
    let left: u64 = tx
        .output
        .iter()
        .filter(|out| out.script_pubkey == change)
        .map(|out| out.value.to_sat())
        .sum();
    host.say(format_args!("Broadcast {txid}"));
    if let Some((funding, capacity)) = pending.funded() {
        host.say(format_args!(
            "Channel funded: {funding}, {capacity} sat. The node opens it once the transaction confirms."
        ));
    }
    if taker.makers_in_round() < makers {
        host.say(format_args!(
            "{} of the {makers} makers asked for took part.",
            taker.makers_in_round()
        ));
    }
    // What the round cost, and how much of it the miners got: their part includes what the makers put towards it.
    host.say(format_args!(
        "{amount} sat to {to}; {} sat in maker and mining fees; {left} sat change. The transaction pays {} sat \
         to the miners.",
        total.saturating_sub(amount).saturating_sub(left),
        taker.mining_fee().unwrap_or(0)
    ));
    Ok((kept, used))
}

/// Outside regtest a round uses only channels that may leave it (ADR 0007).
fn channels_allowed(network: Network, channels: &ChannelSet) -> Result<(), Failure> {
    if network == Network::Regtest || channels.beyond_regtest() {
        return Ok(());
    }
    Err(failed(
        "JoinMarket's own channels are enabled on regtest only in this pre-release: nothing was sent",
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use vortex_ng_channel::testing::mock_channel;
    use vortex_ng_core::bitcoin::BlockHash;
    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_ln::funding::FundingError;

    use super::*;
    use crate::mix::MixNode;
    use crate::testing::{CLOSES, RestartingNode, silent};

    #[test]
    fn a_mining_fee_out_of_proportion_is_not_paid_on_the_nodes_word() {
        let rate = |given, estimated: Option<u64>| {
            let estimate = estimated.map(FeeRate::from_sat_per_kwu);
            mining_fee_rate(given, || Ok(estimate)).map_err(|e| match e {
                Failure::Failed(why) | Failure::Usage(why) => why,
            })
        };
        assert_eq!(rate(None, Some(1_300)), Ok(1_300));
        assert_eq!(rate(None, Some(10)), Ok(250));
        assert_eq!(rate(None, Some(25_000)), Ok(25_000));
        let much = rate(None, Some(25_001)).unwrap_err();
        assert!(
            much.contains("101 sat/vB") && much.contains("--fee-rate"),
            "{much}"
        );
        assert!(rate(None, None).unwrap_err().contains("--fee-rate"));
        // What the user gives counts, and the node is not asked.
        let given = mining_fee_rate(Some(400), || panic!("asked the node"));
        assert!(matches!(given, Ok(100_000)));
    }

    #[test]
    fn a_round_leaves_regtest_only_on_channels_that_may() {
        let set = |nostr| {
            let (channel, _) = mock_channel("J5taker", nostr);
            ChannelSet::new(vec![Box::new(channel)]).unwrap()
        };
        assert!(channels_allowed(Network::Regtest, &set(false)).is_ok());
        for network in [Network::Signet, Network::Testnet, Network::Testnet4] {
            assert!(channels_allowed(network, &set(true)).is_ok());
            assert!(matches!(
                channels_allowed(network, &set(false)),
                Err(Failure::Failed(_))
            ));
        }
    }

    #[test]
    fn a_mainnet_wallet_is_refused_before_anything_is_read_or_made() {
        let path = std::env::temp_dir().join(format!(
            "vortex-ng-mainnet-{:016x}.json",
            vortex_ng_core::tx::random_u64()
        ));
        let open = |network| {
            let file = WalletFile::generate(network, 12, 0).unwrap();
            open_pit_wallet(&path, &file, Pit::Tr0)
        };
        assert!(
            matches!(open(Network::Bitcoin), Err(Failure::Failed(why)) if why.contains("mainnet"))
        );
        assert!(open(Network::Signet).is_ok());
    }

    /// A program that is asked for nothing, and hears how far the round has come.
    struct Program<F: Fn(Stage<'_>) -> Result<(), String>>(F);

    impl<F: Fn(Stage<'_>) -> Result<(), String> + Sync> Host for Program<F> {
        fn lnd(&self) -> Result<vortex_ng_ln::lnd::Lnd, Failure> {
            unreachable!()
        }
        fn confirm(&self) -> Result<(), Failure> {
            unreachable!()
        }
        fn channels(&self, _: &tokio::runtime::Runtime) -> Result<ChannelSet, Failure> {
            unreachable!()
        }
        fn log_in_again(&self) -> Option<CoreRpc> {
            unreachable!()
        }
        fn reached(&self, stage: Stage<'_>) -> Result<(), String> {
            (self.0)(stage)
        }
    }

    /// A sweep of a wallet in a new directory, which is to be removed.
    fn sweep(name: &str) -> (PathBuf, Plan) {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-{name}-{:016x}",
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let plan = Plan {
            wallet: dir.join("wallet.json"),
            pit: Pit::Tr0,
            amount: None,
            makers: 3,
            min_makers: 3,
            mixdepth: 0,
            wait: 15,
            fee_rate: None,
            max_maker_fee: None,
            max_cost: None,
            allow_bondless_fees: false,
            strict_routes: false,
            avoid_used: false,
            min_confirmations: 1,
            source: Source::Wallet,
            pays: Pays::Wallet,
            spends: None,
            leave: Vec::new(),
            broadcast_by: None,
            holder: None,
        };
        (dir, plan)
    }

    #[test]
    fn a_round_leaves_alone_what_others_hold_and_what_its_program_says() {
        let coin = |byte: u8| OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout: 0,
        };
        let (dir, mut plan) = sweep("leaves");
        plan.leave = vec![coin(2)];
        let [other, own] = [(); 2].map(|()| Claims::open(&plan.wallet).unwrap());
        let until = unix_now() + 600;
        assert!(other.hold_until(&[coin(1)], until).unwrap());
        assert!(own.hold_until(&[coin(3)], until).unwrap());
        // Nobody holds the second one. The third is the round's own.
        let left = not_to_spend(&own, &plan).unwrap();
        assert_eq!(left, HashSet::from([coin(1), coin(2)]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_round_takes_nothing_from_a_node_on_another_network() {
        let (dir, plan) = sweep("other-network");
        let file = WalletFile::generate(Network::Signet, 12, 0).unwrap();
        let node = RestartingNode::start(0, false);
        let chain = node.mix_node(Duration::from_secs(20)).chain;
        let refused = coinjoin(&plan, &file, chain, &Program(|_| unreachable!()));
        let Err(Failure::Failed(why)) = refused else {
            panic!("a round went on with a node on another network")
        };
        assert_eq!(why, "the Bitcoin node is on regtest, not signet");
        // Nor is the node asked for a round that could not end in its time.
        let late = Plan {
            broadcast_by: Some(1),
            ..plan
        };
        let chain = node.mix_node(Duration::from_secs(20)).chain;
        let refused = coinjoin(&late, &file, chain, &Program(|_| unreachable!()));
        assert!(
            matches!(&refused, Err(Failure::Failed(why)) if why.contains("too little time is left")),
            "{refused:?}"
        );
        // Not even the files a round keeps beside its wallet were made.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_node_that_comes_back_on_another_network_is_asked_nothing() {
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        let node = RestartingNode::start_on(1, false, "signet");
        let mut chain = node.mix_node(Duration::from_secs(20)).chain;
        assert!(chain.utxo(&coin).is_ok());
        let (asked, logins) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let until = Instant::now() + 3 * ASK_AGAIN + ASK_AGAIN / 2;
        let kept_away = ask_through_restart(
            &mut chain,
            Network::Regtest,
            || {
                let fresh = node.unchecked_login();
                logins.fetch_add(usize::from(fresh.is_some()), Ordering::SeqCst);
                fresh
            },
            || Instant::now() >= until,
            |chain| {
                asked.fetch_add(1, Ordering::SeqCst);
                chain.utxo(&coin)
            },
        );
        // It was waited for all the time, and logged in to anew, and never asked.
        assert!(kept_away.is_none(), "{kept_away:?}");
        assert!(Instant::now() >= until);
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        assert!(logins.load(Ordering::SeqCst) >= 1);
    }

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

    /// A round of the wallet file `wallet` with `pending` for its channel.
    fn opening<'a>(pending: FakePending, wallet: &Path, host: &'a dyn Host) -> Opening<'a> {
        let mut opening = Opening::none(wallet, host);
        opening.open = Some(Box::new(pending));
        opening
    }

    fn paying(outputs: &[(u64, &Script)]) -> Transaction {
        Transaction {
            version: vortex_ng_core::bitcoin::transaction::Version::TWO,
            lock_time: vortex_ng_core::bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: outputs
                .iter()
                .map(|(sat, script)| TxOut {
                    value: vortex_ng_core::bitcoin::Amount::from_sat(*sat),
                    script_pubkey: (*script).to_owned(),
                })
                .collect(),
        }
    }

    #[test]
    fn a_program_hears_of_the_peers_signature_before_and_after_and_can_stop_the_round() {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-stages-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("wallet.json");
        let (channel, change) = (
            ScriptBuf::from_bytes(vec![0x51]),
            ScriptBuf::from_bytes(vec![0x52]),
        );
        let maker = ScriptBuf::from_bytes(vec![0x53]);
        // 2,000,000 sat went in: the round costs 3,000 sat.
        let tx = paying(&[
            (1_000_000, &channel),
            (1_000_000, &maker),
            (997_000, &change),
        ]);
        // What the program heard, how the step ended, and what became of the channel.
        let run = |most: u64, stop_at: Option<&str>| {
            let ended = Arc::new(std::sync::Mutex::new(Vec::new()));
            let heard = std::sync::Mutex::new(Vec::new());
            let fake = FakePending {
                script: channel.clone(),
                funding: None,
                given_up: false,
                peer_signs: true,
                ended: Arc::clone(&ended),
            };
            let program = Program(|_| unreachable!());
            let mut pending = opening(fake, &wallet, &program);
            let reached = |stage: Stage<'_>| {
                let (name, at) = match stage {
                    Stage::AskingPeer { funding } => ("asking", funding),
                    Stage::PeerSigned { funding } => ("signed", funding),
                    Stage::Broadcasting { .. } => return Err("too early".to_string()),
                };
                assert_eq!((at.txid, at.vout), (tx.compute_txid(), 0));
                heard.lock().unwrap().push(name);
                if stop_at == Some(name) {
                    return Err("could not be written down".into());
                }
                Ok(())
            };
            let step = Steps {
                log: &mut PodleLog::open(&wallet).unwrap(),
                commitment: [7; 32],
                by: Instant::now(),
                channel: Some(&mut pending),
                limit: Some(CostLimit {
                    most,
                    spent: 2_000_000,
                    ours: [channel.clone(), change.clone()],
                }),
                reached: &reached,
            }
            .before_signing(&tx, &[]);
            drop(pending);
            (
                heard.into_inner().unwrap(),
                step,
                ended.lock().unwrap().clone(),
            )
        };
        // The channel goes too, since this round went no further.
        assert_eq!(
            run(3_000, None),
            (vec!["asking", "signed"], Ok(()), vec!["abandoned"])
        );
        // Not written down before the peer is asked: it is not asked, and the open is only cancelled.
        let (heard, step, ended) = run(3_000, Some("asking"));
        assert_eq!((heard, ended), (vec!["asking"], vec!["cancelled"]));
        assert!(step.unwrap_err().contains("written down"));
        let (heard, step, ended) = run(3_000, Some("signed"));
        assert_eq!(
            (heard, ended),
            (vec!["asking", "signed"], vec!["abandoned"])
        );
        assert!(step.is_err());
        // Over what it may cost: nobody is asked.
        let (heard, step, ended) = run(2_999, None);
        assert_eq!((heard, ended), (vec![], vec!["cancelled"]));
        assert!(step.unwrap_err().contains("would cost 3000 sat"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rounds_cost_is_shared_out_and_its_time_must_be_left() {
        let cfg = TakerConfig {
            pit: Pit::Tr0,
            network: vortex_ng_core::bitcoin::Network::Regtest,
            amount: 1_000_000,
            makers: 3,
            max_cjfee: 2_000,
            fee_rate_sat_per_kwu: 250,
            max_maker_utxos: 20,
            bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
            bondless_require_zero_fee: true,
            bond_params: BondValueParams::default(),
        };
        let mining = estimated_cost(
            &TakerConfig {
                max_cjfee: 0,
                ..cfg.clone()
            },
            1,
            ASSUMED_MAKER_INPUTS,
        );
        assert!(mining > 0);
        // A third each of what is left, and never more than each may charge anyway.
        assert_eq!(maker_cap(mining + 3_002, 2_000, &cfg, 1).unwrap(), 1_000);
        assert_eq!(maker_cap(mining + 9_000, 2_000, &cfg, 1).unwrap(), 2_000);
        assert_eq!(maker_cap(mining, 2_000, &cfg, 1).unwrap(), 0);
        // Another coin of ours costs a mining fee of its own.
        assert!(maker_cap(mining + 3_002, 2_000, &cfg, 2).unwrap() < 1_000);
        assert!(
            matches!(maker_cap(mining - 1, 2_000, &cfg, 1), Err(Failure::Failed(why)) if why.contains("mining fee alone"))
        );

        // Fifteen seconds of offers and five minutes for the rest.
        assert!(time_left(Some(1_315), 15, 1_000).is_ok());
        assert!(time_left(Some(1_314), 15, 1_000).is_err());
        assert!(time_left(None, 15, u64::MAX).is_ok());
        // However long what comes before it took, the round's own time starts only with all of it left.
        let window = |by| round_window(15, true, Some(by), 1_000, Instant::now());
        assert!(window(1_315).is_ok() && window(1_314).is_err());

        // It broadcasts nothing from its end on, whichever of the two comes first.
        assert!(!time_is_up(1_314, 1_400, Some(1_315)));
        assert!(time_is_up(1_315, 1_400, Some(1_315)));
        assert!(!time_is_up(1_399, 1_400, None));
        assert!(time_is_up(1_400, 1_400, Some(1_500)));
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
        let funding = OutPoint {
            txid: tx.compute_txid(),
            vout: 0,
        };
        // The program that runs the round hears of the signed transaction before a copy of it is anywhere, and may
        // refuse to go on.
        let refuses = std::sync::atomic::AtomicBool::new(false);
        let program = Program(|stage| {
            let Stage::Broadcasting {
                tx: signed,
                funding: at,
                kept: None,
            } = stage
            else {
                unreachable!()
            };
            assert_eq!((signed, at), (&tx, Some(funding)));
            assert!(!copy.exists(), "kept before the program heard of it");
            if refuses.load(Ordering::SeqCst) {
                return Err("could not be written down".into());
            }
            Ok(())
        });
        // How the round's channel ends, given what the round did with it before the command returned.
        let after = |peer_signs: bool, round: &dyn Fn(&mut Opening)| {
            let ended = Arc::new(std::sync::Mutex::new(Vec::new()));
            let fake = FakePending {
                script: ScriptBuf::new(),
                funding: None,
                given_up: false,
                peer_signs,
                ended: Arc::clone(&ended),
            };
            let mut pending = opening(fake, &wallet, &program);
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
                assert!(pending.send(&tx, None, || Ok(())).is_ok());
                let kept = std::fs::read_to_string(&copy).unwrap();
                assert_eq!(kept.trim_end(), serialize_hex(&tx));
            })
            .is_empty()
        );
        std::fs::remove_file(&copy).unwrap();
        // The transaction is out: the channel stays, and is named.
        assert!(
            after(true, &|pending| {
                pending.verify(&tx, &[]).unwrap();
                assert!(pending.send(&tx, None, || Ok(())).is_ok());
                assert_eq!(pending.funded(), Some((funding, 1_000_000)));
            })
            .is_empty()
        );
        std::fs::remove_file(&copy).unwrap();
        let refused = |pending: &mut Opening| {
            let sent = || -> Result<(), Failure> { panic!("it was sent all the same") };
            match pending.send(&tx, None, sent) {
                Err(Failure::Failed(why)) => why,
                _ => panic!("no reason is given"),
            }
        };
        // The program could not write it down: no copy is made and nothing is broadcast. What the program has on its
        // disk is not known here, so the channel stays.
        refuses.store(true, Ordering::SeqCst);
        assert!(
            after(true, &|pending| {
                pending.verify(&tx, &[]).unwrap();
                let why = refused(pending);
                assert!(why.contains("written down: the round did not broadcast"));
            })
            .is_empty()
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        refuses.store(false, Ordering::SeqCst);
        // No copy can be kept, so nothing is broadcast. The channel stays, however far the disk got: here not even
        // the directory is there, and there the new file cannot be made.
        let not_kept = |pending: &mut Opening| {
            pending.verify(&tx, &[]).unwrap();
            let why = refused(pending);
            assert!(why.contains("did not broadcast"), "{why}");
        };
        let no_directory = |pending: &mut Opening| {
            pending.wallet = dir.join("gone").join("wallet.json");
            not_kept(pending);
        };
        assert!(after(true, &no_directory).is_empty());
        std::fs::create_dir(format!("{}.new", copy.display())).unwrap();
        assert!(after(true, &not_kept).is_empty());
        // A round without a channel has none to verify for and nothing to keep. Its program hears of the transaction, and
        // of what that pays the wallet.
        std::fs::remove_dir(format!("{}.new", copy.display())).unwrap();
        let heard = AtomicUsize::new(0);
        let program = Program(|stage| {
            let Stage::Broadcasting {
                funding: None,
                kept,
                ..
            } = stage
            else {
                unreachable!()
            };
            assert_eq!(kept, Some(funding));
            heard.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let mut none = Opening::none(&wallet, &program);
        assert!(none.verify(&tx, &[]).is_err());
        assert!(none.send(&tx, Some(funding), || Ok(())).is_ok());
        assert_eq!(heard.load(Ordering::SeqCst), 1);
        assert_eq!(none.funded(), None);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        drop(none);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_round_is_not_broadcast_once_its_coins_hold_is_over() {
        let node = RestartingNode::start(0, false);
        let mut chain = node.mix_node(Duration::from_secs(20)).chain;
        let txid = Txid::from_byte_array([7; 32]);
        let mut broadcast = |late: bool| {
            let send = |_: &CoreRpc| {
                assert!(!late, "broadcast after the coins' hold");
                Ok(txid)
            };
            ask_through_restart(&mut chain, Network::Regtest, || None, || late, send)
        };
        assert!(broadcast(true).is_none());
        assert!(matches!(broadcast(false), Some(Ok(sent)) if sent == txid));
        // It is over by the time the node has let the question down. Only a lost answer leaves open whether it got it.
        let starting = ChainError::Rpc {
            code: RPC_IN_WARMUP,
            message: "Loading block index".into(),
        };
        let elsewhere = ChainError::OtherNetwork {
            on: Network::Signet,
            wanted: Network::Regtest,
        };
        let not_sent = ChainError::NotSent("the connection to the node is gone".into());
        let lost = ChainError::Transport("no answer in time".into());
        // A lost answer is not forgotten, whatever the next try comes to.
        let refused = ChainError::Rpc {
            code: -25,
            message: "bad-txns-inputs-missingorspent".into(),
        };
        for next in [&starting, &not_sent, &refused] {
            let asked = AtomicUsize::new(0);
            let sent = ask_through_restart(
                &mut chain,
                Network::Regtest,
                || None,
                || asked.load(Ordering::SeqCst) > 1,
                |_| {
                    let first = asked.fetch_add(1, Ordering::SeqCst) == 0;
                    Err::<Txid, _>(if first { &lost } else { next }.clone())
                },
            );
            assert!(
                matches!(sent, Some(Err(ChainError::Transport(_)))),
                "{sent:?}"
            );
            assert_eq!(asked.load(Ordering::SeqCst), 2);
        }
        for (why, known) in [
            (starting, true),
            (elsewhere, true),
            (not_sent, true),
            (lost, false),
        ] {
            let asked = AtomicUsize::new(0);
            let sent = ask_through_restart(
                &mut chain,
                Network::Regtest,
                || None,
                || asked.load(Ordering::SeqCst) > 0,
                |_| {
                    asked.fetch_add(1, Ordering::SeqCst);
                    Err::<Txid, _>(why.clone())
                },
            );
            assert_eq!(sent, (!known).then_some(Err(why)));
        }
    }

    #[test]
    fn a_lost_broadcast_is_tried_until_a_node_settles_it() {
        let node = RestartingNode::start(0, false);
        let mut chain = node.mix_node(Duration::from_secs(20)).chain;
        let txid = Txid::from_byte_array([7; 32]);
        let asked = AtomicUsize::new(0);
        // A try that was not sent settles nothing.
        let sent = ask_through_restart(
            &mut chain,
            Network::Regtest,
            || None,
            || false,
            |_| match asked.fetch_add(1, Ordering::SeqCst) {
                0 => Err(ChainError::Transport("no answer in time".into())),
                1 => Err(ChainError::NotSent(
                    "the connection to the node is gone".into(),
                )),
                _ => Ok(txid),
            },
        );
        assert_eq!(sent, Some(Ok(txid)));
        assert_eq!(asked.load(Ordering::SeqCst), 3);
    }

    fn an_empty_transaction() -> Transaction {
        Transaction {
            version: vortex_ng_core::bitcoin::transaction::Version::TWO,
            lock_time: vortex_ng_core::bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        }
    }

    #[test]
    fn a_failed_broadcast_says_whether_the_transaction_may_be_out() {
        let tx = an_empty_transaction();
        let txid = tx.compute_txid();
        assert!(broadcast_end(Some(Ok(txid)), &tx).is_ok_and(|sent| sent == txid));
        let end = |sent| match broadcast_end(sent, &tx) {
            Err(Failure::Failed(why)) => why,
            _ => panic!("not told as a failure"),
        };
        let may_be_out = format!("the transaction {txid} may be out");
        for lost in [
            ChainError::Transport("no answer in time".into()),
            ChainError::Parse("txid"),
        ] {
            assert!(end(Some(Err(lost))).contains(&may_be_out));
        }
        let refused = end(Some(Err(ChainError::Rpc {
            code: -26,
            message: "txn-mempool-conflict".into(),
        })));
        assert!(refused.contains("txn-mempool-conflict") && !refused.contains("may be out"));
        assert!(end(None).contains("did not broadcast"));
    }

    #[test]
    fn a_broadcast_without_an_answer_is_not_sent_again_past_its_time() {
        let tx = an_empty_transaction();
        let broadcast = |chain: &CoreRpc| chain.broadcast(&tx);
        // The node takes it and hangs up without a word. Its time is over by then, or when the node is back.
        for logins in [1, 2] {
            let (mut chain, calls) = silent("");
            let ran_out = || {
                calls.taken.load(Ordering::SeqCst) > 0
                    && calls.named.load(Ordering::SeqCst) == logins
            };
            let sent =
                ask_through_restart(&mut chain, Network::Regtest, || None, ran_out, broadcast);
            // It may be out, so this is not "it was never asked".
            assert!(
                matches!(sent, Some(Err(ChainError::Transport(_)))),
                "{sent:?}"
            );
            assert_eq!(calls.taken.load(Ordering::SeqCst), 1);
        }
        // Its time is over when the node has said which network it is on: it is not sent at all.
        let (mut chain, calls) = silent("");
        let ran_out = || calls.named.load(Ordering::SeqCst) > 0;
        let sent = ask_through_restart(&mut chain, Network::Regtest, || None, ran_out, broadcast);
        assert!(sent.is_none(), "{sent:?}");
        assert_eq!(calls.taken.load(Ordering::SeqCst), 0);
        // Its time is not over when the node has named its network, but that answer closes the connection. A new one
        // would take the broadcast, but only when its time is over: it is not sent, and the round knows that it was not.
        let (mut chain, calls) = silent(CLOSES);
        let ran_out = || calls.named.load(Ordering::SeqCst) > 1;
        let sent = ask_through_restart(&mut chain, Network::Regtest, || None, ran_out, broadcast);
        assert!(sent.is_none(), "{sent:?}");
        assert_eq!(calls.named.load(Ordering::SeqCst), 2);
        assert_eq!(calls.taken.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_round_that_opens_a_channel_fits_in_the_peers_wait() {
        let (now, now_unix) = (Instant::now(), 1_800_000_000);
        let window = |wait| round_window(wait, true, None, now_unix, now).unwrap();
        let (deadline, _) = window(MAX_CHANNEL_WAIT);
        // A minute is left for the peer's signature after the makers' last one.
        assert!(deadline + Duration::from_secs(60) <= now + FUNDING_WINDOW);
        // The peer may sign as late as the end of its window, whatever the round's: the coins are still held then,
        // with a minute to broadcast.
        for wait in [1, 15, MAX_CHANNEL_WAIT] {
            let (_, held_until) = window(wait);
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
            let fake = FakePending {
                script: ScriptBuf::new(),
                funding: None,
                given_up,
                peer_signs: true,
                ended: Arc::default(),
            };
            let program = Program(|_| unreachable!());
            let mut pending = opening(fake, &wallet, &program);
            Steps {
                log: &mut log,
                commitment: [7; 32],
                by: Instant::now() + Duration::from_secs(60),
                channel: Some(&mut pending),
                limit: None,
                reached: &|_| Ok(()),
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
            Network::Regtest,
            || connect().ok(),
            ran_out,
            |chain| chain.utxo(&coin),
        );
        assert_eq!(found.unwrap().unwrap().unwrap().confirmations, 5);
        // An answer is final, also one that makes no sense: it is not asked for again.
        let asked = AtomicUsize::new(0);
        let odd = ask_through_restart(
            &mut chain,
            Network::Regtest,
            || connect().ok(),
            ran_out,
            |chain| {
                asked.fetch_add(1, Ordering::SeqCst);
                chain.block(&BlockHash::all_zeros())
            },
        );
        assert!(matches!(odd, Some(Err(ChainError::Parse(_)))), "{odd:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        // A node that stays away is given up once the coins' hold is over.
        let node = RestartingNode::start(usize::MAX, false);
        let MixNode {
            mut chain, connect, ..
        } = node.mix_node(Duration::from_secs(20));
        assert!(chain.utxo(&coin).is_ok());
        let gone = ask_through_restart(
            &mut chain,
            Network::Regtest,
            || connect().ok(),
            || true,
            |chain| chain.utxo(&coin),
        );
        assert!(gone.is_none(), "{gone:?}");
        // Nor is it asked when the login took until then, though that is when it came back: what is asked may be a
        // broadcast.
        let node = RestartingNode::start(1, false);
        let MixNode {
            mut chain, connect, ..
        } = node.mix_node(Duration::from_secs(20));
        assert!(chain.utxo(&coin).is_ok());
        let asked = AtomicUsize::new(0);
        let until = Instant::now() + ASK_AGAIN + Duration::from_secs(1);
        let late = ask_through_restart(
            &mut chain,
            Network::Regtest,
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
        assert!(late.is_none(), "{late:?}");
        assert_eq!(asked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_coinjoins_coins_stay_held_past_its_deadline() {
        let (now, now_unix) = (Instant::now(), 1_800_000_000);
        for wait in [1, 15, 600] {
            let (deadline, held_until) = round_window(wait, false, None, now_unix, now).unwrap();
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
}
