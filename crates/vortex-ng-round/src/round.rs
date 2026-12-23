//! One CoinJoin as the taker, and what keeps its coins and its channel safe.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vortex_ng_chain::{ChainError, CoreRpc};
use vortex_ng_channel::Channel;
use vortex_ng_channel::set::ChannelSet;
use vortex_ng_core::bitcoin::consensus::encode::serialize_hex;
use vortex_ng_core::bitcoin::{Network, OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid};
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
    estimated_cost,
};
use vortex_ng_wallet::MIXDEPTHS;
use vortex_ng_wallet::file::WalletFile;

use crate::avoid::{AVOID_FOR_SECS, AvoidLog};
use crate::coins::{Pick, open_pit_wallet, spendable_coins, taker_failed, wallet_coins};
use crate::podle_log::PodleLog;
use crate::{Failure, Host, Pays, Plan, Source, failed, lnd, network_name};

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
                 pending channel there, abandon that channel only if there has been no {}, and no such file \
                 ending in .new: the signed transaction is kept there before it is broadcast.",
                copy.display()
            );
        }
        open.verify(tx, prevouts).map_err(|e| e.to_string())?;
        if let Some(funding) = open.funding() {
            println!("The channel is pending at {funding}: its peer has signed.");
        }
        Ok(())
    }

    /// The round's transaction `tx` is about to be kept beside the wallet, then broadcast: from here the channel stays,
    /// whatever happens. An error means that nothing may be broadcast. The channel stays then too: a disk that failed
    /// to keep the copy cannot be trusted to say that there is none, and whoever finds one may send it.
    fn sending(&mut self, tx: &Transaction) -> Result<(), String> {
        if self.open.is_none() {
            return Ok(());
        }
        self.sending = true;
        let txid = tx.compute_txid();
        let copy = funding_copy(&self.wallet, &txid);
        crate::files::replace(&copy, &format!("{}\n", serialize_hex(tx))).map_err(|e| {
            format!(
                "the signed transaction could not be kept in {} ({e}), so this command did not broadcast it. Unless \
                 you send it yourself, from that file or from one beside it that ends in .new, the pending channel \
                 is safe to abandon by hand",
                copy.display()
            )
        })?;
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
                 out, but it may be out, or sent later, and if it confirms the channel opens. Look for the signed \
                 transaction in {}, and send it by hand if the node has not taken it. Do not abandon the channel \
                 while it could confirm: its {} sat would be lost. Once another transaction that spends one of its inputs has \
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

/// The longest a round that opens a channel may gather offers, in seconds. The peer gives an open up
/// [`FUNDING_WINDOW`] after it accepted it; the round's window (`round_window`) and a minute for the peer's
/// signature must fit in that.
pub const MAX_CHANNEL_WAIT: u32 = 120;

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
/// part.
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
    };
    let wallet_path = plan.wallet.as_path();
    let network = file.network();
    let (mut pit_wallet, claims) = open_pit_wallet(wallet_path, file, pit)?;
    let height = pit_wallet.sync(&chain, file.birthday()).map_err(failed)?;
    let fee_rate_sat_per_kwu = match plan.fee_rate {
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
        let coins = spendable_coins(pick, &pit_wallet, mixdepth, height, &held)?;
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
    let rough_amount = plan.amount.or(swept.map(|(_, total)| total)).unwrap_or(0);
    let max_maker_fee = plan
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
    let lnd = if from_lnd { Some(host.lnd()?) } else { None };
    let (inputs, podle, committed) = match &lnd {
        Some(lnd) => {
            let merge = plan.source == Source::Lnd { merge: true };
            let spend = lnd::Spend { merge, held: &held };
            let selection = lnd::select(lnd, &cfg, &pit_wallet, mixdepth, height, &log, spend)?;
            (selection.inputs, selection.podle, Some(selection.committed))
        }
        None => {
            let (inputs, podle) = wallet_coins(
                pick,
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
    if let Some(coin) = &plan.spends {
        spends(&inputs, coin)?;
    }

    // The channel's node, asked now so that a wrong option stops the command before anything is held.
    let to_open = match &plan.pays {
        Pays::Channel(request) => Some((
            host.lnd()?,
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
    let made = cj_script.map(&make_taker).transpose()?;
    // A damaged avoid file stops the command here, before anything is asked or sent.
    let avoid_log = if plan.avoid_used {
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
            } else if pick.closes_only {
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
    host.confirm()?;

    // The channels first. Reaching the directories (through bridges, trying one after another) takes time of
    // its own, which neither the node's lease, the coins' hold nor the round's deadline should spend; and a
    // channel that cannot be reached, or a bridge that cannot be used, costs neither the coins nor the
    // commitment.
    let rt = runtime()?;
    let _in_runtime = rt.enter();
    let mut client = host.channels(&rt)?;
    channels_allowed(network, &client)?;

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
        lnd::check_before_round(lnd, &inputs)?;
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
    let log_in_again = || host.log_in_again();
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
    // A failed call does not prove the transaction did not get out, so the coins are never simply given
    // back from here: the node could pick one and conflict with it. The hold in `<wallet>.claims` runs out
    // by itself, and the node's lease is kept (a day, or past the mempool's expiry). If the node does not
    // take the longer lease, the one it has runs on, and it may offer the coins again sooner. A channel the
    // round funds stays on its node for the same reason. All of this holds from the moment there may be a copy of
    // the transaction, broadcast or not, since whoever finds it may send it. Not kept, it is not broadcast: the
    // channel could open only with this transaction, and whoever finds no copy takes the channel for one to abandon.
    let broadcast = match pending.sending(&tx) {
        Ok(()) => broadcast_in_time(ran_out, || {
            ask_through_restart(&mut chain, log_in_again, ran_out, |chain| {
                chain.broadcast(&tx)
            })
        }),
        Err(e) => Err(failed(e)),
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
    use crate::testing::RestartingNode;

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
        // No copy can be kept, so nothing may be broadcast. The channel stays, however far the disk got: here not even
        // the directory is there, and there the new file cannot be made.
        let not_kept = |pending: &mut Opening| {
            pending.verify(&tx, &[]).unwrap();
            let why = pending.sending(&tx).unwrap_err();
            assert!(why.contains("did not broadcast"), "{why}");
        };
        let no_directory = |pending: &mut Opening| {
            pending.wallet = dir.join("gone").join("wallet.json");
            not_kept(pending);
        };
        assert!(after(true, &no_directory).is_empty());
        std::fs::create_dir(format!("{}.new", copy.display())).unwrap();
        assert!(after(true, &not_kept).is_empty());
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
}
