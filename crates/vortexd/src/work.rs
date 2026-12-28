//! The rounds, one after another, and what is left to do for each when it is over: follow a transaction that may be
//! out until it confirms or can no longer, and let the channel of one that never went out go.

use std::collections::{HashMap, HashSet};
use std::fmt::Arguments;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::runtime::Runtime;
use vortex_ng_chain::{ChainError, CoreRpc};
use vortex_ng_channel::set::ChannelSet;
use vortex_ng_cli::session::Session;
use vortex_ng_core::bitcoin::{OutPoint, Transaction, Txid};
use vortex_ng_core::offer::Pit;
use vortex_ng_core::tx::random_u64;
use vortex_ng_ln::funding::{FUNDING_WINDOW, OpenRequest};
use vortex_ng_ln::lnd::Lnd;
use vortex_ng_nostr::client::unix_now;
use vortex_ng_round::claims::Claims;
use vortex_ng_round::coins::open_pit_wallet;
use vortex_ng_round::mix::DEPTH;
use vortex_ng_round::round::{coinjoin, funding_copy, keep_funding};
use vortex_ng_round::{Failure, Host, Pays, Plan, Source, Stage, funding_pit};
use vortex_ng_wallet::file::WalletFile;
use vortex_ng_wallet::{MIXDEPTHS, PitWallet};

use crate::journal::{Entry, Journal, OwnAddress, Round, State};
use crate::mix::{self, Next, Waits};
use crate::request::{Intent, IntentId, Limits};
use crate::scan::{Blocks, Fate, Scan};
use crate::{text, warn};

/// How often what is not over yet is looked after.
const POLL: Duration = Duration::from_secs(10);
/// Blocks before the round's start that are read too: a reorganised chain can put its transaction, or a conflict,
/// lower than the tip was. As many as a miner has to wait for its coins, since no deeper change of the chain is reckoned
/// with there either.
const BLOCKS_BEFORE: u32 = 100;
/// How long the coins of an open request are held in `<wallet>.claims` at a time, in seconds: for as long as this
/// daemon may be down, over a weekend, while other commands use the wallet.
const HOLD: u64 = 3 * 24 * 3600;
/// Why a request failed whose round left no reason.
const STOPPED: &str = "the round was stopped before its transaction went out";

/// How this daemon runs its rounds, whatever they are for.
#[derive(Clone, Debug)]
pub(crate) struct Manner {
    pub(crate) makers: usize,
    pub(crate) min_makers: usize,
    pub(crate) wait: u32,
    pub(crate) fee_rate: Option<u32>,
    pub(crate) max_maker_fee: Option<u64>,
    pub(crate) allow_bondless_fees: bool,
    pub(crate) strict_routes: bool,
    pub(crate) avoid_used: bool,
}

/// The coins that the transactions of all requests but `id` spend, or pay a mix, if they may be out. A coin that a request
/// only waits for is not among them: two that wait for the same one would keep it from each other.
fn in_use(journal: &Journal, id: &IntentId) -> Vec<OutPoint> {
    let others = journal.at_stake().into_iter();
    others
        .filter(|other| other.tx().is_some() && other.intent.id() != id)
        .flat_map(|other| other.coins())
        .collect()
}

/// The claims file of `wallet`, for the request `id`: its rounds and whoever looks after it are one holder there.
pub(crate) fn claims_of(wallet: &Path, id: &IntentId) -> Result<Claims, String> {
    Claims::open(wallet)?.held_as(&id.holder())
}

/// The round that the request of `entry` needs next, while the others are where `journal` has them. `None` for a mix while
/// it is not known where its coin lies.
pub(crate) fn plan(
    entry: &Entry,
    manner: &Manner,
    wallet: &Path,
    journal: &Journal,
) -> Option<Plan> {
    let (pit, mixdepth, source, max_cost) = match &entry.intent {
        Intent::Open(open) => (
            funding_pit(open.kind),
            open.mixdepth,
            Source::Wallet,
            open.max_fee_sat,
        ),
        Intent::Mix(mix) => {
            let place = entry.place?;
            // Never the other coins that lie beside the one the last round paid.
            let source = place.coin.map_or(Source::Wallet, Source::Coin);
            (place.pit, place.mixdepth, source, mix.round_fee_sat())
        }
    };
    let plan = Plan {
        wallet: wallet.to_owned(),
        pit,
        amount: None,
        makers: manner.makers,
        min_makers: manner.min_makers,
        mixdepth,
        wait: manner.wait,
        fee_rate: manner.fee_rate,
        max_maker_fee: manner.max_maker_fee,
        max_cost: Some(max_cost),
        allow_bondless_fees: manner.allow_bondless_fees,
        strict_routes: manner.strict_routes,
        // No maker is in two rounds of one mix.
        avoid_used: true,
        min_confirmations: DEPTH,
        source,
        pays: Pays::Wallet,
        spends: None,
        // They are held for as long as this daemon runs, but only if `<wallet>.claims` can be written. No round but this
        // one can add to them before it is over.
        leave: in_use(journal, entry.intent.id()),
        broadcast_by: Some(entry.intent.broadcast_by()),
        holder: Some(entry.intent.id().holder()),
    };
    Some(match &entry.intent {
        Intent::Mix(_) => plan,
        Intent::Open(open) => Plan {
            amount: Some(open.capacity_sat),
            avoid_used: manner.avoid_used,
            min_confirmations: 1,
            pays: Pays::Channel(OpenRequest {
                peer: open.peer,
                peer_address: Some(open.peer_address.clone()),
                capacity_sat: open.capacity_sat,
                announce: open.announce,
                kind: open.kind,
            }),
            ..plan
        },
    })
}

/// An address of the wallet in `pit` that was never handed out, by any command, and that nothing on the chain has paid.
pub(crate) fn fresh_address(
    session: &Session,
    journal: &Journal,
    pit: Pit,
) -> Result<OwnAddress, String> {
    let wallet = session.wallet_path().map_err(text)?;
    let chain = session.node().map_err(text)?;
    // A block that it has yet to read may pay one that would look fresh now.
    if !chain.caught_up().map_err(|e| node(&e))? {
        return Err(mix::BEHIND.into());
    }
    count_addresses(journal, wallet, session.file())?;
    let (mut pit_wallet, claims) = open_pit_wallet(wallet, session.file(), pit).map_err(text)?;
    // Only the chain tells which addresses were paid that no command here knows of (of a restored wallet, say).
    pit_wallet
        .sync(&chain, session.file().birthday())
        .map_err(|e| e.to_string())?;
    let (index, address) = claims.fresh_address_indexed(&mut pit_wallet, 0, false)?;
    Ok(OwnAddress {
        pit,
        index,
        address: address.to_string(),
    })
}

/// See to it that no command on the wallet, nor a round here, makes an address again that the journal has for a request:
/// what is paid there would be linked. The wallet's claims file counts them for everybody, but it may have been lost, or
/// an older one put back.
fn count_addresses(journal: &Journal, wallet: &Path, file: &WalletFile) -> Result<(), String> {
    for last in journal.last_addresses() {
        let seed = file.seed().map_err(|e| e.to_string())?;
        let own = PitWallet::new(&seed, last.pit)
            .and_then(|wallet| wallet.peek_address(0, false, last.index))
            .map_err(|e| e.to_string())?;
        if own.to_string() != last.address {
            return Err(format!(
                "the requests' files name {} as this wallet's address {}, which it is not",
                last.address, last.index
            ));
        }
        Claims::open(wallet)?.count_through(last.pit, 0, false, last.index)?;
    }
    Ok(())
}

/// A round's program: it writes down how far the round has come before the round goes on.
struct Running<'a> {
    session: &'a Session,
    journal: &'a Journal,
    wallet: &'a Path,
    id: &'a IntentId,
}

impl Host for Running<'_> {
    /// The journal has which node it is before that is asked for anything.
    fn lnd(&self) -> Result<Lnd, Failure> {
        let lnd = self.session.lnd()?;
        lnd.fingerprint()
            .map_err(|e| e.to_string())
            .and_then(|node| opens_on(self.journal, self.id, node))
            .map_err(Failure::Failed)?;
        Ok(lnd)
    }

    /// The owner said yes when they set the limits.
    fn confirm(&self) -> Result<(), Failure> {
        Ok(())
    }

    fn channels(&self, runtime: &Runtime) -> Result<ChannelSet, Failure> {
        self.session.channels(runtime)
    }

    fn log_in_again(&self) -> Option<CoreRpc> {
        self.session.node().ok()
    }

    fn reached(&self, stage: Stage<'_>) -> Result<(), String> {
        reached(self.journal, self.wallet, self.id, stage, unix_now)
    }

    /// It names the round's coins, its transaction and what that pays: nothing for a log. How the round goes is in the
    /// journal.
    fn say(&self, _: Arguments<'_>) {}

    /// It tells a person what to do about the channel by hand. Here that is [`Follower`]'s part, and done by hand it
    /// could cost the channel's coins. Why the round ended is said by [`run_rounds`].
    fn warn(&self, _: Arguments<'_>) {}
}

/// The round of `id` has come to `stage`. With an error it does not go on.
fn reached(
    journal: &Journal,
    wallet: &Path,
    id: &IntentId,
    stage: Stage<'_>,
    clock: impl Fn() -> u64,
) -> Result<(), String> {
    // The round holds its coins for some minutes only. Once the transaction is written down they have to be held for
    // longer, and nobody would see to that if the daemon stopped right after it. If it is not written down in the end,
    // they are let go with the request's last word.
    if let Stage::Broadcasting { tx, kept, .. } = stage
        && let Some(mut entry) = journal.get(id)
        && let Some(round) = &mut entry.round
    {
        (round.tx, round.kept) = (Some(tx.clone()), kept);
        if let Err(e) = hold_coins(journal, wallet, &entry) {
            warn(format_args!("{id}: {e}"));
        }
    }
    note(journal, id, stage, clock)
}

/// Write down that the LND node `lnd` is to open the channel of `id`. With an error the round does not go on.
fn opens_on(journal: &Journal, id: &IntentId, lnd: String) -> Result<(), String> {
    journal.step(id, |entry| {
        let round = entry.round.as_mut();
        round.ok_or("the round is not in the journal")?.lnd = Some(lnd);
        Ok(())
    })
}

/// Write down that the round of `id` has come to `stage`.
fn note(
    journal: &Journal,
    id: &IntentId,
    stage: Stage<'_>,
    clock: impl Fn() -> u64,
) -> Result<(), String> {
    journal.step(id, |entry| {
        let by = entry.intent.broadcast_by();
        let round = entry
            .round
            .as_mut()
            .ok_or("the round is not in the journal")?;
        match stage {
            Stage::AskingPeer { .. } if round.lnd.is_none() => {
                return Err("the round's LND node is not in the journal".into());
            }
            Stage::AskingPeer { funding } => round.asked = Some((funding, clock())),
            Stage::PeerSigned { .. } => entry.state = State::PendingChannel,
            Stage::Broadcasting { tx, kept, .. } => {
                // Nobody is told anything about the request between this look at the clock and the write. So whoever is
                // told an earlier state after the deadline can rely on it: this comes no more. What was told so before
                // holds even if the clock has been set back since.
                if entry.late || clock() >= by {
                    return Err("too little time was left before the deadline".into());
                }
                let (paid, wrong) = match entry.intent {
                    Intent::Open(_) => (
                        round.asked.map(|(funding, _)| funding),
                        "this is not the transaction the channel's peer signed for",
                    ),
                    Intent::Mix(_) => (kept, "the round pays this wallet nothing to go on with"),
                };
                if paid.map(|paid| paid.txid) != Some(tx.compute_txid()) {
                    return Err(wrong.into());
                }
                round.tx = Some(tx.clone());
                round.kept = kept;
                entry.state = State::Broadcast;
            }
        }
        Ok(())
    })
}

/// Run the rounds asked for, one at a time. A round takes the wallet's coins and its commitments, and two at once
/// would get in each other's way. A mix holds nobody up while it waits for its next round.
pub(crate) fn run_rounds(
    session: &Session,
    journal: &Journal,
    limits: &Limits,
    manner: &Manner,
    wallet: &Path,
) {
    let started = Instant::now();
    let mut waits = Waits::default();
    let mut said = Said::default();
    loop {
        let seen = journal.changes();
        let waiting = journal.waiting();
        said.only(waiting.iter().map(|entry| entry.intent.id()));
        // Every time before any of them starts: see `hold_all`.
        let held = match waiting.is_empty() {
            true => Ok(()),
            false => hold_all(journal, wallet)
                .map_err(|e| format!("no round starts now, for the sake of {e}"))
                .and_then(|()| count_addresses(journal, wallet, session.file())),
        };
        let ran = waiting.iter().any(|entry| {
            let id = entry.intent.id();
            // A look at a mix can take a while, since the wallet may be read from the chain for it. A channel that was
            // asked for meanwhile goes first.
            if matches!(entry.intent, Intent::Mix(_)) && journal.channel_waits() {
                return true;
            }
            // A panic must not end the daemon: what a round left is looked after like that of any other that stopped.
            let step = std::panic::catch_unwind(AssertUnwindSafe(|| {
                match may_start(entry, limits, manner.wait, &held, unix_now())? {
                    Some(why) => Ok(Step::Waits(why)),
                    None => one_step(session, journal, manner, wallet, &mut waits, started, entry),
                }
            }));
            let why = match step {
                Ok(Ok(Step::Ran)) => return true,
                Ok(Ok(Step::Waits(why))) => {
                    said.say(id, why);
                    return false;
                }
                Ok(Err(why)) => why,
                Err(_) => "the round stopped unexpectedly".to_string(),
            };
            warn(format_args!("{id}: {why}"));
            // If that cannot be written, the request is unsure, and no other round starts before it is settled.
            if let Err(e) = stopped(journal, wallet, id, &why) {
                warn(format_args!("{id}: {e}"));
            }
            if journal.get(id).is_some_and(|entry| entry.tx().is_some()) {
                let stays = match entry.intent {
                    Intent::Open(_) => ": the channel must stay",
                    Intent::Mix(_) => "",
                };
                warn(format_args!(
                    "{id}: its transaction counts as sent, and goes out as soon as it can{stays}"
                ));
            }
            journal.ran();
            true
        });
        if !ran {
            journal.wait(seen, POLL);
        }
    }
}

/// Whether a round of `entry`, which gathers offers for `wait` seconds, may start at `now` as far as this daemon goes:
/// why not yet, or an error when it never will. `held` is what [`hold_all`] said.
fn may_start(
    entry: &Entry,
    limits: &Limits,
    wait: u32,
    held: &Result<(), String>,
    now: u64,
) -> Result<Option<String>, String> {
    // They may be lower than when it was taken on, or than they were for its last round.
    limits.check(&entry.intent)?;
    match (&entry.intent, held) {
        (Intent::Open(_), _) if entry.late => {
            Err("its deadline had passed when it was last asked about".into())
        }
        (Intent::Mix(_), _) if entry.late => Err(mix::DEADLINE.into()),
        (_, Ok(())) => Ok(None),
        // Somebody waits at the other end of a channel, and is better told at once.
        (Intent::Open(_), Err(why)) => Err(why.clone()),
        // A mix waits, but not past its time.
        (Intent::Mix(_), Err(_)) if mix::too_late(entry, wait, now) => Err(mix::DEADLINE.into()),
        (Intent::Mix(_), Err(why)) => Ok(Some(why.clone())),
    }
}

/// Hold the coins of every open request, so that a round that starts now takes none that another one needs. The wallet
/// knows only what is in blocks: to a round, a coin that a waiting transaction spends looks unspent. After a restart
/// nobody may hold it any more.
fn hold_all(journal: &Journal, wallet: &Path) -> Result<(), String> {
    for entry in journal.at_stake() {
        hold_coins(journal, wallet, &entry).map_err(|e| {
            let id = entry.intent.id();
            format!("{id}: {e}")
        })?;
    }
    Ok(())
}

fn still_there(funding: OutPoint, why: &str) -> String {
    format!("the pending channel {funding} is still to be abandoned: {why}")
}

/// Make sure that the LND node is the one that has `entry`'s channel, `funding`. Any other would say, too, that the
/// channel does not wait there.
fn has_channel(entry: &Entry, funding: OutPoint, nodes: &impl Nodes) -> Result<(), String> {
    let lnd = nodes.lnd().map_err(|e| still_there(funding, &e))?;
    let has_it = entry.round.as_ref().and_then(|round| round.lnd.as_ref());
    if has_it != Some(&lnd) {
        let why = "this is not the LND node that has it. Start the daemon with that one";
        return Err(still_there(funding, why));
    }
    Ok(())
}

/// Have the channel `funding` abandoned if it still waits for its transaction: `false` if it does not.
fn let_go(funding: OutPoint, nodes: &impl Nodes) -> Result<bool, String> {
    let gone = nodes.abandon_waiting(funding);
    gone.map_err(|e| still_there(funding, &e))
}

/// Hold the coins that are at stake in `entry` for another while, against every other command on the wallet and the
/// rounds of other requests here. What its transaction spends is held beside whoever else holds it (a maker of the
/// same round, say), so that nobody takes it when that ends. A coin that it still waits to spend is left to whoever
/// came first.
fn hold_coins(journal: &Journal, wallet: &Path, entry: &Entry) -> Result<(), String> {
    let id = entry.intent.id();
    let hold = || {
        let claims = claims_of(wallet, id)?;
        match entry.tx() {
            Some(_) => claims.keep_holding(&entry.coins(), HOLD),
            None => claims.keep_free(&entry.coins(), HOLD),
        }
    };
    // Not after its last word, with which they were let go ([`change`]): nobody would let them go again.
    let held = journal.while_open(id, hold).unwrap_or(Ok(()));
    held.map_err(|e| format!("its coins could not be held: {e}"))
}

/// A round that starts while the chain is `tip` blocks high.
fn round_at(tip: u32) -> Round {
    Round::new(tip.saturating_sub(BLOCKS_BEFORE))
}

/// What came of one look at a request that waits for a round.
enum Step {
    /// Its round ran, or it is known now where its coin is, or a channel goes first: there may be more to do at once.
    Ran,
    /// Its round cannot start yet, for this reason.
    Waits(String),
}

/// Run the next round of `entry`'s request, if it may start. An error ends the request, unless something of the round
/// is left to look after.
fn one_step(
    session: &Session,
    journal: &Journal,
    manner: &Manner,
    wallet: &Path,
    waits: &mut Waits,
    started: Instant,
    entry: &Entry,
) -> Result<Step, String> {
    let id = entry.intent.id();
    let chain = session.node().map_err(text);
    if let Intent::Mix(mix) = &entry.intent {
        let coins = mix::Live {
            wallet,
            file: session.file(),
            chain: &chain,
            started,
        };
        match waits.next(entry, mix, manner.wait, &coins, unix_now()) {
            Next::Go => {}
            Next::Later(why) => return Ok(Step::Waits(why)),
            Next::Over(why) => return Err(why),
            Next::Found(place) => {
                return match journal.update(id, |entry| entry.place = Some(place)) {
                    Ok(()) => Ok(Step::Ran),
                    // It is looked for again.
                    Err(why) => Ok(Step::Waits(why)),
                };
            }
        }
    }
    let chain = chain?;
    let plan = plan(entry, manner, wallet, journal).ok_or("it is not known where its coins are")?;
    let tip = chain.tip_height().map_err(|e| e.to_string())?;
    if let Some(instead) = overtaken(journal, entry, manner.wait, unix_now()) {
        return instead;
    }
    journal.runs(id);
    journal.update(id, |entry| entry.round = Some(round_at(tip)))?;
    let running = Running {
        session,
        journal,
        wallet,
        id,
    };
    coinjoin(&plan, session.file(), chain, &running).map_err(text)?;
    journal.ran();
    Ok(Step::Ran)
}

/// What happens instead of a mix's round, which gathers offers for `wait` seconds and could start at `now`. To find that
/// out can have taken a while, and its time may be up since, or a channel may have been asked for.
fn overtaken(
    journal: &Journal,
    entry: &Entry,
    wait: u32,
    now: u64,
) -> Option<Result<Step, String>> {
    if matches!(entry.intent, Intent::Open(_)) {
        return None;
    }
    if mix::too_late(entry, wait, now) {
        return Some(Err(mix::DEADLINE.into()));
    }
    journal.channel_waits().then_some(Ok(Step::Ran))
}

/// Change the request `id`. With its last word its coins are let go: whoever asked may ask for more as soon as they
/// hear it, and nobody holds them for it again ([`Journal::while_open`]). If that fails, [`Keeper`] sees to it.
fn change(
    journal: &Journal,
    wallet: &Path,
    id: &IntentId,
    change: impl FnOnce(&mut Entry),
) -> Result<(), String> {
    journal.update_and(id, change, || let_go_of(wallet, id))
}

fn let_go_of(wallet: &Path, id: &IntentId) -> Result<(), String> {
    claims_of(wallet, id)?.release_all()
}

/// Let go of the coins of requests that are over: the daemon may have been stopped right after the last word of one.
fn release_finished(journal: &Journal, wallet: &Path) -> Result<(), String> {
    let finished = journal.finished();
    finished.iter().try_for_each(|id| let_go_of(wallet, id))
}

/// Bring the wallet's claims file up to date with the journal, which matters most when that file was lost. Whoever waits
/// until the daemon says that it listens, before the next command on the wallet, finds the addresses counted and the
/// coins held. Coins that cannot be held keep it from nothing: the log says so, and [`Keeper`] tries again.
pub(crate) fn settle_in(journal: &Journal, wallet: &Path, file: &WalletFile) -> Result<(), String> {
    release_finished(journal, wallet)?;
    count_addresses(journal, wallet, file)?;
    // Whoever waits for the socket before the next command on the wallet counts on these.
    hold_all(journal, wallet).map_err(|e| format!("it does not start, for the sake of {e}"))
}

/// The round of `id` ended because of `why`, or none will start. If it left nothing behind, that is all there is to it.
/// Otherwise the request stays open, for [`Follower`] to find out what is left.
fn stopped(journal: &Journal, wallet: &Path, id: &IntentId, why: &str) -> Result<(), String> {
    change(journal, wallet, id, |entry| {
        entry.reason = Some(why.to_string());
        if entry.left_nothing() {
            entry.state = State::Failed;
        }
    })
}

/// What the follower asks of the Bitcoin node and the LND node.
pub(crate) trait Nodes: Blocks {
    /// Whether the node knows `funding` as unspent, its mempool included.
    fn knows(&self, funding: &OutPoint) -> Result<bool, ChainError>;
    fn send(&self, tx: &Transaction) -> Result<Txid, ChainError>;
    /// Which LND node this is: see [`Lnd::fingerprint`].
    fn lnd(&self) -> Result<String, String>;
    /// See [`Lnd::abandon_waiting`].
    fn abandon_waiting(&self, funding: OutPoint) -> Result<bool, String>;
}

struct Live<'a> {
    session: &'a Session,
    chain: CoreRpc,
}

impl Blocks for Live<'_> {
    fn tip(&self) -> Result<u32, ChainError> {
        Blocks::tip(&self.chain)
    }
    fn hash(&self, height: u32) -> Result<vortex_ng_core::bitcoin::BlockHash, ChainError> {
        Blocks::hash(&self.chain, height)
    }
    fn block(
        &self,
        hash: &vortex_ng_core::bitcoin::BlockHash,
    ) -> Result<vortex_ng_core::bitcoin::Block, ChainError> {
        Blocks::block(&self.chain, hash)
    }
}

impl Nodes for Live<'_> {
    fn knows(&self, funding: &OutPoint) -> Result<bool, ChainError> {
        self.chain.utxo(funding).map(|utxo| utxo.is_some())
    }
    fn send(&self, tx: &Transaction) -> Result<Txid, ChainError> {
        self.chain.broadcast(tx)
    }
    fn lnd(&self) -> Result<String, String> {
        let lnd = self.session.lnd().map_err(text)?;
        lnd.fingerprint().map_err(|e| e.to_string())
    }
    fn abandon_waiting(&self, funding: OutPoint) -> Result<bool, String> {
        let lnd = self.session.lnd().map_err(text)?;
        lnd.abandon_waiting(funding).map_err(|e| e.to_string())
    }
}

/// What was last said about each request, so that it is said once.
#[derive(Default)]
struct Said(HashMap<IntentId, String>);

impl Said {
    fn say(&mut self, id: &IntentId, what: String) {
        if self.0.get(id) != Some(&what) {
            warn(format_args!("{id}: {what}"));
            self.0.insert(id.clone(), what);
        }
    }

    /// All is well with `id` now. The same trouble, when it is back, is said again.
    fn forget(&mut self, id: &IntentId) {
        self.0.remove(id);
    }

    /// Forget all but `these`.
    fn only<'a>(&mut self, these: impl Iterator<Item = &'a IntentId>) {
        let these: HashSet<&IntentId> = these.collect();
        self.0.retain(|id, _| these.contains(id));
    }
}

/// Looks after what must not wait until a node answers: what could not be written down, the coins of every open
/// request, and those of one that is over, if they could not be let go.
pub(crate) struct Keeper<'a> {
    journal: &'a Journal,
    wallet: PathBuf,
    unwritten: Said,
    unheld: Said,
    unreleased: Said,
}

impl<'a> Keeper<'a> {
    pub(crate) fn new(journal: &'a Journal, wallet: &Path) -> Keeper<'a> {
        Keeper {
            journal,
            wallet: wallet.to_owned(),
            unwritten: Said::default(),
            unheld: Said::default(),
            unreleased: Said::default(),
        }
    }

    /// Look after it for as long as the daemon runs.
    pub(crate) fn run(mut self) {
        loop {
            self.look();
            std::thread::sleep(POLL);
        }
    }

    fn look(&mut self) {
        let unsure = self.journal.unsure();
        for id in &unsure {
            if let Err(e) = self.journal.settle(id) {
                self.unwritten.say(id, e);
            }
        }
        self.unwritten.only(unsure.iter());
        let unfinished = self.journal.unfinished();
        for id in &unfinished {
            match let_go_of(&self.wallet, id) {
                Ok(()) => self.journal.has_finished(id),
                Err(e) => self
                    .unreleased
                    .say(id, format!("it is over, but its coins are still held: {e}")),
            }
        }
        self.unreleased.only(unfinished.iter());
        // Also while a round of theirs still runs: that holds them itself, but only until its time is up.
        self.hold(&self.journal.at_stake());
    }

    /// Hold the coins of `open`. A transaction whose coins cannot be held is sent and followed all the same: that
    /// matters more.
    fn hold(&mut self, open: &[Entry]) {
        for entry in open {
            let id = entry.intent.id();
            match hold_coins(self.journal, &self.wallet, entry) {
                Ok(()) => self.unheld.forget(id),
                Err(e) => self.unheld.say(id, e),
            }
        }
        self.unheld.only(open.iter().map(|entry| entry.intent.id()));
    }
}

/// Looks after the requests whose round is over.
pub(crate) struct Follower<'a> {
    journal: &'a Journal,
    wallet: PathBuf,
    scans: HashMap<Txid, Scan>,
    /// The requests whose transaction this daemon has kept beside the wallet.
    kept: HashSet<IntentId>,
    said: Said,
}

fn node(e: &ChainError) -> String {
    format!("the Bitcoin node: {e}")
}

impl<'a> Follower<'a> {
    pub(crate) fn new(journal: &'a Journal, wallet: &Path) -> Follower<'a> {
        Follower {
            journal,
            wallet: wallet.to_owned(),
            scans: HashMap::new(),
            kept: HashSet::new(),
            said: Said::default(),
        }
    }

    /// Look after them for as long as the daemon runs.
    pub(crate) fn run(mut self, session: &Session) {
        loop {
            let seen = self.journal.changes();
            let open = self.journal.to_follow();
            if !open.is_empty() {
                match session.node() {
                    Ok(chain) => self.look(&open, &Live { session, chain }, &unix_now),
                    Err(e) => {
                        let e = text(e);
                        for entry in &open {
                            self.said
                                .say(entry.intent.id(), format!("the Bitcoin node: {e}"));
                        }
                    }
                }
            }
            let sent = open.iter().filter_map(Entry::tx);
            let txids: HashSet<Txid> = sent.map(Transaction::compute_txid).collect();
            self.scans.retain(|txid, _| txids.contains(txid));
            let ids: HashSet<&IntentId> = open.iter().map(|entry| entry.intent.id()).collect();
            self.kept.retain(|id| ids.contains(id));
            self.said.only(ids.into_iter());
            if open.is_empty() {
                self.journal.wait(seen, POLL);
            } else {
                std::thread::sleep(POLL);
            }
        }
    }

    /// One look at each of `open`. It can take a while, so what goes by the time asks `clock`.
    fn look(&mut self, open: &[Entry], nodes: &impl Nodes, clock: &impl Fn() -> u64) {
        for entry in open {
            match self.look_at(entry, nodes, clock) {
                Ok(()) => self.said.forget(entry.intent.id()),
                Err(why) => self.said.say(entry.intent.id(), why),
            }
        }
    }

    fn look_at(
        &mut self,
        entry: &Entry,
        nodes: &impl Nodes,
        clock: &impl Fn() -> u64,
    ) -> Result<(), String> {
        let Some(round) = &entry.round else {
            return Ok(());
        };
        // The output of its transaction that matters here: the channel's, or the one a mix goes on with.
        let paid = round.asked.map(|(funding, _)| funding).or(round.kept);
        match (&round.tx, paid, round.asked) {
            (Some(tx), Some(paid), _) => {
                self.follow(entry, paid, tx, round.from_height, nodes, clock)
            }
            (None, _, Some((funding, asked_unix))) => {
                self.let_go(entry, funding, asked_unix, nodes, clock())
            }
            // It was stopped before the channel's peer was asked. Or it is a mix's, whose transaction is written down
            // before it goes anywhere: there is none.
            _ => stopped(self.journal, &self.wallet, entry.intent.id(), STOPPED),
        }
    }

    /// The journal has no transaction for `funding`. One is written there before it is kept or broadcast, so that never
    /// happened: the channel must go from the node, and then the request has failed.
    fn let_go(
        &self,
        entry: &Entry,
        funding: OutPoint,
        asked_unix: u64,
        nodes: &impl Nodes,
        now: u64,
    ) -> Result<(), String> {
        let id = entry.intent.id();
        // If the round's last step could not be written for sure, the disk may have the transaction, and the next start
        // would send it. It has to be gone from there before the channel is.
        self.journal.settle(id)?;
        let sign = self.sign_of_one(&funding, nodes)?;
        self.journal.checked(id, sign.is_none());
        if let Some(sign) = sign {
            return Err(format!(
                "{sign}, but the request's file has no transaction for the pending channel {funding}: it is older than \
                 what happened. The channel stays, and no round starts: see \"The daemon\" in the README"
            ));
        }
        has_channel(entry, funding, nodes)?;
        let gone = let_go(funding, nodes)?;
        // A peer that had not signed yet can still have the channel turn up, for as long as the node waits for it.
        let may_come = entry.state == State::Accepted
            && now < asked_unix.saturating_add(FUNDING_WINDOW.as_secs());
        if !gone && may_come {
            return Ok(());
        }
        change(self.journal, &self.wallet, id, |entry| {
            entry.state = State::Failed;
            entry.reason.get_or_insert_with(|| STOPPED.into());
        })
    }

    /// What says that there was a transaction with the output `funding` after all: an older copy of the journal was put
    /// back, say.
    fn sign_of_one(
        &self,
        funding: &OutPoint,
        nodes: &impl Nodes,
    ) -> Result<Option<String>, String> {
        let copy = funding_copy(&self.wallet, &funding.txid);
        let mut unfinished = copy.clone().into_os_string();
        unfinished.push(".new");
        for file in [copy, unfinished.into()] {
            match std::fs::symlink_metadata(&file) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", file.display())),
                Ok(_) => return Ok(Some(format!("there is a {}", file.display()))),
            }
        }
        let out = nodes.knows(funding).map_err(|e| node(&e))?;
        Ok(out.then(|| "its transaction is out".to_string()))
    }

    /// `tx` may be out. `paid` is the output of it that matters here: the channel's, or the one a mix goes on with.
    fn follow(
        &mut self,
        entry: &Entry,
        paid: OutPoint,
        tx: &Transaction,
        from_height: u32,
        nodes: &impl Nodes,
        clock: &impl Fn() -> u64,
    ) -> Result<(), String> {
        let id = entry.intent.id();
        // Whoever asked for a channel says how deep a transaction has to be for no other to take its place; for a mix it
        // is as deep as makers want a coin. That goes for this one and for one that conflicts with it. Only a channel's
        // transaction is kept beside the wallet, and only a channel is there to be let go.
        let (deep, opens) = match &entry.intent {
            Intent::Open(open) => (open.conflict_confirmations, true),
            Intent::Mix(_) => (DEPTH, false),
        };
        // The round may have stopped before it kept it, or before that was on the disk for sure: a file that is there
        // proves nothing. Without it a person may take the channel for one to abandon. Whoever asked has the transaction
        // too and may have sent it, so it is kept wherever that is by now.
        let kept = if !opens || self.kept.contains(id) {
            Ok(())
        } else {
            keep_funding(&self.wallet, tx).map(|_| {
                self.kept.insert(id.clone());
            })
        };
        let scan = self
            .scans
            .entry(paid.txid)
            .or_insert_with(|| Scan::new(tx, from_height));
        let send = || {
            kept.clone()
                .map_err(|e| format!("{e}: it is not sent before"))?;
            // If it could not be written for sure that it is given up, the disk may say so, and the next start would let
            // the channel go.
            self.journal.settle(id)?;
            if nodes.knows(&paid).map_err(|e| node(&e))? {
                return Ok(());
            }
            let sent = nodes.send(tx);
            sent.map(|_| ())
                .map_err(|e| format!("the node does not take the transaction now: {e}"))
        };
        let taken = |by: Txid, confirmations: u32| {
            format!(
                "{by} spends one of the inputs of {}, {confirmations} confirmation(s) deep",
                paid.txid
            )
        };
        match scan.look(nodes) {
            Ok(Fate::Conflict { by, confirmations }) if confirmations >= deep => {
                let mut why = taken(by, confirmations);
                // First the disk, then the channel. If the daemon stopped in between and the conflict left the chain,
                // the next start would send the transaction for a channel that is gone. A mix has none.
                if matches!(entry.intent, Intent::Open(_)) && !entry.given_up {
                    self.journal.update(id, |entry| {
                        entry.given_up = true;
                        entry.reason = Some(why.clone());
                    })?;
                }
                if opens {
                    // The LND node can take its time to answer, and the chain can change meanwhile.
                    let mut still = |but: &str| match scan.look(nodes) {
                        // It may be another one by now.
                        Ok(Fate::Conflict { by, confirmations }) if confirmations >= deep => {
                            Ok(taken(by, confirmations))
                        }
                        Ok(_) => Err(format!("{why}, until the chain changed: {but}")),
                        Err(e) => Err(node(&e)),
                    };
                    has_channel(entry, paid, nodes)?;
                    still("the channel stays for now")?;
                    // First the channel, then the word: whoever asked may open another one as soon as it is given.
                    let_go(paid, nodes)?;
                    // The channel does not wait any more once its transaction has confirmed, either.
                    why = still("nobody is told that it is over for now")?;
                }
                self.given_up(entry, &why)
            }
            // The node may have let go of the channel by now, so the transaction is not sent. But whoever asked has it
            // too, and nothing keeps it from confirming any more: a channel that is still there stays, and nobody is
            // told that it is over.
            fate if entry.given_up => Err(match fate {
                Ok(Fate::Confirmed { .. }) => "the transaction was given up, but it is in a block now: see \"The daemon\" \
                                               in the README"
                    .into(),
                Ok(_) => "the transaction was given up, but no other one that spends one of its inputs is deep enough \
                          in the chain now: its channel is let go once one is"
                    .into(),
                Err(e) => node(&e),
            }),
            Ok(Fate::Confirmed { confirmations }) if confirmations >= deep => {
                // The channel is funded. Nobody waits for the copy any more.
                if let Err(e) = kept {
                    warn(format_args!("{id}: {e}"));
                }
                // The wait for the next round of a mix starts here.
                self.confirmed(entry, paid, clock())
            }
            // Not deep enough: either may still be the one that stays.
            Ok(Fate::Confirmed { .. } | Fate::Conflict { .. }) => kept,
            Ok(Fate::Open) => send(),
            // The node answers, but does not have every block (it may have pruned some). Whether the transaction is in
            // one of those stays open, so it is sent all the same.
            Err(e @ ChainError::Rpc { .. }) => Err(match send() {
                Ok(()) => node(&e),
                Err(also) => format!("{}; {also}", node(&e)),
            }),
            Err(e) => Err(node(&e)),
        }
    }

    /// The transaction of `entry`'s round is given up because of `why`, which still holds, and the channel it was to fund,
    /// if any, is gone: tell.
    fn given_up(&self, entry: &Entry, why: &str) -> Result<(), String> {
        change(self.journal, &self.wallet, entry.intent.id(), |entry| {
            entry.state = State::Conflicted;
            entry.given_up = true;
            entry.reason = Some(why.into());
        })
    }

    /// The transaction of `entry`'s round is deep enough: a channel's request is over, and a mix goes on from `paid`.
    fn confirmed(&self, entry: &Entry, paid: OutPoint, now: u64) -> Result<(), String> {
        let id = entry.intent.id();
        let (Intent::Mix(mix), Some(mut place)) = (&entry.intent, entry.place) else {
            return change(self.journal, &self.wallet, id, |entry| {
                entry.state = State::Confirmed
            });
        };
        // Drawn once and written down: a restart does not start the wait again.
        let (least, most) = mix.gap();
        let gap = least + random_u64() % most.saturating_sub(least).saturating_add(1);
        place.rounds += 1;
        place.mixdepth = (place.mixdepth + 1) % MIXDEPTHS;
        place.coin = Some(paid);
        place.next_unix = now.saturating_add(gap);
        let state = if place.rounds < mix.rounds {
            State::Confirmed
        } else {
            State::Done
        };
        change(self.journal, &self.wallet, id, |entry| {
            entry.state = state;
            entry.place = Some(place);
            entry.round = None;
            entry.reason = None;
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::{Arc, mpsc};

    use serde_json::{Value, json};
    use vortex_ng_cli::args::Args;
    use vortex_ng_cli::session;
    use vortex_ng_core::bitcoin::consensus::encode::serialize_hex;
    use vortex_ng_core::bitcoin::{Block, BlockHash, Network};
    use vortex_ng_wallet::file::{WalletFile, write_new};

    use super::*;
    use crate::journal::Place;
    use crate::journal::tests::{Stuck, done, other, told, told_at, wallet};
    use crate::request::tests::{ID, intent, limits, mix_example, remix_example, rounds};
    use crate::scan::tests::{Chain, tx};

    /// The nodes, noting what they are told to do.
    struct Fake {
        chain: Chain,
        /// What the Bitcoin node answers when it is asked for a block, if it is not the block.
        no_block: RefCell<Option<ChainError>>,
        /// Whether the node has the round's transaction; `None` while it does not say.
        knows: Cell<Option<bool>>,
        /// Whether it takes a transaction.
        takes: Cell<bool>,
        /// Whether the channel waits on the LND node; `None` while that does not answer.
        waits: Cell<Option<bool>>,
        /// Which LND node that is.
        lnd: Cell<&'static str>,
        /// So many blocks leave the chain while it is asked that, or, if `late`, to let go of the channel, and then these
        /// come.
        leave: Cell<usize>,
        late: Cell<bool>,
        come: RefCell<Vec<Vec<Transaction>>>,
        did: RefCell<Vec<&'static str>>,
        /// The time, and how long each block takes to read.
        time: Cell<u64>,
        slow: Cell<u64>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                chain: Chain::new(),
                no_block: RefCell::new(None),
                knows: Cell::new(Some(false)),
                takes: Cell::new(true),
                waits: Cell::new(Some(true)),
                lnd: Cell::new("A"),
                leave: Cell::new(0),
                late: Cell::new(false),
                come: RefCell::new(Vec::new()),
                did: RefCell::new(Vec::new()),
                time: Cell::new(ASKED),
                slow: Cell::new(0),
            }
        }
        fn did(&self) -> Vec<&'static str> {
            std::mem::take(&mut *self.did.borrow_mut())
        }
        fn change_chain(&self) {
            self.chain.reorg(self.leave.take());
            for block in self.come.take() {
                self.chain.mine(block);
            }
        }
    }

    fn away() -> ChainError {
        ChainError::Transport("connection refused".into())
    }

    impl Blocks for Fake {
        fn tip(&self) -> Result<u32, ChainError> {
            self.chain.tip()
        }
        fn hash(&self, height: u32) -> Result<BlockHash, ChainError> {
            self.chain.hash(height)
        }
        fn block(&self, hash: &BlockHash) -> Result<Block, ChainError> {
            self.time.set(self.time.get() + self.slow.get());
            match &*self.no_block.borrow() {
                Some(e) => Err(e.clone()),
                None => self.chain.block(hash),
            }
        }
    }

    impl Nodes for Fake {
        fn knows(&self, _: &OutPoint) -> Result<bool, ChainError> {
            self.knows.get().ok_or_else(away)
        }
        fn send(&self, tx: &Transaction) -> Result<Txid, ChainError> {
            if !self.takes.get() {
                return Err(ChainError::Rpc {
                    code: -26,
                    message: "min relay fee not met".into(),
                });
            }
            self.did.borrow_mut().push("sent");
            self.knows.set(Some(true));
            Ok(tx.compute_txid())
        }
        fn lnd(&self) -> Result<String, String> {
            if !self.late.get() {
                self.change_chain();
            }
            Ok(self.lnd.get().into())
        }
        fn abandon_waiting(&self, _: OutPoint) -> Result<bool, String> {
            let waits = self.waits.get().ok_or("connection refused")?;
            if self.late.get() {
                self.change_chain();
            }
            if waits {
                self.did.borrow_mut().push("abandoned");
                self.waits.set(Some(false));
            }
            Ok(waits)
        }
    }

    const ASKED: u64 = 1_000_000;

    fn open() -> Intent {
        Intent::Open(intent())
    }

    fn ours() -> Transaction {
        tx(&[1, 2], 2_000_000)
    }

    /// The first output of `tx`: a channel's, or what a mix goes on with.
    fn first_of(tx: &Transaction) -> OutPoint {
        OutPoint {
            txid: tx.compute_txid(),
            vout: 0,
        }
    }

    fn funding() -> OutPoint {
        first_of(&ours())
    }

    fn inputs(tx: &Transaction) -> Vec<OutPoint> {
        tx.input.iter().map(|input| input.previous_output).collect()
    }

    /// A journal with `intent`, whose round has come past `stages` and runs.
    fn running_for(wallet: &Path, intent: Intent, stages: &[Stage<'_>]) -> Journal {
        let journal = Journal::open(wallet).unwrap();
        let (id, opens) = (intent.id().clone(), matches!(intent, Intent::Open(_)));
        journal.admit(intent, &limits(1, 3), ASKED).unwrap();
        journal.runs(&id);
        for stage in stages {
            // Not before the round itself is in the journal.
            assert!(note(&journal, &id, *stage, || ASKED).is_err());
        }
        assert!(opens_on(&journal, &id, "A".into()).is_err());
        journal
            .update(&id, |e| e.round = Some(Round::new(0)))
            .unwrap();
        // Nor is the peer asked before it says on which node.
        if opens {
            if let Some(asking) = stages.first() {
                assert!(note(&journal, &id, *asking, || ASKED).is_err());
            }
            opens_on(&journal, &id, "A".into()).unwrap();
        }
        for stage in stages {
            note(&journal, &id, *stage, || ASKED).unwrap();
        }
        journal
    }

    fn running(wallet: &Path, stages: &[Stage<'_>]) -> Journal {
        running_for(wallet, open(), stages)
    }

    /// The same once the daemon was stopped there and has started again.
    fn stopped_in(wallet: &Path, intent: Intent, stages: &[Stage<'_>]) -> Journal {
        drop(running_for(wallet, intent, stages));
        Journal::open(wallet).unwrap()
    }

    fn stopped_after(wallet: &Path, stages: &[Stage<'_>]) -> Journal {
        stopped_in(wallet, open(), stages)
    }

    /// The state of the only request there is.
    fn state(journal: &Journal) -> State {
        let ids = [open(), rounds(mix_example())].map(|intent| intent.id().clone());
        let entry = ids.iter().find_map(|id| journal.get(id));
        entry.unwrap().state
    }

    /// One look at whatever is open, by a follower that has just started.
    fn look(journal: &Journal, wallet: &Path, nodes: &Fake, now: u64) -> State {
        Follower::new(journal, wallet).look(&journal.to_follow(), nodes, &|| now);
        state(journal)
    }

    fn claims_file(wallet: &Path) -> PathBuf {
        PathBuf::from(format!("{}.claims", wallet.display()))
    }

    /// The coins that a round started now would leave alone.
    fn held(wallet: &Path) -> HashSet<OutPoint> {
        Claims::open(wallet).unwrap().held_by_others().unwrap()
    }

    /// The coins held for `id`, for three days from now.
    fn held_for(wallet: &Path, id: &IntentId) -> HashSet<OutPoint> {
        let text = std::fs::read_to_string(claims_file(wallet)).unwrap_or_default();
        let long = unix_now() + 3 * 24 * 3_600 - 600;
        text.lines()
            .filter_map(|line| line.strip_prefix("coin "))
            .map(|line| line.split(' ').collect::<Vec<_>>())
            .filter(|claim| claim[1] == id.holder() && claim[2].parse::<u64>().unwrap() > long)
            .map(|claim| claim[0].parse().unwrap())
            .collect()
    }

    /// The coins `ours` spends.
    fn spent() -> HashSet<OutPoint> {
        inputs(&ours()).into_iter().collect()
    }

    fn manner(avoid_used: bool) -> Manner {
        Manner {
            makers: 3,
            min_makers: 2,
            wait: 15,
            fee_rate: Some(2),
            max_maker_fee: Some(700),
            allow_bondless_fees: false,
            strict_routes: true,
            avoid_used,
        }
    }

    fn funds(tx: &Transaction) -> Stage<'_> {
        Stage::Broadcasting {
            tx,
            funding: Some(funding()),
            kept: None,
        }
    }

    /// The stages of a channel's round whose transaction may be out.
    fn all(tx: &Transaction) -> [Stage<'_>; 3] {
        let funding = funding();
        [
            Stage::AskingPeer { funding },
            Stage::PeerSigned { funding },
            funds(tx),
        ]
    }

    /// The last stage of a mix's round.
    fn mixes(tx: &Transaction) -> Stage<'_> {
        Stage::Broadcasting {
            tx,
            funding: None,
            kept: Some(first_of(tx)),
        }
    }

    #[test]
    fn a_round_that_ended_leaves_its_request_open_unless_its_peer_was_never_asked() {
        let tx = ours();
        let [asked, signed, sent] = all(&tx);
        let mix = || rounds(mix_example());
        for (intent, stages, left) in [
            (open(), vec![], State::Failed),
            (open(), vec![asked], State::Accepted),
            (open(), vec![asked, signed], State::PendingChannel),
            (open(), vec![asked, signed, sent], State::Broadcast),
            (mix(), vec![], State::Failed),
            (mix(), vec![mixes(&tx)], State::Broadcast),
        ] {
            let wallet = wallet("ended");
            let id = intent.id().clone();
            let journal = running_for(&wallet, intent, &stages);
            // Nobody but the round looks after it while that runs.
            assert!(journal.to_follow().is_empty());
            stopped(&journal, &wallet, &id, "the makers went away").unwrap();
            journal.ran();
            assert_eq!(state(&journal), left);
            let open = usize::from(left != State::Failed);
            assert_eq!(journal.to_follow().len(), open);
            let nodes = Fake::new();
            let (ends, did) = match left {
                State::Failed => (left, vec![]),
                State::Broadcast => (left, vec!["sent"]),
                _ => (State::Failed, vec!["abandoned"]),
            };
            assert_eq!(look(&journal, &wallet, &nodes, ASKED), ends);
            assert_eq!(nodes.did(), did);
            // What is told in the end is why the round ended, not what was done about it.
            if ends == State::Failed {
                let line = told(&journal, &id).0;
                assert_eq!(line["reason"], "the makers went away");
            }
            done(&wallet);
        }
    }

    #[test]
    fn stopped_before_the_peer_was_asked_nothing_is_left_to_do() {
        let wallet = wallet("before");
        let journal = stopped_after(&wallet, &[]);
        let nodes = Fake::new();
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Failed);
        assert!(nodes.did().is_empty());
        done(&wallet);
    }

    #[test]
    fn a_channel_whose_transaction_was_never_signed_is_let_go_and_only_then_has_it_failed() {
        let wallet = wallet("unsigned");
        let funding = funding();
        let stages = [Stage::AskingPeer { funding }, Stage::PeerSigned { funding }];
        let journal = stopped_after(&wallet, &stages);
        let nodes = Fake::new();
        // The Bitcoin node does not say whether somebody has the transaction after all, or the LND node is away: the
        // word has to wait, since the channel is still there.
        for (knows, waits) in [(None, Some(true)), (Some(false), None)] {
            nodes.knows.set(knows);
            nodes.waits.set(waits);
            let left = look(&journal, &wallet, &nodes, u64::MAX);
            assert_eq!(left, State::PendingChannel);
            assert!(nodes.did().is_empty());
        }
        nodes.waits.set(Some(true));
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Failed);
        assert_eq!(nodes.did(), ["abandoned"]);
        done(&wallet);

        // The round let it go itself before it stopped: it was there, so it cannot turn up again.
        let wallet = self::wallet("gone");
        let journal = stopped_after(&wallet, &stages);
        let nodes = Fake::new();
        nodes.waits.set(Some(false));
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Failed);
        done(&wallet);
    }

    #[test]
    fn only_the_node_that_has_the_channel_can_say_that_it_is_gone() {
        let funding = funding();
        let unsigned = [Stage::AskingPeer { funding }, Stage::PeerSigned { funding }];
        for (stages, open, over) in [
            (&unsigned[..], State::PendingChannel, State::Failed),
            (&all(&ours()), State::Broadcast, State::Conflicted),
        ] {
            let wallet = wallet("other_node");
            let journal = stopped_after(&wallet, stages);
            let nodes = Fake::new();
            nodes.chain.mine(vec![crate::scan::tests::tx(&[2, 9], 1)]);
            nodes.chain.mine(vec![]);
            nodes.chain.mine(vec![]);
            // Started again with another LND node, which knows of no such channel.
            nodes.lnd.set("B");
            nodes.waits.set(Some(false));
            assert_eq!(look(&journal, &wallet, &nodes, u64::MAX), open);
            nodes.lnd.set("A");
            nodes.waits.set(Some(true));
            assert_eq!(look(&journal, &wallet, &nodes, u64::MAX), over);
            assert_eq!(nodes.did(), ["abandoned"]);
            done(&wallet);
        }
    }

    #[test]
    fn a_channel_that_may_still_turn_up_is_waited_for() {
        let wallet = wallet("late");
        let asked = Stage::AskingPeer { funding: funding() };
        let journal = stopped_after(&wallet, &[asked]);
        let round = journal.get(&intent().id).unwrap().round.unwrap();
        assert_eq!(round.asked, Some((funding(), ASKED)));
        let nodes = Fake::new();
        nodes.waits.set(Some(false));
        assert_eq!(look(&journal, &wallet, &nodes, ASKED + 1), State::Accepted);
        // Its peer signed late, and there it is.
        nodes.waits.set(Some(true));
        assert_eq!(look(&journal, &wallet, &nodes, ASKED + 60), State::Failed);
        assert_eq!(nodes.did(), ["abandoned"]);
        done(&wallet);

        let wallet = self::wallet("never");
        let journal = stopped_after(&wallet, &[asked]);
        let nodes = Fake::new();
        nodes.waits.set(Some(false));
        let over = ASKED + FUNDING_WINDOW.as_secs();
        assert_eq!(look(&journal, &wallet, &nodes, over - 1), State::Accepted);
        assert_eq!(look(&journal, &wallet, &nodes, over), State::Failed);
        assert!(nodes.did().is_empty());
        done(&wallet);
    }

    #[test]
    fn a_round_comes_to_its_broadcast_before_the_deadlines_last_minute_or_never() {
        let tx = ours();
        let [asked, signed, sent] = all(&tx);
        // Not with a transaction that is not the channel's, or that pays a mix nothing, either: it could not be read
        // back at the next start.
        let another = crate::scan::tests::tx(&[3], 5);
        let nothing = Stage::Broadcasting {
            tx: &tx,
            funding: None,
            kept: None,
        };
        let mix = rounds(mix_example());
        for (intent, stages, sent, wrong, before) in [
            (
                open(),
                vec![asked, signed],
                sent,
                funds(&another),
                "pending_channel",
            ),
            (mix, vec![], mixes(&tx), nothing, "accepted"),
        ] {
            let wallet = wallet("clock");
            let journal = running_for(&wallet, intent.clone(), &stages);
            let id = intent.id();
            let was = journal.get(id);
            let last_minute = intent.broadcast_by();
            for late in [last_minute, last_minute + 60, u64::MAX] {
                let refused = note(&journal, id, sent, || late).unwrap_err();
                assert!(refused.contains("before the deadline"), "{refused}");
            }
            assert!(note(&journal, id, wrong, || ASKED).is_err());
            assert_eq!(journal.get(id), was);
            assert!(journal.unsure().is_empty());
            // Nor once somebody was told after the deadline that it did not come to it, though the clock is set back
            // then.
            let back = self::wallet("back");
            let told_late = running_for(&back, intent.clone(), &stages);
            assert_eq!(told_at(&told_late, id, last_minute).0["state"], before);
            let refused = note(&told_late, id, sent, || ASKED).unwrap_err();
            assert!(refused.contains("before the deadline"), "{refused}");
            // Between the look at the clock and the write nobody is told anything: an earlier state told after the
            // deadline is the last word.
            std::thread::scope(|scope| {
                let (tell, line) = mpsc::channel();
                let journal = &journal;
                let clock = || {
                    let tell = tell.clone();
                    scope.spawn(move || tell.send(told(journal, id).0).unwrap());
                    let early = line.recv_timeout(Duration::from_millis(200));
                    assert!(early.is_err(), "{early:?}");
                    last_minute - 1
                };
                note(journal, id, sent, clock).unwrap();
                assert_eq!(line.recv().unwrap()["state"], "broadcast");
            });
            done(&wallet);
            done(&back);
        }
    }

    #[test]
    fn a_transaction_that_may_be_on_the_disk_goes_from_there_before_its_channel_goes() {
        let wallet = wallet("unsure");
        let tx = ours();
        let [asked, signed, sent] = all(&tx);
        let journal = running(&wallet, &[asked, signed]);
        let id = intent().id;
        let stuck = Stuck::new(&wallet, &id);
        assert!(note(&journal, &id, sent, || ASKED).is_err());
        // Why the round ended cannot be written down either.
        assert!(stopped(&journal, &wallet, &id, "the disk is full").is_err());
        journal.ran();
        assert_eq!(told(&journal, &id).0.get("state"), None);
        // The channel stays: started again now, the daemon could find the transaction, and send it.
        let nodes = Fake::new();
        let left = look(&journal, &wallet, &nodes, u64::MAX);
        assert_eq!(left, State::PendingChannel);
        assert!(nodes.did().is_empty());
        drop(stuck);
        assert_eq!(look(&journal, &wallet, &nodes, u64::MAX), State::Failed);
        assert_eq!(nodes.did(), ["abandoned"]);
        assert_eq!(told(&journal, &id).0["reason"], STOPPED);
        done(&wallet);
    }

    #[test]
    fn a_transaction_the_journal_does_not_have_keeps_the_channel_all_the_same() {
        let wallet = wallet("older");
        let funding = funding();
        let stages = [Stage::AskingPeer { funding }, Stage::PeerSigned { funding }];
        let journal = stopped_after(&wallet, &stages);
        let nodes = Fake::new();
        // The request's deadline may be over: what would be told as its state then is that nothing went out.
        let untold = || told(&journal, &intent().id).0.get("state").is_none();
        assert!(untold());
        let stays = |nodes: &Fake| {
            let left = look(&journal, &wallet, nodes, u64::MAX);
            assert_eq!(left, State::PendingChannel);
            assert!(nodes.did().is_empty() && untold());
        };
        // Nothing says so yet, and the channel is still there.
        nodes.waits.set(None);
        look(&journal, &wallet, &nodes, u64::MAX);
        assert!(!untold());
        nodes.waits.set(Some(true));
        // Kept beside the wallet, whole or not.
        let copy = funding_copy(&wallet, &funding.txid);
        for file in [
            copy.clone(),
            PathBuf::from(format!("{}.new", copy.display())),
        ] {
            std::fs::write(&file, "a transaction").unwrap();
            stays(&nodes);
            std::fs::remove_file(&file).unwrap();
        }
        // Or out already.
        nodes.knows.set(Some(true));
        stays(&nodes);
        nodes.knows.set(Some(false));
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Failed);
        done(&wallet);
    }

    #[test]
    fn a_transaction_that_may_be_out_is_sent_until_it_confirms_and_its_channel_stays() {
        let wallet = wallet("sent");
        let tx = ours();
        let journal = stopped_after(&wallet, &all(&tx));
        let nodes = Fake::new();
        let open = |nodes: &Fake, did: &[&str]| {
            let left = look(&journal, &wallet, nodes, u64::MAX);
            assert_eq!(left, State::Broadcast);
            assert_eq!(nodes.did(), did);
        };
        // The node is away or does not take it: another time, then.
        nodes.knows.set(None);
        open(&nodes, &[]);
        nodes.knows.set(Some(false));
        nodes.takes.set(false);
        open(&nodes, &[]);
        nodes.takes.set(true);
        open(&nodes, &["sent"]);
        let copy = funding_copy(&wallet, &tx.compute_txid());
        let kept = std::fs::read_to_string(copy).unwrap();
        assert_eq!(kept.trim_end(), serialize_hex(&tx));
        // It has it now, and nothing else is to do until it confirms. Dropped from the mempool, it is sent again.
        open(&nodes, &[]);
        nodes.knows.set(Some(false));
        open(&nodes, &["sent"]);
        // In a block, but not deep enough yet: that block can still go, and then it is sent again.
        nodes.chain.mine(vec![tx.clone()]);
        nodes.chain.mine(vec![]);
        open(&nodes, &[]);
        nodes.chain.reorg(2);
        nodes.knows.set(Some(false));
        open(&nodes, &["sent"]);
        nodes.chain.mine(vec![tx.clone()]);
        nodes.chain.mine(vec![]);
        open(&nodes, &[]);
        nodes.chain.mine(vec![]);
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Confirmed);
        assert!(nodes.did().is_empty() && journal.to_follow().is_empty());
        done(&wallet);
    }

    #[test]
    fn what_was_given_up_is_never_sent_again() {
        let wallet = wallet("given_up");
        let journal = stopped_after(&wallet, &all(&ours()));
        let nodes = Fake::new();
        let conflict = || {
            nodes.chain.mine(vec![crate::scan::tests::tx(&[2, 9], 1)]);
            nodes.chain.mine(vec![]);
            nodes.chain.mine(vec![]);
        };
        conflict();
        // The disk may have it by now, or not. The channel stays until that is known, and nothing is sent.
        let stuck = Stuck::new(&wallet, &intent().id);
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Broadcast);
        nodes.chain.reorg(3);
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Broadcast);
        assert!(nodes.did().is_empty());
        drop(stuck);
        // The daemon is stopped before it knows whether the channel is gone, and then the conflict is.
        conflict();
        nodes.waits.set(None);
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Broadcast);
        drop(journal);
        nodes.chain.reorg(3);
        let journal = Journal::open(&wallet).unwrap();
        // Whoever asked may have sent it, and nothing stands against it now. If the channel is still there, it stays.
        nodes.waits.set(Some(true));
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Broadcast);
        // It has confirmed, even.
        for block in [vec![ours()], vec![], vec![]] {
            nodes.chain.mine(block);
        }
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Broadcast);
        // Another conflict, which is not deep enough yet, and then is. The channel was gone all along.
        nodes.chain.reorg(3);
        let other = crate::scan::tests::tx(&[1, 8], 1);
        nodes.chain.mine(vec![other.clone()]);
        nodes.chain.mine(vec![]);
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Broadcast);
        nodes.chain.mine(vec![]);
        nodes.waits.set(Some(false));
        assert!(nodes.did().is_empty());
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Conflicted);
        assert!(nodes.did().is_empty());
        let line = told(&journal, &intent().id).0;
        let reason = line["reason"].as_str().unwrap();
        assert!(reason.contains("3 confirmation(s) deep"), "{reason}");
        assert!(reason.contains(&other.compute_txid().to_string()));
        done(&wallet);
    }

    #[test]
    fn a_transaction_that_is_in_the_chain_already_is_kept_too_if_it_can_be() {
        for can in [true, false] {
            let wallet = wallet("mined");
            let tx = ours();
            let journal = stopped_after(&wallet, &all(&tx));
            let copy = funding_copy(&wallet, &tx.compute_txid());
            let in_the_way = PathBuf::from(format!("{}.new", copy.display()));
            if !can {
                std::fs::create_dir(&in_the_way).unwrap();
            }
            let nodes = Fake::new();
            nodes.chain.mine(vec![tx]);
            nodes.chain.mine(vec![]);
            nodes.chain.mine(vec![]);
            assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Confirmed);
            assert_eq!(copy.is_file(), can);
            if !can {
                std::fs::remove_dir(&in_the_way).unwrap();
            }
            done(&wallet);
        }
    }

    #[test]
    fn it_is_not_sent_before_it_is_kept_beside_the_wallet() {
        let wallet = wallet("unkept");
        let tx = ours();
        let journal = stopped_after(&wallet, &all(&tx));
        let nodes = Fake::new();
        let mut follower = Follower::new(&journal, &wallet);
        let entry = journal.get(&intent().id).unwrap();
        let copy = funding_copy(&wallet, &tx.compute_txid());
        let in_the_way = PathBuf::from(format!("{}.new", copy.display()));
        std::fs::create_dir(&in_the_way).unwrap();
        let why = follower.look_at(&entry, &nodes, &|| ASKED).unwrap_err();
        assert!(why.contains("could not be kept"), "{why}");
        assert!(nodes.did().is_empty() && !copy.exists());
        std::fs::remove_dir(&in_the_way).unwrap();
        assert_eq!(follower.look_at(&entry, &nodes, &|| ASKED), Ok(()));
        assert_eq!(nodes.did(), ["sent"]);
        assert!(copy.is_file());
        // A file that is there may be one whose name never reached the disk. A daemon that has not kept it itself does
        // so, also when somebody else has sent the transaction.
        std::fs::write(&copy, "half").unwrap();
        assert_eq!(follower.look_at(&entry, &nodes, &|| ASKED), Ok(()));
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), "half");
        let mut next = Follower::new(&journal, &wallet);
        assert_eq!(next.look_at(&entry, &nodes, &|| ASKED), Ok(()));
        let kept = std::fs::read_to_string(&copy).unwrap();
        assert_eq!(kept.trim_end(), serialize_hex(&tx));
        assert!(nodes.did().is_empty());
        done(&wallet);
    }

    #[test]
    fn it_is_sent_even_when_the_node_cannot_show_every_block() {
        let wallet = wallet("pruned");
        let tx = ours();
        let journal = stopped_after(&wallet, &all(&tx));
        let nodes = Fake::new();
        let mut follower = Follower::new(&journal, &wallet);
        let entry = journal.get(&intent().id).unwrap();
        // It does not answer at all: nothing else is asked of it.
        *nodes.no_block.borrow_mut() = Some(away());
        let why = follower.look_at(&entry, &nodes, &|| ASKED).unwrap_err();
        assert!(why.contains("connection refused"), "{why}");
        assert!(nodes.did().is_empty());
        *nodes.no_block.borrow_mut() = Some(ChainError::Rpc {
            code: -1,
            message: "Block not available (pruned data)".into(),
        });
        nodes.takes.set(false);
        let why = follower.look_at(&entry, &nodes, &|| ASKED).unwrap_err();
        assert!(
            why.contains("pruned data") && why.contains("relay fee"),
            "{why}"
        );
        nodes.takes.set(true);
        let why = follower.look_at(&entry, &nodes, &|| ASKED).unwrap_err();
        assert!(why.contains("pruned data"), "{why}");
        assert_eq!(nodes.did(), ["sent"]);
        assert_eq!(state(&journal), State::Broadcast);
        done(&wallet);
    }

    #[test]
    fn trouble_with_one_request_does_not_keep_the_others_waiting() {
        let wallet = wallet("two");
        let tx = ours();
        let journal = running(&wallet, &all(&tx));
        journal.ran();
        let second = other('2').id().clone();
        journal.admit(other('2'), &limits(2, 0), ASKED).unwrap();
        let asked = Round {
            lnd: Some("A".into()),
            asked: Some((OutPoint::null(), ASKED)),
            ..Round::new(0)
        };
        journal.update(&second, |e| e.round = Some(asked)).unwrap();
        let nodes = Fake::new();
        *nodes.no_block.borrow_mut() = Some(away());
        let mut follower = Follower::new(&journal, &wallet);
        follower.look(&journal.to_follow(), &nodes, &|| ASKED);
        assert_eq!(state(&journal), State::Broadcast);
        assert_eq!(nodes.did(), ["abandoned"]);
        assert_eq!(journal.get(&second).unwrap().state, State::Failed);
        // It is said once, and again only when it was over in between.
        assert!(follower.said.0[&intent().id].contains("connection refused"));
        *nodes.no_block.borrow_mut() = None;
        follower.look(&journal.to_follow(), &nodes, &|| ASKED);
        assert!(follower.said.0.is_empty());
        done(&wallet);
    }

    #[test]
    fn the_coins_of_a_transaction_that_may_be_out_are_held_until_the_last_word() {
        let wallet = wallet("hold");
        let (tx, id) = (ours(), intent().id);
        // Its round still waits for the Bitcoin node, longer perhaps than it holds them itself.
        let journal = running(&wallet, &all(&tx));
        let mut keeper = Keeper::new(&journal, &wallet);
        // They cannot be: the transaction is sent all the same.
        std::fs::write(claims_file(&wallet), "not a claim\n").unwrap();
        keeper.look();
        assert!(keeper.unheld.0[&id].contains("could not be held"));
        std::fs::remove_file(claims_file(&wallet)).unwrap();
        // A maker of the same round holds one of them. That one is held beside it, and stays held when that ends.
        let maker = Claims::open(&wallet).unwrap();
        assert!(
            maker
                .hold_until(&inputs(&tx)[..1], unix_now() + 60)
                .unwrap()
        );
        keeper.look();
        assert!(keeper.unheld.0.is_empty());
        assert_eq!(held_for(&wallet, &id), spent());
        maker.release_all().unwrap();
        assert_eq!(held(&wallet), spent());
        journal.ran();
        // One block is not the last word yet.
        let nodes = Fake::new();
        nodes.chain.mine(vec![tx]);
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Broadcast);
        keeper.look();
        assert_eq!(held(&wallet), spent());
        // They are let go with it, and whoever was slower than that does not hold them again.
        let open = journal.at_stake();
        nodes.chain.mine(vec![]);
        nodes.chain.mine(vec![]);
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Confirmed);
        assert!(held(&wallet).is_empty());
        keeper.hold(&open);
        assert!(held(&wallet).is_empty());
        keeper.look();
        assert!(held(&wallet).is_empty() && keeper.unheld.0.is_empty());
        done(&wallet);
    }

    #[test]
    fn a_transactions_coins_are_held_before_it_is_written_down() {
        let tx = ours();
        let [asked, signed, sent] = all(&tx);
        let kept = first_of(&tx);
        for (intent, stages, sent, kept) in [
            (open(), vec![asked, signed], sent, None),
            (rounds(mix_example()), vec![], mixes(&tx), Some(kept)),
        ] {
            let wallet = wallet("ahead");
            let journal = running_for(&wallet, intent.clone(), &stages);
            let id = intent.id();
            // The daemon may be killed right after the write. What is held when that fails was held before it.
            let stuck = Stuck::new(&wallet, id);
            assert!(reached(&journal, &wallet, id, sent, || ASKED).is_err());
            let coins: HashSet<_> = spent().into_iter().chain(kept).collect();
            assert_eq!(held_for(&wallet, id), coins);
            drop(stuck);
            // So nothing went out, and they are let go in the end.
            journal.settle(id).unwrap();
            stopped(&journal, &wallet, id, "the disk was full").unwrap();
            journal.ran();
            assert_eq!(
                look(&journal, &wallet, &Fake::new(), u64::MAX),
                State::Failed
            );
            assert!(held(&wallet).is_empty());
            done(&wallet);
        }
    }

    #[test]
    fn coins_that_could_not_be_let_go_are_let_go_later() {
        let wallet = wallet("release");
        let (tx, id) = (ours(), intent().id);
        let journal = running(&wallet, &all(&tx));
        let mut keeper = Keeper::new(&journal, &wallet);
        keeper.look();
        journal.ran();
        // The claims file cannot be written while this is there. The last word does not wait for that.
        let in_the_way = PathBuf::from(format!("{}.new", claims_file(&wallet).display()));
        std::fs::create_dir(&in_the_way).unwrap();
        let nodes = Fake::new();
        nodes.chain.mine(vec![tx]);
        nodes.chain.mine(vec![]);
        nodes.chain.mine(vec![]);
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Confirmed);
        keeper.look();
        assert_eq!(held(&wallet), spent());
        assert!(keeper.unreleased.0[&id].contains("still held"));
        std::fs::remove_dir(&in_the_way).unwrap();
        keeper.look();
        assert!(held(&wallet).is_empty());
        keeper.look();
        assert!(keeper.unreleased.0.is_empty());
        done(&wallet);
    }

    #[test]
    fn the_keeper_writes_again_what_could_not_be_written() {
        let wallet = wallet("settle");
        let journal = Journal::open(&wallet).unwrap();
        journal.admit(open(), &limits(1, 0), ASKED).unwrap();
        let mut keeper = Keeper::new(&journal, &wallet);
        let id = intent().id;
        let stuck = Stuck::new(&wallet, &id);
        assert!(stopped(&journal, &wallet, &id, "no makers").is_err());
        keeper.look();
        assert_eq!(journal.unsure(), std::slice::from_ref(&id));
        assert!(keeper.unwritten.0[&id].contains("could not be written"));
        drop(stuck);
        keeper.look();
        assert!(journal.unsure().is_empty());
        keeper.look();
        assert!(keeper.unwritten.0.is_empty());
        done(&wallet);
    }

    #[test]
    fn before_a_round_starts_every_coin_another_request_needs_is_held() {
        let wallet = wallet("start");
        let tx = ours();
        // That was some time ago: nobody holds its coins any more.
        let journal = stopped_after(&wallet, &all(&tx));
        // Two mixes wait to start from a coin, and one of those the transaction spends. Their ids come first.
        let mut waiting = Vec::new();
        for (id, coin) in [("1", "01"), ("2", "05")] {
            let mut request = remix_example();
            request["intent_id"] = format!("00000000-0000-4000-8000-00000000000{id}").into();
            request["outpoint"] = format!("{}:0", coin.repeat(32)).into();
            let mix = rounds(request);
            waiting.push(mix.id().clone());
            journal.admit(mix, &limits(1, 3), ASKED).unwrap();
        }
        std::fs::write(claims_file(&wallet), "not a claim\n").unwrap();
        let why = hold_all(&journal, &wallet).unwrap_err();
        assert!(why.contains("could not be held"), "{why}");
        std::fs::remove_file(claims_file(&wallet)).unwrap();
        // A coin that a request only waits for is left to whoever holds it already.
        let first = Claims::open(&wallet).unwrap();
        let coins = journal.get(&waiting[1]).unwrap().coins();
        assert!(first.hold_until(&coins, unix_now() + 600).unwrap());
        assert_eq!(hold_all(&journal, &wallet), Ok(()));
        assert_eq!(held_for(&wallet, &intent().id), spent());
        assert!(waiting.iter().all(|id| held_for(&wallet, id).is_empty()));
        first.release_all().unwrap();
        assert_eq!(hold_all(&journal, &wallet), Ok(()));
        assert!(held_for(&wallet, &waiting[0]).is_empty());
        assert_eq!(
            held_for(&wallet, &waiting[1]),
            coins.into_iter().collect::<HashSet<_>>()
        );
        // The other requests are as they were, for the follower.
        assert_eq!(state(&journal), State::Broadcast);
        // The daemon stops right after the last word of one, and starts again.
        journal
            .update(&waiting[1], |entry| entry.state = State::Failed)
            .unwrap();
        assert_eq!(held(&wallet).len(), 3);
        release_finished(&journal, &wallet).unwrap();
        assert_eq!(held(&wallet), spent());
        done(&wallet);
    }

    #[test]
    fn no_round_starts_over_the_limits_or_while_coins_cannot_be_held() {
        let open = Entry::new(open(), ASKED);
        let mix = Entry::new(rounds(mix_example()), ASKED);
        let now = intent().deadline_unix - 1_000;
        let start = |entry: &Entry, limits: Limits| may_start(entry, &limits, 60, &Ok(()), now);
        assert_eq!(start(&open, limits(1, 3)), Ok(None));
        assert_eq!(start(&mix, limits(1, 3)), Ok(None));
        // The daemon was started again with lower ones.
        let small = Limits {
            max_capacity_sat: 1_999_999,
            ..limits(1, 3)
        };
        let cheap = Limits {
            max_fee_sat: 2_999,
            ..limits(1, 3)
        };
        for (entry, lowered, why) in [
            (&open, small, "limit of 1999999 sat"),
            (&open, cheap, "limit of 2999 sat"),
            (&open, limits(0, 3), "opens no channel"),
            (&mix, cheap, "limit of 2999 sat"),
            (&mix, limits(1, 0), "runs no mix"),
        ] {
            let refused = start(entry, lowered).unwrap_err();
            assert!(refused.contains(why), "{refused}");
        }
        assert_eq!(start(&mix, small), Ok(None));
        // Told after its deadline that nothing had gone out, whoever asked goes by that, whatever the clock says now.
        let late = |entry: &Entry| Entry {
            late: true,
            ..entry.clone()
        };
        let why = start(&late(&open), limits(1, 3)).unwrap_err();
        assert!(why.contains("deadline"), "{why}");
        assert_eq!(
            start(&late(&mix), limits(1, 3)),
            Err("deadline".to_string())
        );
        // Whoever asked for a channel is told at once, and a mix waits.
        let unheld = Err("a full disk".to_string());
        let start = |entry, now| may_start(entry, &limits(1, 3), 60, &unheld, now);
        assert_eq!(start(&open, now), Err("a full disk".to_string()));
        assert_eq!(start(&mix, now), Ok(Some("a full disk".to_string())));
        // But only for as long as a round of it could still be out in time.
        let last = mix.intent.broadcast_by() - 60 - 300;
        assert_eq!(start(&mix, last), Ok(Some("a full disk".to_string())));
        assert_eq!(start(&mix, last + 1), Err("deadline".to_string()));
    }

    /// The options of a daemon on a new wallet at `wallet`, whose Bitcoin node is to be at `node`.
    fn session(wallet: &Path, node: &str) -> Session {
        let secret = |path: &Path, text: &str| {
            let mut options = std::fs::File::options();
            let new = options.write(true).create_new(true).mode(0o600).open(path);
            new.unwrap().write_all(text.as_bytes()).unwrap();
        };
        let password = format!("{:016x}", random_u64());
        let password_file = wallet.with_file_name("password");
        secret(&password_file, &password);
        let file = WalletFile::generate(Network::Regtest, 12, 0).unwrap();
        write_new(wallet, &file.seal(&password).unwrap()).unwrap();
        let given = [
            ["--wallet", wallet.to_str().unwrap()],
            ["--password-file", password_file.to_str().unwrap()],
            ["--rpc-url", node],
            ["--rpc-user", "nobody"],
            ["--rpc-password-file", password_file.to_str().unwrap()],
            ["--relays", "ws://127.0.0.1:1"],
        ];
        let given: Vec<String> = given.iter().flatten().map(ToString::to_string).collect();
        let args = Args::parse(&given, &session::options(), &session::FLAGS).unwrap();
        Session::open(args).unwrap()
    }

    #[test]
    fn no_address_of_a_request_is_made_again_once_the_claims_file_is_lost() {
        let wallet = wallet("counted");
        let journal = Journal::open(&wallet).unwrap();
        let file = WalletFile::generate(Network::Regtest, 12, 0).unwrap();
        let fresh = || PitWallet::new(&file.seed().unwrap(), Pit::Tr0).unwrap();
        let next = || {
            let claims = Claims::open(&wallet).unwrap();
            let next = claims.fresh_address_indexed(&mut fresh(), 0, false);
            next.unwrap().0
        };
        assert_eq!((next(), next()), (0, 1));
        let (id, other): (IntentId, IntentId) = (
            "00000000-0000-4000-8000-000000000001".parse().unwrap(),
            "00000000-0000-4000-8000-000000000002".parse().unwrap(),
        );
        let own = |index, of| OwnAddress {
            pit: Pit::Tr0,
            index,
            address: fresh().peek_address(0, false, of).unwrap().to_string(),
        };
        journal.issue(&id, own(1, 1), ASKED).unwrap();
        std::fs::remove_file(claims_file(&wallet)).unwrap();
        count_addresses(&journal, &wallet, &file).unwrap();
        assert_eq!(next(), 2);
        // What the file knows of others stays.
        count_addresses(&journal, &wallet, &file).unwrap();
        assert_eq!(next(), 3);
        // The daemon counts them at its start, and holds what its open requests need.
        let mix = rounds(remix_example());
        journal.admit(mix.clone(), &limits(1, 3), ASKED).unwrap();
        let coins = journal.get(mix.id()).unwrap().coins();
        std::fs::remove_file(claims_file(&wallet)).unwrap();
        settle_in(&journal, &wallet, &file).unwrap();
        assert_eq!(held_for(&wallet, mix.id()), HashSet::from_iter(coins));
        assert_eq!(held(&wallet).len(), 1);
        assert_eq!(next(), 2);
        // A place that is not the address's says nothing.
        journal.issue(&other, own(9, 8), ASKED).unwrap();
        let why = count_addresses(&journal, &wallet, &file).unwrap_err();
        assert!(why.contains("which it is not"), "{why}");
        assert_eq!(next(), 3);
        done(&wallet);
    }

    #[test]
    fn the_daemon_does_not_start_while_it_cannot_hold_what_its_requests_need() {
        let wallet = wallet("start");
        let journal = Journal::open(&wallet).unwrap();
        let file = WalletFile::generate(Network::Regtest, 12, 0).unwrap();
        let mix = rounds(remix_example());
        journal.admit(mix.clone(), &limits(1, 3), ASKED).unwrap();
        // The claims file can be read, but not written: another command could still take the coin.
        let in_the_way = PathBuf::from(format!("{}.new", claims_file(&wallet).display()));
        std::fs::create_dir(&in_the_way).unwrap();
        let why = settle_in(&journal, &wallet, &file).unwrap_err();
        assert!(why.contains(&mix.id().to_string()), "{why}");
        assert!(held(&wallet).is_empty());
        std::fs::remove_dir(&in_the_way).unwrap();
        settle_in(&journal, &wallet, &file).unwrap();
        assert_eq!(held(&wallet).len(), 1);
        done(&wallet);
    }

    #[test]
    fn what_cannot_run_is_told_so_and_a_mix_that_waits_holds_nobody_up() {
        let wallet = wallet("lowered");
        let journal = Arc::new(Journal::open(&wallet).unwrap());
        // Its node is away, which a mix waits for.
        let mut waits = mix_example();
        waits["deadline_unix"] = (unix_now() + 24 * 3600).into();
        let waits = rounds(waits);
        // The time of this one is over.
        let mut over = remix_example();
        over["intent_id"] = "00000000-0000-4000-8000-000000000001".into();
        let over = rounds(over);
        // The daemon was started again with a lower limit than this channel was taken on with. The next one is within
        // it, so its round starts, and ends at the node that is not there.
        let mut small = open().to_json();
        small["intent_id"] = "00000000-0000-4000-8000-000000000002".into();
        small["capacity_sat"] = 1_000_000.into();
        let small = rounds(small);
        for (n, intent) in [&waits, &over, &open(), &small].into_iter().enumerate() {
            let limits = limits(2, 9);
            journal
                .admit(intent.clone(), &limits, ASKED + n as u64)
                .unwrap();
        }
        let lowered = Limits {
            max_capacity_sat: 1_999_999,
            ..limits(2, 9)
        };
        let accepted = |intent: &Intent| Entry::new(intent.clone(), ASKED).line();
        let session = session(&wallet, "http://127.0.0.1:1");
        let (path, rounds) = (wallet.clone(), Arc::clone(&journal));
        std::thread::spawn(move || {
            run_rounds(&session, &rounds, &lowered, &manner(true), &path);
        });
        let until = Instant::now() + Duration::from_secs(60);
        for (intent, why) in [
            (&open(), "limit of 1999999 sat"),
            (&small, "http://127.0.0.1:1"),
            (&over, "\"deadline\""),
        ] {
            let (id, accepted) = (intent.id(), accepted(intent));
            let (line, last) = loop {
                assert!(Instant::now() < until, "{id} is still {accepted}");
                // Long before its deadline: that is not what this is about.
                if let Some(ended) = journal.line_after(id, Some(&accepted), POLL, || ASKED) {
                    break ended;
                }
            };
            assert!(last && line.contains("\"failed\""), "{line}");
            assert!(line.contains(why), "{line}");
        }
        assert_eq!(told(&journal, waits.id()).0["state"], "accepted");
        done(&wallet);
    }

    #[test]
    fn a_channel_asked_for_while_mixes_are_looked_at_goes_first() {
        let wallet = wallet("between");
        let journal = Arc::new(Journal::open(&wallet).unwrap());
        for last in ["1", "2"] {
            let mut mix = mix_example();
            mix["intent_id"] = format!("00000000-0000-4000-8000-00000000000{last}").into();
            mix["deadline_unix"] = (unix_now() + 24 * 3600).into();
            journal.admit(rounds(mix), &limits(1, 9), ASKED).unwrap();
        }
        let node = TcpListener::bind("127.0.0.1:0").unwrap();
        let session = session(&wallet, &format!("http://{}", node.local_addr().unwrap()));
        // It opens no channel any more, which is said without asking the node.
        let none = limits(0, 9);
        let (path, running) = (wallet.clone(), Arc::clone(&journal));
        std::thread::spawn(move || {
            run_rounds(&session, &running, &none, &manner(true), &path);
        });
        // The node lets the look at the first mix wait, and a channel is asked for meanwhile.
        let first = node.accept().unwrap();
        journal.admit(open(), &limits(1, 9), ASKED).unwrap();
        drop(first);
        let _next = node.accept().unwrap();
        assert_eq!(journal.get(open().id()).unwrap().state, State::Failed);
        done(&wallet);
    }

    /// A Bitcoin node that has every coin it is asked for, six blocks deep, and does `first` before it says so.
    fn rich_node(first: impl Fn() + Send + Sync + 'static) -> String {
        let node = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", node.local_addr().unwrap());
        let first = Arc::new(first);
        std::thread::spawn(move || {
            for stream in node.incoming() {
                let first = Arc::clone(&first);
                std::thread::spawn(move || answer_calls(stream.unwrap(), &*first));
            }
        });
        url
    }

    fn answer_calls(stream: TcpStream, first: &dyn Fn()) {
        let mut stream = BufReader::new(stream);
        loop {
            let mut length = 0;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                if line.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut call = vec![0; length];
            stream.read_exact(&mut call).unwrap();
            let call: Value = serde_json::from_slice(&call).unwrap();
            let result = match call["method"].as_str().unwrap() {
                "getblockchaininfo" => {
                    json!({"chain": "regtest", "blocks": 200, "headers": 200, "initialblockdownload": false})
                }
                "gettxout" => {
                    first();
                    json!({"value": 0.01, "confirmations": 6, "coinbase": false, "scriptPubKey": {"hex": "51"}})
                }
                _ => Value::Null,
            };
            let answer = json!({"id": call["id"], "result": result, "error": null}).to_string();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                answer.len()
            );
            let whole = head + &answer;
            if stream.get_mut().write_all(whole.as_bytes()).is_err() {
                return;
            }
        }
    }

    #[test]
    fn a_mix_starts_no_round_if_something_came_up_while_its_coin_was_looked_at() {
        let channel_comes = |journal: &Journal, _: &IntentId| {
            if journal.get(open().id()).is_some() {
                // The test is over.
                loop {
                    std::thread::park();
                }
            }
            journal.admit(open(), &limits(1, 9), ASKED).unwrap();
        };
        let time_runs_out = |journal: &Journal, id: &IntentId| {
            while !mix::too_late(&journal.get(id).unwrap(), 15, unix_now()) {
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        type Meanwhile = fn(&Journal, &IntentId);
        for (meanwhile, left, ends, why) in [
            (
                channel_comes as Meanwhile,
                24 * 3600,
                open(),
                "opens no channel",
            ),
            // A round needs 315 seconds here and has to be out a minute before the deadline: it could start for three more.
            (
                time_runs_out,
                315 + 60 + 3,
                rounds(remix_example()),
                mix::DEADLINE,
            ),
        ] {
            let wallet = wallet("overtaken");
            let journal = Arc::new(Journal::open(&wallet).unwrap());
            let id = rounds(remix_example()).id().clone();
            let (its, mix_id) = (Arc::clone(&journal), id.clone());
            let node = rich_node(move || meanwhile(&its, &mix_id));
            let session = session(&wallet, &node);
            let mut mix = remix_example();
            mix["deadline_unix"] = (unix_now() + left).into();
            let place = Place {
                pit: Pit::Tr0,
                mixdepth: 1,
                coin: Some(mix["outpoint"].as_str().unwrap().parse().unwrap()),
                rounds: 0,
                next_unix: 0,
            };
            journal.admit(rounds(mix), &limits(1, 9), ASKED).unwrap();
            journal.update(&id, |e| e.place = Some(place)).unwrap();
            // It opens no channel any more, which is said without asking the node.
            let none = limits(0, 9);
            let (path, running) = (wallet.clone(), Arc::clone(&journal));
            std::thread::spawn(move || {
                run_rounds(&session, &running, &none, &manner(true), &path);
            });
            let by = Instant::now() + Duration::from_secs(30);
            let over = || {
                let entry = journal.get(ends.id());
                entry.filter(|entry| entry.state == State::Failed)
            };
            while over().is_none() {
                assert!(Instant::now() < by, "nothing came of it");
                std::thread::sleep(Duration::from_millis(10));
            }
            let reason = over().unwrap().reason.unwrap();
            assert!(reason.contains(why), "{reason}");
            assert!(journal.get(&id).unwrap().round.is_none(), "{why}");
            done(&wallet);
        }
    }

    #[test]
    fn the_wait_between_two_rounds_starts_when_the_coin_is_seen_to_be_deep_enough() {
        let wallet = wallet("gap");
        let mut mix = mix_example();
        mix["gap_secs"] = json!([60, 60]);
        let mix = rounds(mix);
        let id = mix.id().clone();
        let journal = Journal::open(&wallet).unwrap();
        journal.admit(mix, &limits(1, 3), ASKED).unwrap();
        let tx = tx(&[1, 11], 1_000_000);
        let round = Some(Round::new(0));
        journal.update(&id, |e| e.round = round.clone()).unwrap();
        note(&journal, &id, mixes(&tx), || ASKED).unwrap();
        let nodes = Fake::new();
        for block in [vec![tx], vec![], vec![], vec![], vec![]] {
            nodes.chain.mine(block);
        }
        // The node answers slowly: the look ends minutes after it began.
        nodes.slow.set(40);
        let mut follower = Follower::new(&journal, &wallet);
        follower.look(&journal.to_follow(), &nodes, &|| nodes.time.get());
        assert!(nodes.time.get() >= ASKED + 200);
        let place = journal.get(&id).unwrap().place.unwrap();
        assert_eq!((place.rounds, place.next_unix), (1, nodes.time.get() + 60));
        done(&wallet);
    }

    #[test]
    fn a_mix_goes_on_from_the_coin_each_round_paid_until_its_last() {
        let wallet = wallet("mix");
        let mix = rounds(mix_example());
        let id = mix.id().clone();
        let mut journal = Journal::open(&wallet).unwrap();
        journal.admit(mix, &limits(1, 3), ASKED).unwrap();
        let nodes = Fake::new();
        let look = |journal: &Journal, now: u64| {
            Keeper::new(journal, &wallet).look();
            self::look(journal, &wallet, &nodes, now)
        };
        let mut before = journal.get(&id).unwrap().place.unwrap();
        assert_eq!((before.mixdepth, before.coin), (0, None));
        for round in 1..=3_u32 {
            // Not one of its inputs is another round's: that would be a conflict.
            let tx = tx(&[round as u8, 10 + round as u8], 1_000_000);
            let coin = first_of(&tx);
            let now = unix_now();
            journal
                .update(&id, |e| e.round = Some(Round::new(0)))
                .unwrap();
            note(&journal, &id, mixes(&tx), || ASKED).unwrap();
            // The daemon starts again, and sends it: nobody knows whether the round got to that.
            drop(journal);
            journal = Journal::open(&wallet).unwrap();
            nodes.knows.set(Some(false));
            assert_eq!(look(&journal, now), State::Broadcast);
            assert_eq!(nodes.did(), ["sent"]);
            // No channel comes of it, so nothing is kept beside the wallet that says so.
            assert!(!funding_copy(&wallet, &coin.txid).exists());
            let at_stake = inputs(&tx).into_iter().chain([coin]).collect();
            assert!(held_for(&wallet, &id).is_superset(&at_stake));
            // Makers want the coin that a round spends five blocks deep.
            nodes.chain.mine(vec![tx.clone()]);
            for _ in 1..4 {
                nodes.chain.mine(vec![]);
            }
            assert_eq!(look(&journal, now), State::Broadcast);
            nodes.chain.mine(vec![]);
            let state = look(&journal, now);
            let entry = journal.get(&id).unwrap();
            let after = entry.place.unwrap();
            assert_eq!(entry.round, None);
            assert_eq!(
                (after.pit, after.mixdepth, after.coin, after.rounds),
                (Pit::Tr0, before.mixdepth + 1, Some(coin), round)
            );
            assert!((now + 600..=now + 3_600).contains(&after.next_unix));
            if round < 3 {
                assert_eq!(state, State::Confirmed);
                // The coin waits for the next round, and nobody else takes it.
                assert_eq!(look(&journal, now + 10), State::Confirmed);
                assert!(held_for(&wallet, &id).contains(&coin));
            } else {
                assert_eq!(state, State::Done);
                assert!(held(&wallet).is_empty());
            }
            assert!(nodes.did().is_empty());
            before = after;
        }
        assert!(journal.at_stake().is_empty() && journal.waiting().is_empty());
        done(&wallet);
    }

    #[test]
    fn the_mixdepth_after_the_last_is_the_first() {
        let wallet = wallet("around");
        let mut last = mix_example();
        last["from_mixdepth"] = 4.into();
        let tx = ours();
        let journal = stopped_in(&wallet, rounds(last), &[mixes(&tx)]);
        let nodes = Fake::new();
        nodes.chain.mine(vec![tx]);
        for _ in 1..5 {
            nodes.chain.mine(vec![]);
        }
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Confirmed);
        let place = journal.waiting()[0].place.unwrap();
        assert_eq!((place.mixdepth, place.rounds), (0, 1));
        done(&wallet);
    }

    #[test]
    fn a_mix_that_was_stopped_before_its_transaction_was_there_has_failed() {
        let wallet = wallet("nothing");
        let journal = stopped_in(&wallet, rounds(mix_example()), &[]);
        let nodes = Fake::new();
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Failed);
        assert!(nodes.did().is_empty());
        done(&wallet);
    }

    #[test]
    fn a_round_that_another_transaction_undid_ends_a_mix_at_five_blocks() {
        let wallet = wallet("undone");
        let tx = ours();
        let journal = stopped_in(&wallet, rounds(mix_example()), &[mixes(&tx)]);
        let nodes = Fake::new();
        // It has no channel to let go, and no LND node to ask.
        nodes.waits.set(None);
        nodes.chain.mine(vec![crate::scan::tests::tx(&[2, 9], 1)]);
        for _ in 1..4 {
            nodes.chain.mine(vec![]);
        }
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Broadcast);
        nodes.chain.mine(vec![]);
        assert_eq!(look(&journal, &wallet, &nodes, ASKED), State::Conflicted);
        assert!(nodes.did().is_empty());
        done(&wallet);
    }

    #[test]
    fn it_is_found_though_a_reorganisation_put_it_below_the_tip_it_started_at() {
        let nodes = Fake::new();
        for _ in 0..102 {
            nodes.chain.mine(vec![]);
        }
        let round = round_at(nodes.tip().unwrap());
        nodes.chain.reorg(99);
        nodes.chain.mine(vec![ours()]);
        let fate = Scan::new(&ours(), round.from_height).look(&nodes);
        assert_eq!(fate.unwrap(), Fate::Confirmed { confirmations: 1 });
        // A chain that is shorter than that is read from its first block.
        assert_eq!(round_at(3).from_height, 0);
    }

    #[test]
    fn a_conflict_that_is_gone_once_the_channel_is_is_told_to_nobody() {
        // LND does not have the channel among those that wait: its transaction confirmed, or it was let go before. Or
        // LND lets go of it now.
        for (waits, did) in [(false, vec![]), (true, vec!["abandoned"])] {
            let wallet = wallet("late");
            let tx = ours();
            let journal = stopped_after(&wallet, &all(&tx));
            Keeper::new(&journal, &wallet).hold(&journal.at_stake());
            let mut follower = Follower::new(&journal, &wallet);
            let nodes = Fake::new();
            nodes.waits.set(Some(waits));
            let mut look = || {
                follower.look(&journal.to_follow(), &nodes, &|| ASKED);
                (state(&journal), nodes.did())
            };
            let conflict = vec![crate::scan::tests::tx(&[2, 9], 1)];
            for block in [conflict.clone(), vec![], vec![]] {
                nodes.chain.mine(block);
            }
            nodes.late.set(true);
            nodes.leave.set(3);
            *nodes.come.borrow_mut() = vec![vec![tx], vec![], vec![], vec![]];
            assert_eq!(look(), (State::Broadcast, did));
            assert!(journal.get(&intent().id).unwrap().given_up);
            // Nor later, while that stays so. Its coins are still held.
            assert_eq!(look(), (State::Broadcast, vec![]));
            assert_eq!(held(&wallet), spent());
            nodes.chain.reorg(4);
            for block in [conflict, vec![], vec![], vec![], vec![]] {
                nodes.chain.mine(block);
            }
            let (state, _) = look();
            assert_eq!(state, State::Conflicted);
            done(&wallet);
        }
    }

    #[test]
    fn a_conflict_ends_it_only_at_its_depth_and_once_the_channel_is_gone() {
        let wallet = wallet("conflict");
        let tx = ours();
        let journal = stopped_after(&wallet, &all(&tx));
        let mut keeper = Keeper::new(&journal, &wallet);
        let open = journal.at_stake();
        keeper.hold(&open);
        let mut follower = Follower::new(&journal, &wallet);
        let nodes = Fake::new();
        let mut look = || {
            follower.look(&journal.to_follow(), &nodes, &|| ASKED);
            (state(&journal), nodes.did())
        };
        let conflict = crate::scan::tests::tx(&[2, 9], 1);
        nodes.chain.mine(vec![conflict.clone()]);
        nodes.chain.mine(vec![]);
        // The contract's example gives up at three.
        assert_eq!(look(), (State::Broadcast, vec![]));
        assert!(!journal.get(&intent().id).unwrap().given_up);
        nodes.chain.mine(vec![]);
        nodes.waits.set(None);
        assert_eq!(look(), (State::Broadcast, vec![]));
        assert_eq!(held(&wallet), spent());
        nodes.waits.set(Some(true));
        // It leaves the chain while the LND node says which one it is, and comes back.
        nodes.leave.set(3);
        assert_eq!(look(), (State::Broadcast, vec![]));
        assert_eq!(held(&wallet), spent());
        for block in [vec![conflict], vec![], vec![]] {
            nodes.chain.mine(block);
        }
        // Another one is in its place when the LND node has answered: that is the one to name.
        let other = crate::scan::tests::tx(&[1, 8], 1);
        nodes.leave.set(3);
        *nodes.come.borrow_mut() = vec![vec![other.clone()], vec![], vec![], vec![]];
        assert_eq!(look(), (State::Conflicted, vec!["abandoned"]));
        let line = told(&journal, &intent().id).0;
        assert_eq!(line["intent_id"], ID);
        let reason = line["reason"].as_str().unwrap();
        assert!(reason.contains("4 confirmation(s) deep"), "{reason}");
        assert!(reason.contains(&other.compute_txid().to_string()));
        // What the conflict left of its coins can go into the next round at once, even if the keeper was slower.
        assert!(held(&wallet).is_empty());
        keeper.hold(&open);
        assert!(held(&wallet).is_empty());
        done(&wallet);
    }

    #[test]
    fn a_rounds_time_ends_before_the_deadline_and_its_cost_is_the_requests() {
        let wallet = wallet("plan");
        let journal = stopped_after(&wallet, &all(&ours()));
        let intent = intent();
        let plan = |intent, avoid| {
            plan(
                &Entry::new(intent, ASKED),
                &manner(avoid),
                &wallet,
                &journal,
            )
        };
        // Its own coins are not for it to leave alone.
        assert!(plan(open(), true).unwrap().leave.is_empty());
        let entry = other('2');
        let holder = entry.id().holder();
        assert!(plan(entry.clone(), false).is_some_and(|plan| !plan.avoid_used));
        let plan = plan(entry, true).unwrap();
        assert!(plan.check().is_ok());
        assert_eq!(plan.wallet, wallet);
        // The transaction of another request may be out: this round takes none of its coins, whoever holds them.
        assert!(held(&wallet).is_empty());
        assert_eq!(HashSet::from_iter(plan.leave), spent());
        assert_eq!((plan.pit, plan.amount), (Pit::Tr0, Some(2_000_000)));
        assert_eq!((plan.mixdepth, plan.min_confirmations), (4, 1));
        assert_eq!(plan.max_cost, Some(6_000));
        assert_eq!(plan.broadcast_by, Some(intent.deadline_unix - 60));
        assert_eq!((plan.source, plan.spends), (Source::Wallet, None));
        assert_eq!((plan.makers, plan.min_makers, plan.wait), (3, 2, 15));
        assert_eq!((plan.fee_rate, plan.max_maker_fee), (Some(2), Some(700)));
        assert_eq!(
            (plan.allow_bondless_fees, plan.strict_routes),
            (false, true)
        );
        assert!(plan.avoid_used);
        assert_eq!(plan.holder, Some(holder));
        let Pays::Channel(open) = plan.pays else {
            panic!("the round opens no channel")
        };
        assert_eq!((open.peer, open.capacity_sat), (intent.peer, 2_000_000));
        assert_eq!(open.peer_address.as_deref(), Some("node.example:9735"));
        assert_eq!((open.announce, open.kind), (false, intent.kind));
        done(&wallet);
    }

    #[test]
    fn a_mixs_first_round_sweeps_and_every_other_spends_the_coin_before_it_alone() {
        let wallet = wallet("rounds");
        let journal = Journal::open(&wallet).unwrap();
        let plan = |entry: &Entry| plan(entry, &manner(false), &wallet, &journal);
        let mut entry = Entry::new(rounds(mix_example()), ASKED);
        let first = plan(&entry).unwrap();
        assert!(first.check().is_ok());
        // All of the mixdepth, for a third of what the three may cost, and never a maker twice, whatever the owner
        // chose for channels.
        assert_eq!((first.source, first.amount), (Source::Wallet, None));
        assert_eq!((first.max_cost, first.avoid_used), (Some(3_000), true));
        assert_eq!((first.pit, first.mixdepth), (Pit::Tr0, 0));
        assert_eq!(first.min_confirmations, 5);
        assert_eq!(first.broadcast_by, Some(entry.intent.broadcast_by()));
        assert_eq!(first.holder, Some(entry.intent.id().holder()));
        assert!(matches!(first.pays, Pays::Wallet));
        let coin = first_of(&ours());
        let place = Place {
            pit: Pit::Tr0,
            mixdepth: 1,
            coin: Some(coin),
            rounds: 1,
            next_unix: 0,
        };
        entry.place = Some(place);
        let second = plan(&entry).unwrap();
        assert!(second.check().is_ok());
        assert_eq!((second.source, second.mixdepth), (Source::Coin(coin), 1));
        // Of a mix that starts from a coin, nothing is known before that is found.
        let mut entry = Entry::new(rounds(remix_example()), ASKED);
        assert!(plan(&entry).is_none());
        entry.place = Some(Place { rounds: 0, ..place });
        let only = plan(&entry).unwrap();
        assert_eq!(
            (only.source, only.max_cost),
            (Source::Coin(coin), Some(3_000))
        );
        // Another request waits for a coin. That is no reason to leave it alone: two that wait for the same one would keep
        // it from each other. Whoever holds it first has it.
        let waits = rounds(remix_example());
        journal.admit(waits, &limits(0, 9), ASKED).unwrap();
        assert_eq!(journal.at_stake()[0].coins().len(), 1);
        let another = Entry::new(other('2'), ASKED);
        assert!(plan(&another).unwrap().leave.is_empty());
        done(&wallet);
    }
}
