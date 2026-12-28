//! The rounds, one after another, and what is left to do for each when it is over: follow a transaction that may be
//! out until it confirms or can no longer, and let the channel of one that never went out go.

use std::collections::{HashMap, HashSet};
use std::fmt::Arguments;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::runtime::Runtime;
use vortex_ng_chain::{ChainError, CoreRpc};
use vortex_ng_channel::set::ChannelSet;
use vortex_ng_cli::session::Session;
use vortex_ng_core::bitcoin::{OutPoint, Transaction, Txid};
use vortex_ng_ln::funding::{FUNDING_WINDOW, OpenRequest};
use vortex_ng_ln::lnd::Lnd;
use vortex_ng_nostr::client::unix_now;
use vortex_ng_round::claims::Claims;
use vortex_ng_round::round::{coinjoin, funding_copy, keep_funding};
use vortex_ng_round::{Failure, Host, Pays, Plan, Source, Stage, funding_pit};

use crate::journal::{Entry, Journal, Round, State};
use crate::request::{IntentId, Limits, OpenIntent};
use crate::scan::{Blocks, Fate, Scan};
use crate::{text, warn};

/// How often what is not over yet is looked after.
const POLL: Duration = Duration::from_secs(10);
/// Blocks before the round's start that are read too: a reorganised chain can put its transaction, or a conflict,
/// lower than the tip was. As many as a miner has to wait for its coins, since no deeper change of the chain is reckoned
/// with there either.
const BLOCKS_BEFORE: u32 = 100;
/// How long the coins of a transaction that may be out are held in `<wallet>.claims` at a time.
const HOLD: u64 = 600;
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

/// The round that opens the channel `intent` asks for, while the other requests are where `journal` has them.
pub(crate) fn plan(intent: &OpenIntent, manner: &Manner, wallet: &Path, journal: &Journal) -> Plan {
    Plan {
        wallet: wallet.to_owned(),
        pit: funding_pit(intent.kind),
        amount: Some(intent.capacity_sat),
        makers: manner.makers,
        min_makers: manner.min_makers,
        mixdepth: intent.mixdepth,
        wait: manner.wait,
        fee_rate: manner.fee_rate,
        max_maker_fee: manner.max_maker_fee,
        max_cost: Some(intent.max_fee_sat),
        allow_bondless_fees: manner.allow_bondless_fees,
        strict_routes: manner.strict_routes,
        avoid_used: manner.avoid_used,
        min_confirmations: 1,
        source: Source::Wallet,
        pays: Pays::Channel(OpenRequest {
            peer: intent.peer,
            peer_address: Some(intent.peer_address.clone()),
            capacity_sat: intent.capacity_sat,
            announce: intent.announce,
            kind: intent.kind,
        }),
        spends: None,
        // They are held for as long as this daemon runs, but only if `<wallet>.claims` can be written. No round but this
        // one can add to them before it is over.
        leave: journal.sent().iter().flat_map(coins_of).collect(),
        broadcast_by: Some(intent.broadcast_by()),
    }
}

/// A round's program: it writes down how far the round has come before the round goes on.
struct Running<'a> {
    session: &'a Session,
    journal: &'a Journal,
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
        note(self.journal, self.id, stage, unix_now)
    }

    /// It names the round's coins, its transaction and what that pays: nothing for a log. How the round goes is in the
    /// journal.
    fn say(&self, _: Arguments<'_>) {}

    /// It tells a person what to do about the channel by hand. Here that is [`Follower`]'s part, and done by hand it
    /// could cost the channel's coins. Why the round ended is said by [`run_rounds`].
    fn warn(&self, _: Arguments<'_>) {}
}

/// Write down that the LND node `lnd` is to open the channel of `id`. With an error the round does not go on.
fn opens_on(journal: &Journal, id: &IntentId, lnd: String) -> Result<(), String> {
    journal.step(id, |entry| {
        let round = entry.round.as_mut();
        round.ok_or("the round is not in the journal")?.lnd = Some(lnd);
        Ok(())
    })
}

/// Write down that the round of `id` has come to `stage`. With an error the round does not go on.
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
            Stage::Broadcasting { tx, .. } => {
                // Nobody is told anything about the request between this look at the clock and the write. So whoever is
                // told an earlier state after the deadline can rely on it: this comes no more. What was told so before
                // holds even if the clock has been set back since.
                if entry.late || clock() >= by {
                    return Err("too little time was left before the deadline".into());
                }
                let asked = round.asked.map(|(funding, _)| funding.txid);
                if asked != Some(tx.compute_txid()) {
                    return Err("this is not the transaction the channel's peer signed for".into());
                }
                round.tx = Some(tx.clone());
                entry.state = State::Broadcast;
            }
        }
        Ok(())
    })
}

/// Run the rounds asked for, one at a time. A round takes the wallet's coins and its commitments, and two at once
/// would get in each other's way.
pub(crate) fn run_rounds(
    session: &Session,
    journal: &Journal,
    limits: &Limits,
    manner: &Manner,
    wallet: &Path,
    claims: &Claims,
) {
    loop {
        let entry = journal.next_to_run();
        let id = entry.intent.id.clone();
        // A panic must not end the daemon: what the round left is looked after like that of any other that stopped.
        let ended = std::panic::catch_unwind(AssertUnwindSafe(|| {
            may_start(journal, limits, claims, &entry)?;
            one_round(session, journal, manner, wallet, &entry)
        }));
        let why = match ended {
            Ok(Ok(())) => None,
            Ok(Err(why)) => Some(why),
            Err(_) => Some("the round stopped unexpectedly".to_string()),
        };
        if let Some(why) = why {
            warn(format_args!("{id}: {why}"));
            // If that cannot be written, the request is unsure, and no other round starts before it is settled.
            if let Err(e) = stopped(journal, &id, &why) {
                warn(format_args!("{id}: {e}"));
            }
            if journal.sent().iter().any(|entry| entry.intent.id == id) {
                warn(format_args!(
                    "{id}: its transaction counts as sent, and goes out as soon as it can: the channel must stay"
                ));
            }
        }
        journal.ran();
    }
}

/// Whether the round of `entry` may start: it can still come to its broadcast, it is within the limits this daemon has
/// now, and no coin of a transaction that may be out is free for it to take. The wallet knows only what is in blocks:
/// to a round such a coin looks unspent, and after a restart nobody may hold it any more.
fn may_start(
    journal: &Journal,
    limits: &Limits,
    claims: &Claims,
    entry: &Entry,
) -> Result<(), String> {
    if entry.late {
        return Err("its deadline had passed when it was last asked about".into());
    }
    limits.check(&entry.intent)?;
    for sent in journal.sent() {
        hold_coins(journal, &sent, claims).map_err(|e| {
            let id = &sent.intent.id;
            format!("nothing was started, since the coins of {id} could not be held: {e}")
        })?;
    }
    Ok(())
}

/// A round that starts while the chain is `tip` blocks high.
fn round_at(tip: u32) -> Round {
    Round {
        from_height: tip.saturating_sub(BLOCKS_BEFORE),
        lnd: None,
        asked: None,
        tx: None,
    }
}

fn one_round(
    session: &Session,
    journal: &Journal,
    manner: &Manner,
    wallet: &Path,
    entry: &Entry,
) -> Result<(), String> {
    let id = &entry.intent.id;
    let chain = session.node().map_err(text)?;
    let tip = chain.tip_height().map_err(|e| e.to_string())?;
    journal.update(id, |entry| entry.round = Some(round_at(tip)))?;
    let running = Running {
        session,
        journal,
        id,
    };
    let plan = plan(&entry.intent, manner, wallet, journal);
    coinjoin(&plan, session.file(), chain, &running)
        .map(|_| ())
        .map_err(text)
}

/// The round of `id` ended because of `why`. If the channel's peer was never asked to sign, that is all there is to it.
/// Otherwise the request stays open, for [`Follower`] to find out what is left.
fn stopped(journal: &Journal, id: &IntentId, why: &str) -> Result<(), String> {
    journal.update(id, |entry| {
        entry.reason = Some(why.to_string());
        if entry.funding().is_none() {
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

/// Looks after what must not wait until a node answers: what could not be written down, and the coins of every
/// transaction that may be out.
pub(crate) struct Keeper<'a> {
    journal: &'a Journal,
    claims: &'a Claims,
    unwritten: Said,
    unheld: Said,
}

impl<'a> Keeper<'a> {
    pub(crate) fn new(journal: &'a Journal, claims: &'a Claims) -> Keeper<'a> {
        Keeper {
            journal,
            claims,
            unwritten: Said::default(),
            unheld: Said::default(),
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
        // Also while its round still runs: that holds them itself, but only until its time is up.
        self.hold(&self.journal.sent());
    }

    /// Hold the coins of `sent`. One that cannot be held is sent and followed all the same: that matters more.
    fn hold(&mut self, sent: &[Entry]) {
        for entry in sent {
            let id = &entry.intent.id;
            match hold_coins(self.journal, entry, self.claims) {
                Ok(()) => self.unheld.forget(id),
                Err(e) => self
                    .unheld
                    .say(id, format!("the round's coins could not be held: {e}")),
            }
        }
        self.unheld.only(sent.iter().map(|entry| &entry.intent.id));
    }
}

/// Looks after the requests whose round is over.
pub(crate) struct Follower<'a> {
    journal: &'a Journal,
    wallet: PathBuf,
    claims: &'a Claims,
    scans: HashMap<IntentId, Scan>,
    /// The requests whose transaction this daemon has kept beside the wallet.
    kept: HashSet<IntentId>,
    said: Said,
}

fn node(e: &ChainError) -> String {
    format!("the Bitcoin node: {e}")
}

impl<'a> Follower<'a> {
    pub(crate) fn new(journal: &'a Journal, wallet: &Path, claims: &'a Claims) -> Follower<'a> {
        Follower {
            journal,
            wallet: wallet.to_owned(),
            claims,
            scans: HashMap::new(),
            kept: HashSet::new(),
            said: Said::default(),
        }
    }

    /// Look after them for as long as the daemon runs.
    pub(crate) fn run(mut self, session: &Session) {
        loop {
            let open = self.journal.to_follow();
            if !open.is_empty() {
                match session.node() {
                    Ok(chain) => self.look(&open, &Live { session, chain }, unix_now()),
                    Err(e) => {
                        let e = text(e);
                        for entry in &open {
                            self.said
                                .say(&entry.intent.id, format!("the Bitcoin node: {e}"));
                        }
                    }
                }
            }
            let ids: HashSet<&IntentId> = open.iter().map(|entry| &entry.intent.id).collect();
            self.scans.retain(|id, _| ids.contains(id));
            self.kept.retain(|id| ids.contains(id));
            self.said.only(ids.into_iter());
            if open.is_empty() {
                self.journal.wait(POLL);
            } else {
                std::thread::sleep(POLL);
            }
        }
    }

    /// One look at each of `open`.
    fn look(&mut self, open: &[Entry], nodes: &impl Nodes, now: u64) {
        for entry in open {
            match self.look_at(entry, nodes, now) {
                Ok(()) => self.said.forget(&entry.intent.id),
                Err(why) => self.said.say(&entry.intent.id, why),
            }
        }
    }

    fn look_at(&mut self, entry: &Entry, nodes: &impl Nodes, now: u64) -> Result<(), String> {
        let Some(round) = &entry.round else {
            return Ok(());
        };
        let Some((funding, asked_unix)) = round.asked else {
            // It was stopped before the channel's peer was asked.
            return stopped(self.journal, &entry.intent.id, STOPPED);
        };
        match &round.tx {
            Some(tx) => self.follow(entry, funding, tx, round.from_height, nodes),
            None => self.let_go(entry, funding, asked_unix, nodes, now),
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
        let id = &entry.intent.id;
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
        self.journal.update(id, |entry| {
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

    /// `tx` may be out.
    fn follow(
        &mut self,
        entry: &Entry,
        funding: OutPoint,
        tx: &Transaction,
        from_height: u32,
        nodes: &impl Nodes,
    ) -> Result<(), String> {
        let id = &entry.intent.id;
        // The round may have stopped before it kept it, or before that was on the disk for sure: a file that is there
        // proves nothing. Without it a person may take the channel for one to abandon. Whoever asked has the transaction
        // too and may have sent it, so it is kept wherever that is by now.
        let kept = if self.kept.contains(id) {
            Ok(())
        } else {
            keep_funding(&self.wallet, tx).map(|_| {
                self.kept.insert(id.clone());
            })
        };
        let scan = self
            .scans
            .entry(id.clone())
            .or_insert_with(|| Scan::new(tx, from_height));
        let send = || {
            kept.clone()
                .map_err(|e| format!("{e}: it is not sent before"))?;
            // If it could not be written for sure that it is given up, the disk may say so, and the next start would let
            // the channel go.
            self.journal.settle(id)?;
            if nodes.knows(&funding).map_err(|e| node(&e))? {
                return Ok(());
            }
            let sent = nodes.send(tx);
            sent.map(|_| ())
                .map_err(|e| format!("the node does not take the funding transaction now: {e}"))
        };
        // Whoever asked says how deep a transaction has to be for no other to take its place. That goes for both.
        let deep = entry.intent.conflict_confirmations;
        let taken = |by: Txid, confirmations: u32| {
            format!(
                "{by} spends one of the funding transaction's inputs, {confirmations} confirmation(s) deep"
            )
        };
        match scan.look(nodes) {
            Ok(Fate::Conflict { by, confirmations }) if confirmations >= deep => {
                let why = taken(by, confirmations);
                // First the disk, then the channel. If the daemon stopped in between and the conflict left the chain,
                // the next start would send the transaction for a channel that is gone.
                if !entry.given_up {
                    self.journal.update(id, |entry| {
                        entry.given_up = true;
                        entry.reason = Some(why.clone());
                    })?;
                }
                // The LND node can take its time to answer, and the chain can change meanwhile.
                let mut still = |but: &str| match scan.look(nodes) {
                    // It may be another one by now.
                    Ok(Fate::Conflict { by, confirmations }) if confirmations >= deep => {
                        Ok(taken(by, confirmations))
                    }
                    Ok(_) => Err(format!("{why}, until the chain changed: {but}")),
                    Err(e) => Err(node(&e)),
                };
                has_channel(entry, funding, nodes)?;
                still("the channel stays for now")?;
                // First the channel, then the word: whoever asked may open another one as soon as it is given.
                let_go(funding, nodes)?;
                // The channel does not wait any more once its transaction has confirmed, either.
                let why = still("nobody is told that it is over for now")?;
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
                self.journal
                    .update(id, |entry| entry.state = State::Confirmed)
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

    /// `entry`'s transaction is given up because of `why`, which still holds, and its channel is gone: tell.
    fn given_up(&self, entry: &Entry, why: &str) -> Result<(), String> {
        let id = &entry.intent.id;
        let over = |entry: &mut Entry| {
            entry.state = State::Conflicted;
            entry.reason = Some(why.into());
        };
        // What the conflict left of its coins is free by then.
        self.journal.update_and(id, over, || {
            if let Err(e) = self.claims.release(&coins_of(entry)) {
                warn(format_args!(
                    "{id}: the round's coins stay held for some minutes: {e}"
                ));
            }
        })
    }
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

/// The coins that `entry`'s transaction spends, if one may be out.
fn coins_of(entry: &Entry) -> Vec<OutPoint> {
    let tx = entry.round.as_ref().and_then(|round| round.tx.as_ref());
    let inputs = tx.iter().flat_map(|tx| &tx.input);
    inputs.map(|input| input.previous_output).collect()
}

/// Keep [`coins_of`] `entry` from every other command on the wallet, and from the rounds here, for another while. Not
/// if the request is over by now: nobody would let them go again.
fn hold_coins(journal: &Journal, entry: &Entry, claims: &Claims) -> Result<(), String> {
    let hold = || claims.keep_holding(&coins_of(entry), HOLD);
    journal.while_open(&entry.intent.id, hold).unwrap_or(Ok(()))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::{Arc, mpsc};
    use std::time::Instant;

    use vortex_ng_cli::args::Args;
    use vortex_ng_cli::session;
    use vortex_ng_core::bitcoin::consensus::encode::serialize_hex;
    use vortex_ng_core::bitcoin::{Block, BlockHash, Network};
    use vortex_ng_core::offer::Pit;
    use vortex_ng_wallet::file::{WalletFile, write_new};

    use super::*;
    use crate::journal::tests::{Stuck, done, other, told, told_at, wallet};
    use crate::request::tests::{intent, limits};
    use crate::scan::tests::{Chain, tx};

    /// The nodes, noting what they are told to do.
    struct Fake {
        chain: Chain,
        /// What the Bitcoin node answers when it is asked for a block, if it is not the block.
        no_block: RefCell<Option<ChainError>>,
        /// Whether the node has the funding transaction; `None` while it does not say.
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

    fn ours() -> Transaction {
        tx(&[1, 2], 2_000_000)
    }

    fn funding() -> OutPoint {
        OutPoint {
            txid: ours().compute_txid(),
            vout: 0,
        }
    }

    /// A journal whose one request has a round, which has come past `stages` and runs.
    fn running(wallet: &Path, stages: &[Stage<'_>]) -> Journal {
        let journal = Journal::open(wallet).unwrap();
        journal.admit(intent(), 1, ASKED).unwrap();
        journal.next_to_run();
        let id = intent().id;
        for stage in stages {
            // Not before the round itself is in the journal.
            assert!(note(&journal, &id, *stage, || ASKED).is_err());
        }
        assert!(opens_on(&journal, &id, "A".into()).is_err());
        journal
            .update(&id, |e| e.round = Some(round_at(0)))
            .unwrap();
        // Nor is the peer asked before it says on which node.
        if let Some(asking) = stages.first() {
            assert!(note(&journal, &id, *asking, || ASKED).is_err());
        }
        opens_on(&journal, &id, "A".into()).unwrap();
        for stage in stages {
            note(&journal, &id, *stage, || ASKED).unwrap();
        }
        journal
    }

    /// The same once the daemon was stopped there and has started again.
    fn stopped_after(wallet: &Path, stages: &[Stage<'_>]) -> Journal {
        drop(running(wallet, stages));
        Journal::open(wallet).unwrap()
    }

    fn state(journal: &Journal) -> State {
        journal.get(&intent().id).unwrap().state
    }

    /// One look at whatever is open, by a follower that has just started.
    fn look(journal: &Journal, wallet: &Path, nodes: &Fake, now: u64) -> State {
        let claims = Claims::open(wallet).unwrap();
        Follower::new(journal, wallet, &claims).look(&journal.to_follow(), nodes, now);
        state(journal)
    }

    /// The coins that a round started now would leave alone.
    fn held(wallet: &Path) -> HashSet<OutPoint> {
        Claims::open(wallet).unwrap().held_by_others().unwrap()
    }

    /// The coins `ours` spends.
    fn spent() -> HashSet<OutPoint> {
        let inputs = ours().input;
        inputs.iter().map(|input| input.previous_output).collect()
    }

    fn manner() -> Manner {
        Manner {
            makers: 3,
            min_makers: 2,
            wait: 15,
            fee_rate: Some(2),
            max_maker_fee: Some(700),
            allow_bondless_fees: false,
            strict_routes: true,
            avoid_used: true,
        }
    }

    #[test]
    fn a_round_that_ended_leaves_its_request_open_unless_its_peer_was_never_asked() {
        let (funding, tx) = (funding(), ours());
        let asked = Stage::AskingPeer { funding };
        let signed = Stage::PeerSigned { funding };
        let sent = Stage::Broadcasting {
            tx: &tx,
            funding: Some(funding),
        };
        for (stages, left) in [
            (vec![], State::Failed),
            (vec![asked], State::Accepted),
            (vec![asked, signed], State::PendingChannel),
            (vec![asked, signed, sent], State::Broadcast),
        ] {
            let wallet = wallet("ended");
            let journal = running(&wallet, &stages);
            // Nobody but the round looks after it while that runs.
            assert!(journal.to_follow().is_empty());
            stopped(&journal, &intent().id, "the makers went away").unwrap();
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
                let line = told(&journal, &intent().id).0;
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
        let wallet = wallet("clock");
        let (funding, tx) = (funding(), ours());
        let stages = [Stage::AskingPeer { funding }, Stage::PeerSigned { funding }];
        let journal = running(&wallet, &stages);
        let id = intent().id;
        let sent = Stage::Broadcasting {
            tx: &tx,
            funding: Some(funding),
        };
        let before = journal.get(&id);
        let last_minute = intent().deadline_unix - 60;
        for late in [last_minute, last_minute + 60, u64::MAX] {
            let refused = note(&journal, &id, sent, || late).unwrap_err();
            assert!(refused.contains("before the deadline"), "{refused}");
        }
        // Nor with a transaction that is not the channel's, which could not be read back at the next start.
        let another = crate::scan::tests::tx(&[3], 5);
        let wrong = Stage::Broadcasting {
            tx: &another,
            funding: Some(funding),
        };
        assert!(note(&journal, &id, wrong, || ASKED).is_err());
        assert_eq!(journal.get(&id), before);
        assert!(journal.unsure().is_empty());
        // Nor once somebody was told after the deadline that it did not come to it, though the clock is set back then.
        let told_late = running(&self::wallet("back"), &stages);
        assert_eq!(
            told_at(&told_late, &id, last_minute).0["state"],
            "pending_channel"
        );
        let refused = note(&told_late, &id, sent, || ASKED).unwrap_err();
        assert!(refused.contains("before the deadline"), "{refused}");
        // Between the look at the clock and the write nobody is told anything: an earlier state told after the deadline
        // is the last word.
        std::thread::scope(|scope| {
            let (tell, line) = mpsc::channel();
            let (journal, id) = (&journal, &id);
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
    }

    #[test]
    fn a_transaction_that_may_be_on_the_disk_goes_from_there_before_its_channel_goes() {
        let wallet = wallet("unsure");
        let (funding, tx) = (funding(), ours());
        let stages = [Stage::AskingPeer { funding }, Stage::PeerSigned { funding }];
        let journal = running(&wallet, &stages);
        let id = intent().id;
        let stuck = Stuck::new(&wallet, &id);
        let sent = Stage::Broadcasting {
            tx: &tx,
            funding: Some(funding),
        };
        assert!(note(&journal, &id, sent, || ASKED).is_err());
        // Why the round ended cannot be written down either.
        assert!(stopped(&journal, &id, "the disk is full").is_err());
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

    /// The stages of a round whose transaction may be out.
    fn all(tx: &Transaction) -> [Stage<'_>; 3] {
        let funding = funding();
        [
            Stage::AskingPeer { funding },
            Stage::PeerSigned { funding },
            Stage::Broadcasting {
                tx,
                funding: Some(funding),
            },
        ]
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
        let claims = Claims::open(&wallet).unwrap();
        let mut follower = Follower::new(&journal, &wallet, &claims);
        let entry = journal.get(&intent().id).unwrap();
        let copy = funding_copy(&wallet, &tx.compute_txid());
        let in_the_way = PathBuf::from(format!("{}.new", copy.display()));
        std::fs::create_dir(&in_the_way).unwrap();
        let why = follower.look_at(&entry, &nodes, ASKED).unwrap_err();
        assert!(why.contains("could not be kept"), "{why}");
        assert!(nodes.did().is_empty() && !copy.exists());
        std::fs::remove_dir(&in_the_way).unwrap();
        assert_eq!(follower.look_at(&entry, &nodes, ASKED), Ok(()));
        assert_eq!(nodes.did(), ["sent"]);
        assert!(copy.is_file());
        // A file that is there may be one whose name never reached the disk. A daemon that has not kept it itself does
        // so, also when somebody else has sent the transaction.
        std::fs::write(&copy, "half").unwrap();
        assert_eq!(follower.look_at(&entry, &nodes, ASKED), Ok(()));
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), "half");
        let mut next = Follower::new(&journal, &wallet, &claims);
        assert_eq!(next.look_at(&entry, &nodes, ASKED), Ok(()));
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
        let claims = Claims::open(&wallet).unwrap();
        let mut follower = Follower::new(&journal, &wallet, &claims);
        let entry = journal.get(&intent().id).unwrap();
        // It does not answer at all: nothing else is asked of it.
        *nodes.no_block.borrow_mut() = Some(away());
        let why = follower.look_at(&entry, &nodes, ASKED).unwrap_err();
        assert!(why.contains("connection refused"), "{why}");
        assert!(nodes.did().is_empty());
        *nodes.no_block.borrow_mut() = Some(ChainError::Rpc {
            code: -1,
            message: "Block not available (pruned data)".into(),
        });
        nodes.takes.set(false);
        let why = follower.look_at(&entry, &nodes, ASKED).unwrap_err();
        assert!(
            why.contains("pruned data") && why.contains("relay fee"),
            "{why}"
        );
        nodes.takes.set(true);
        let why = follower.look_at(&entry, &nodes, ASKED).unwrap_err();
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
        let second = other('2').id;
        journal.admit(other('2'), 2, ASKED).unwrap();
        let asked = Round {
            lnd: Some("A".into()),
            asked: Some((OutPoint::null(), ASKED)),
            ..round_at(0)
        };
        journal.update(&second, |e| e.round = Some(asked)).unwrap();
        let nodes = Fake::new();
        *nodes.no_block.borrow_mut() = Some(away());
        let claims = Claims::open(&wallet).unwrap();
        let mut follower = Follower::new(&journal, &wallet, &claims);
        follower.look(&journal.to_follow(), &nodes, ASKED);
        assert_eq!(state(&journal), State::Broadcast);
        assert_eq!(nodes.did(), ["abandoned"]);
        assert_eq!(journal.get(&second).unwrap().state, State::Failed);
        // It is said once, and again only when it was over in between.
        assert!(follower.said.0[&intent().id].contains("connection refused"));
        *nodes.no_block.borrow_mut() = None;
        follower.look(&journal.to_follow(), &nodes, ASKED);
        assert!(follower.said.0.is_empty());
        done(&wallet);
    }

    #[test]
    fn the_keeper_holds_the_coins_of_a_transaction_that_may_be_out() {
        let wallet = wallet("hold");
        let tx = ours();
        // Its round still waits for the Bitcoin node, longer perhaps than it holds them itself.
        let journal = running(&wallet, &all(&tx));
        let claims = Claims::open(&wallet).unwrap();
        let mut keeper = Keeper::new(&journal, &claims);
        let file = wallet.with_file_name("wallet.json.claims");
        // They cannot be: the transaction is sent all the same.
        std::fs::write(&file, "not a claim\n").unwrap();
        keeper.look();
        assert!(keeper.unheld.0[&intent().id].contains("could not be held"));
        std::fs::remove_file(&file).unwrap();
        // The round that made it still holds one of them. That one is held beside it, and stays held when the round's
        // hold ends.
        let round = Claims::open(&wallet).unwrap();
        let first = tx.input[0].previous_output;
        assert!(round.hold_until(&[first], unix_now() + 60).unwrap());
        keeper.look();
        assert!(keeper.unheld.0.is_empty());
        assert_eq!(held(&wallet), spent());
        round.release(&[first]).unwrap();
        assert_eq!(held(&wallet), spent());
        journal.ran();
        assert_eq!(journal.sent(), journal.to_follow());
        // Once the request is over, they are not held anew.
        let coins: Vec<OutPoint> = spent().into_iter().collect();
        claims.release(&coins).unwrap();
        journal
            .update(&intent().id, |e| e.state = State::Confirmed)
            .unwrap();
        keeper.look();
        assert!(held(&wallet).is_empty() && keeper.unheld.0.is_empty());
        done(&wallet);
    }

    #[test]
    fn the_keeper_writes_again_what_could_not_be_written() {
        let wallet = wallet("settle");
        let journal = Journal::open(&wallet).unwrap();
        journal.admit(intent(), 1, ASKED).unwrap();
        let claims = Claims::open(&wallet).unwrap();
        let mut keeper = Keeper::new(&journal, &claims);
        let id = intent().id;
        let stuck = Stuck::new(&wallet, &id);
        assert!(stopped(&journal, &id, "no makers").is_err());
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
    fn a_round_starts_only_once_it_cannot_take_a_coin_of_a_transaction_that_may_be_out() {
        let wallet = wallet("start");
        let tx = ours();
        // That was some time ago: nobody holds its coins any more.
        let journal = stopped_after(&wallet, &all(&tx));
        journal.admit(other('2'), 2, ASKED).unwrap();
        let next = journal.next_to_run();
        assert_eq!(next.intent.id, other('2').id);
        let claims = Claims::open(&wallet).unwrap();
        let start = || may_start(&journal, &limits(), &claims, &next);
        let file = wallet.with_file_name("wallet.json.claims");
        std::fs::write(&file, "not a claim\n").unwrap();
        let why = start().unwrap_err();
        assert!(why.contains("could not be held"), "{why}");
        std::fs::remove_file(&file).unwrap();
        assert_eq!(start(), Ok(()));
        assert_eq!(held(&wallet), spent());
        // The other request is as it was, for the follower.
        assert_eq!(state(&journal), State::Broadcast);
        // Told after its deadline that it has not started, whoever asked goes another way.
        told_at(&journal, &next.intent.id, next.intent.broadcast_by());
        let next = journal.get(&next.intent.id).unwrap();
        let why = may_start(&journal, &limits(), &claims, &next).unwrap_err();
        assert!(why.contains("deadline"), "{why}");
        done(&wallet);
    }

    /// The options of a daemon on a new wallet at `wallet`, whose Bitcoin node does not answer.
    fn session(wallet: &Path) -> Session {
        let secret = |path: &Path, text: &str| {
            let mut options = std::fs::File::options();
            let new = options.write(true).create_new(true).mode(0o600).open(path);
            new.unwrap().write_all(text.as_bytes()).unwrap();
        };
        let password = format!("{:016x}", vortex_ng_core::tx::random_u64());
        let password_file = wallet.with_file_name("password");
        secret(&password_file, &password);
        let file = WalletFile::generate(Network::Regtest, 12, 0).unwrap();
        write_new(wallet, &file.seal(&password).unwrap()).unwrap();
        let given = [
            ["--wallet", wallet.to_str().unwrap()],
            ["--password-file", password_file.to_str().unwrap()],
            ["--rpc-url", "http://127.0.0.1:1"],
            ["--rpc-user", "nobody"],
            ["--rpc-password-file", password_file.to_str().unwrap()],
            ["--relays", "ws://127.0.0.1:1"],
        ];
        let given: Vec<String> = given.iter().flatten().map(ToString::to_string).collect();
        let args = Args::parse(&given, &session::options(), &session::FLAGS).unwrap();
        Session::open(args).unwrap()
    }

    #[test]
    fn a_request_that_waited_is_not_run_once_it_is_over_the_limits() {
        let wallet = wallet("lowered");
        let journal = Arc::new(Journal::open(&wallet).unwrap());
        journal.admit(intent(), 2, ASKED).unwrap();
        let next = journal.get(&intent().id).unwrap();
        let claims = Claims::open(&wallet).unwrap();
        let start = |limits: Limits| may_start(&journal, &limits, &claims, &next);
        assert_eq!(start(limits()), Ok(()));
        let lowered = Limits {
            max_capacity_sat: 1_999_999,
            ..limits()
        };
        for (lowered, why) in [
            (lowered, "limit of 1999999 sat"),
            (
                Limits {
                    max_fee_sat: 5_999,
                    ..limits()
                },
                "limit of 5999 sat",
            ),
            (
                Limits {
                    opens_per_day: 0,
                    ..limits()
                },
                "opens no channel",
            ),
        ] {
            let refused = start(lowered).unwrap_err();
            assert!(refused.contains(why), "{refused}");
        }

        // When its turn comes, that is what it is told. The next one is within them, so its round starts, and ends at
        // a node that is not there.
        let small = OpenIntent {
            capacity_sat: 1_000_000,
            ..other('2')
        };
        journal.admit(small, 2, ASKED + 1).unwrap();
        let line = |id: &IntentId| journal.get(id).unwrap().line();
        let accepted = [&intent().id, &other('2').id].map(|id| (id.clone(), line(id)));
        let rounds = Arc::clone(&journal);
        let (session, path) = (session(&wallet), wallet.clone());
        std::thread::spawn(move || {
            run_rounds(&session, &rounds, &lowered, &manner(), &path, &claims);
        });
        let until = Instant::now() + Duration::from_secs(60);
        for ((id, accepted), why) in accepted
            .iter()
            .zip(["limit of 1999999 sat", "http://127.0.0.1:1"])
        {
            let (line, last) = loop {
                assert!(Instant::now() < until, "{id} is still {accepted}");
                if let Some(ended) = journal.line_after(id, Some(accepted), POLL, unix_now) {
                    break ended;
                }
            };
            assert!(last && line.contains("\"failed\""), "{line}");
            assert!(line.contains(why), "{line}");
        }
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
            let claims = Claims::open(&wallet).unwrap();
            Keeper::new(&journal, &claims).hold(&journal.sent());
            let mut follower = Follower::new(&journal, &wallet, &claims);
            let nodes = Fake::new();
            nodes.waits.set(Some(waits));
            let mut look = || {
                follower.look(&journal.to_follow(), &nodes, ASKED);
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
        let claims = Claims::open(&wallet).unwrap();
        let mut keeper = Keeper::new(&journal, &claims);
        let sent = journal.sent();
        keeper.hold(&sent);
        let mut follower = Follower::new(&journal, &wallet, &claims);
        let nodes = Fake::new();
        let mut look = || {
            follower.look(&journal.to_follow(), &nodes, ASKED);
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
        let reason = line["reason"].as_str().unwrap();
        assert!(reason.contains("4 confirmation(s) deep"), "{reason}");
        assert!(reason.contains(&other.compute_txid().to_string()));
        // What the conflict left of its coins can go into the next round at once, even if the keeper was slower.
        assert!(held(&wallet).is_empty());
        keeper.hold(&sent);
        assert!(held(&wallet).is_empty());
        done(&wallet);
    }

    #[test]
    fn a_rounds_time_ends_before_the_deadline_and_its_cost_is_the_requests() {
        let wallet = wallet("plan");
        let journal = stopped_after(&wallet, &all(&ours()));
        let intent = other('2');
        let plan = plan(&intent, &manner(), &wallet, &journal);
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
        let Pays::Channel(open) = plan.pays else {
            panic!("the round opens no channel")
        };
        assert_eq!((open.peer, open.capacity_sat), (intent.peer, 2_000_000));
        assert_eq!(open.peer_address.as_deref(), Some("node.example:9735"));
        assert_eq!((open.announce, open.kind), (false, intent.kind));
        done(&wallet);
    }
}
