//! One peer's part in a pool, as a state machine with no I/O.
//!
//! The transport feeds it every decrypted message of the pool's channel, in arrival order; it answers with messages
//! to send, coins to hold against the chain and, at the end, the transaction to broadcast. Each message is judged
//! once, with the functions every client's rules fix ([`crate::rules::register_output`],
//! [`crate::tx::read_registration`], ...): when it arrives, or, if it came before what it is judged by, as soon as
//! that is there. The first `peers` outputs count, and the first `peers` registrations, ours always among them. So
//! peers whose nodes have the same coins reach the same transaction, in whatever order the messages came, as long as
//! nobody sends more than the pool needs, and all registrations are there before the recovery round is due. One that
//! comes later can complete the first round for some peers and the recovery round for others: the chain takes one of
//! the two.
//!
//! The happy path is: our `output`; once `peers` outputs are registered, and ours has come back from the relay, our
//! `input` (a registration PSBT); once `peers` inputs are registered, the combined transaction. If the inputs do not
//! all arrive, the transport calls [`Peer::on_timeout`] and the recovery round starts ([`crate::recovery`]).
//!
//! An input is signed for the outputs that its owner counts. If nobody else counted the same ones, it would show
//! everybody which of them is its owner's. When there are more outputs than places, their order at the relay decides
//! which count, and we know that of ours only when it has come back.
//!
//! Every admitted peer can post what it likes on the channel, and one bad input makes the whole transaction
//! invalid. So a registration that would spoil it, or whose signature cannot be checked here, is skipped as if it
//! had not been sent, and a registered coin that our node does not have, which only the transport can find out, is
//! taken out again with [`Peer::refuse_coins`]: the round goes on with the others.
//!
//! What a peer can be made to keep is bounded, and only what may still count takes room. When that was not enough,
//! somebody's registration may be missing here. So it may when more outputs were registered than there are places
//! ([`Peer::has_surplus`]), because some leave the round then, and when a coin was registered for other outputs than
//! those we count ([`Peer::is_split`]). Then there is no recovery round for us: under a ring without some of the
//! others, our signature would tell more about whose the new output is. Whether the transport may have lost messages
//! is for it to judge.

use std::collections::VecDeque;

use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{Address, Network, OutPoint, ScriptBuf, Transaction, TxOut, Witness};

use crate::lsag::LsagError;
use crate::message::PoolMessage;
use crate::pool::Pool;
use crate::recovery::{self, Recovery, Reregistered, RingMember};
use crate::rules::{self, AmountError};
use crate::tx::{self, Registration, Terms, TxError};

/// The most peers a pool may have for us to take part. joinstr sets no maximum (R1.4), but in the recovery round
/// every member checks a ring signature as long as the ring from every other, and a pool may announce any number.
pub const MAX_PEERS: u32 = 100;

/// The most registrations a peer keeps. Each is signed and for another coin, so only somebody who makes coins up gets
/// there.
const MAX_INPUTS: usize = if cfg!(test) { 16 } else { 4096 };

/// The most bytes of messages of one type that wait to be judged: several times what a full pool of [`MAX_PEERS`]
/// sends.
const MAX_WAITING: usize = 8 << 20;

/// Why a registration does not count whose coin was refused ([`Peer::refuse_coins`]).
const NO_SUCH_COIN: &str = "our node has no such confirmed coin";
/// The largest transaction that is shown with a coin that comes from it, bytes. It has to fit into the message our
/// coin is signed in for the recovery round, beside as many as [`MAX_PEERS`] coins and outputs. From one that gets
/// too long for a relay it is left out ([`tx::text`]), and whose message that is would be plain.
const MAX_PREVIOUS: usize = 22 << 10;

/// Whether `tx` is small enough to be shown with a coin that comes from it ([`Peer::showing`]).
pub fn can_be_shown(tx: &Transaction) -> bool {
    tx.total_size() <= MAX_PREVIOUS
}

/// A coin as somebody registered it: the output it names, and what that is said to hold.
pub type Coin = (OutPoint, TxOut);

/// A transaction that a round, or its recovery round, has finished.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finished {
    /// The transaction. Without the witnesses, which its txid does not depend on, if it is one that another peer may
    /// have finished ([`Peer::awaited`]).
    pub tx: Transaction,
    /// Its output that pays us. Nobody else can spend that.
    pub ours: OutPoint,
    /// The coins it spends, as they were registered.
    pub coins: Vec<Coin>,
}

impl Finished {
    /// Whether a node has this transaction: it shows one of its outputs, by what it says is `unspent`. It is asked
    /// for ours first. Another command on our wallet may have spent that one since, so if it is not there, the node
    /// is asked for two of the others' too.
    pub fn is_out<E>(
        &self,
        mut unspent: impl FnMut(&OutPoint) -> Result<bool, E>,
    ) -> Result<bool, E> {
        let OutPoint { txid, vout: ours } = self.ours;
        let others = (0..)
            .take(self.tx.output.len())
            .filter(|vout| *vout != ours);
        for vout in std::iter::once(ours).chain(others.take(2)) {
            if unspent(&OutPoint { txid, vout })? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// What the transport must do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Encrypt this message to the pool key and publish it as the pool key.
    Send(PoolMessage),
    /// Hold these coins against the chain, and refuse those that are not there: there are enough registrations, but
    /// with these coins they make no transaction, and a coin that somebody made up may be the reason.
    Check(Vec<Coin>),
    /// The round is complete: hold the transaction's coins against the chain and broadcast it.
    Broadcast(Finished),
}

/// Why a peer left the round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// The pool's amounts or our coin break an amount rule.
    Amount(AmountError),
    /// A transaction rule refused the round.
    Tx(TxError),
    /// The recovery round could not start, be signed or be used.
    Recovery(&'static str),
    /// There is no fresh address for the recovery round to pay us at: why.
    Address(String),
    /// Our own coin is not there any more.
    OurCoin,
    /// The pool has all its outputs, and ours is not among them.
    Full,
    /// The pool is for more than [`MAX_PEERS`] peers.
    TooManyPeers,
    /// The ring signature could not be made.
    Lsag(LsagError),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Amount(e) => write!(f, "{e}"),
            SessionError::Tx(e) => write!(f, "{e}"),
            SessionError::Recovery(why) => write!(f, "recovery round: {why}"),
            SessionError::Address(why) => write!(f, "recovery round: no fresh address: {why}"),
            // Whoever spends it with the signature we registered pays every output of the round, ours too.
            SessionError::OurCoin => f.write_str(
                "our own coin is not there any more: unless this wallet spent it, another peer has finished the round, \
                 and that has paid us",
            ),
            SessionError::Full => f.write_str("the pool is full without us, as far as we can tell"),
            SessionError::TooManyPeers => write!(f, "the pool is for more than {MAX_PEERS} peers"),
            SessionError::Lsag(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SessionError {}

/// Messages of one type that came before what they are judged by: the newest, up to [`MAX_WAITING`] bytes.
#[derive(Default)]
struct Waiting {
    texts: VecDeque<String>,
    bytes: usize,
}

impl Waiting {
    /// Keep `text`, and say whether older ones had to go for it.
    fn push(&mut self, text: &str) -> bool {
        self.texts.push_back(text.to_string());
        self.bytes += text.len();
        let mut dropped = false;
        while self.bytes > MAX_WAITING {
            let Some(oldest) = self.texts.pop_front() else {
                break;
            };
            self.bytes -= oldest.len();
            dropped = true;
        }
        dropped
    }

    fn take(&mut self) -> VecDeque<String> {
        std::mem::take(self).texts
    }
}

/// How many registrations did not count for each reason.
#[derive(Clone, Default)]
struct Reasons(Vec<(String, usize)>);

impl Reasons {
    fn count(&mut self, why: impl std::fmt::Display) {
        let why = why.to_string();
        match self.0.iter_mut().find(|(known, _)| *known == why) {
            Some((_, times)) => *times += 1,
            None => self.0.push((why, 1)),
        }
    }
}

/// A registration that can count.
struct Kept {
    registration: Registration,
    /// Our node does not have its coin: see [`Peer::refuse_coins`].
    refused: bool,
}

struct RecoveryState {
    /// Where the recovery round pays us: see [`Peer::on_timeout`].
    address: Address,
    members: Vec<RingMember>,
    ring: Vec<PublicKey>,
    /// The outputs registered again so far.
    outputs: Vec<Reregistered>,
    /// The new transaction, once all of them are, and the new witness of each input.
    plan: Option<Recovery>,
    witnesses: Vec<Option<Witness>>,
    /// Why the round is over without a transaction. The first one may still be finished.
    stuck: Option<SessionError>,
    finished: bool,
}

/// One peer in one pool.
pub struct Peer {
    pool: Pool,
    network: Network,
    address: Address,
    coin: Coin,
    key: SecretKey,
    /// The transaction our coin comes from: see [`Peer::showing`].
    previous: Option<Transaction>,
    /// The outputs registered so far, up to `peers`.
    outputs: Vec<Address>,
    /// Ours has come back from the relay: whatever has not come before it is behind it.
    seen: bool,
    /// One came too late: see [`Peer::has_surplus`].
    surplus: bool,
    /// The outputs of the round's transaction, once they are all registered.
    template: Option<Vec<TxOut>>,
    /// The registrations that can count, ours first, so that it is never left out for one more than there are places.
    inputs: Vec<Kept>,
    /// Why the others that were read cannot.
    unusable: Reasons,
    /// The first round's transaction is out as it stands: see [`Peer::refuse_coins`].
    finished: bool,
    /// Why there is no transaction although enough registrations count, and the coins they are for.
    uncombined: Option<(TxError, Vec<Coin>)>,
    recovery: Option<RecoveryState>,
    /// Registrations that came before all outputs did, re-registrations before our ring, and new signatures before our
    /// recovery transaction.
    early_inputs: Waiting,
    early_reregisters: Waiting,
    early_resigns: Waiting,
    /// Messages were lost: somebody may be missing here.
    crowded: bool,
    /// See [`Peer::is_split`].
    split: bool,
}

impl RecoveryState {
    /// The coins of the ring.
    fn coins(&self) -> Vec<Coin> {
        let members = self.members.iter();
        members.map(|m| (m.outpoint, m.coin.clone())).collect()
    }
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer")
            .field("pool", &self.pool.id)
            .field("outputs", &self.outputs.len())
            .field("inputs", &self.inputs.len())
            .field("recovering", &self.recovery.is_some())
            .finish_non_exhaustive()
    }
}

impl Peer {
    /// Take part in `pool` with `coin` (`coin_txout`, spent with `key`: see
    /// [`tx::build_registration`]), to be paid at `address`. The coin must be in the pool's input window
    /// (R5.4); the address must be on `network`.
    pub fn new(
        pool: Pool,
        network: Network,
        address: Address,
        coin: OutPoint,
        coin_txout: TxOut,
        key: SecretKey,
    ) -> Result<Peer, SessionError> {
        if pool.peers > MAX_PEERS {
            return Err(SessionError::TooManyPeers);
        }
        let denom = pool.denom_sats();
        let value = i64::try_from(coin_txout.value.to_sat()).unwrap_or(i64::MAX);
        if value < denom.saturating_add(rules::INPUT_SLACK_MIN)
            || value > denom.saturating_add(rules::INPUT_SLACK_MAX)
        {
            return Err(SessionError::Amount(AmountError::InputWindow));
        }
        // At the highest fee rates every combined transaction is refused (R7.4), and that shows only once everybody
        // has signed. So stay out when even the smallest coins from all the others would pay too much.
        let peers = i64::from(pool.peers);
        let least_fee = rules::per_output_fee(pool.fee_rate, pool.peers)
            .saturating_mul(peers)
            .saturating_add(value.saturating_sub(denom))
            .saturating_add(rules::INPUT_SLACK_MIN.saturating_mul(peers - 1));
        if network != Network::Regtest
            && !rules::fee_in_bounds(u64::try_from(least_fee).unwrap_or(0), pool.peers as usize)
        {
            return Err(SessionError::Tx(TxError::Combine(
                "fee outside 100 to 10000 sats per input",
            )));
        }
        if coin_txout.script_pubkey == address.script_pubkey() {
            return Err(SessionError::Tx(TxError::Combine(
                "an output pays a spent scriptPubKey",
            )));
        }
        Ok(Peer {
            pool,
            network,
            address,
            coin: (coin, coin_txout),
            key,
            previous: None,
            outputs: Vec::new(),
            seen: false,
            surplus: false,
            template: None,
            inputs: Vec::new(),
            unusable: Reasons::default(),
            finished: false,
            uncombined: None,
            recovery: None,
            early_inputs: Waiting::default(),
            early_reregisters: Waiting::default(),
            early_resigns: Waiting::default(),
            crowded: false,
            split: false,
        })
    }

    /// Show `previous`, the transaction our coin comes from, wherever we sign for the coin. Electrum has it in every
    /// PSBT. The others can look it up, so it tells them nothing. But among users of the Electrum plugin the one coin
    /// without it is seen to be a vortex-ng peer's. So a coin whose transaction is too large for that
    /// ([`can_be_shown`]) had better not go into a pool.
    pub fn showing(mut self, previous: Option<Transaction>) -> Peer {
        let (outpoint, coin) = &self.coin;
        self.previous = previous.filter(|tx| {
            can_be_shown(tx)
                && tx.compute_txid() == outpoint.txid
                && tx.output.get(outpoint.vout as usize) == Some(coin)
        });
        self
    }

    fn terms(&self) -> Terms {
        Terms {
            denomination: self.pool.denomination,
            peers: self.pool.peers,
        }
    }

    fn fee_bounds(&self) -> bool {
        // The reference skips the fee bound of the combined transaction on regtest only.
        self.network != Network::Regtest
    }

    /// What we send is part of the channel whether or not the relay echoes it back to us. Our output, for which that is
    /// not so, is sent by [`Peer::start`].
    fn send(&mut self, message: PoolMessage) -> Action {
        self.take(&message.to_plaintext());
        Action::Send(message)
    }

    /// The pool it takes part in.
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Our own coin.
    pub fn our_coin(&self) -> &Coin {
        &self.coin
    }

    /// Whether all outputs are registered, and our own registration is made with them (the moment from which missing
    /// inputs mean recovery).
    pub fn has_registered(&self) -> bool {
        self.template.is_some()
    }

    /// The round is over for us, and our registration was not sent to anybody: it is as if we had made none.
    pub fn withdraw(&mut self) {
        self.template = None;
    }

    /// The transaction that spends `coins`, with the output of it that pays us.
    fn finish(&self, tx: Transaction, coins: Vec<Coin>) -> Finished {
        let first = self.address.script_pubkey();
        let recovery = self.recovery.as_ref().map(|r| r.address.script_pubkey());
        let ours =
            |o: &TxOut| o.script_pubkey == first || Some(&o.script_pubkey) == recovery.as_ref();
        let vout = tx.output.iter().position(ours).unwrap_or(0);
        Finished {
            ours: OutPoint {
                txid: tx.compute_txid(),
                vout: u32::try_from(vout).unwrap_or(0),
            },
            tx,
            coins,
        }
    }

    /// The registrations whose coins are not refused.
    fn there(&self) -> impl Iterator<Item = &Registration> {
        let there = self.inputs.iter().filter(|kept| !kept.refused);
        there.map(|kept| &kept.registration)
    }

    /// The registrations the round's transaction is made of as it stands.
    fn for_the_transaction(&self) -> Vec<&Registration> {
        tx::usable(self.there(), self.pool.peers, self.template.as_deref())
    }

    /// The registrations the ring of the recovery round is made of as it stands: all that can count, also when there
    /// are more than the pool has peers. That round's outputs are new ones, so what those of this one pay is held
    /// against nobody: else anybody could put a peer out of the ring by registering an output to the address its coin
    /// is at.
    fn for_the_ring(&self) -> Vec<&Registration> {
        tx::usable(self.there(), u32::MAX, None)
    }

    /// Every coin somebody registered so that it could count, ours first. Those refused are among them: one that our
    /// node did not have may have reached it since ([`Peer::count_again`]).
    pub fn registered_coins(&self) -> Vec<Coin> {
        let all = self.inputs.iter();
        all.map(|kept| kept.registration.spent()).collect()
    }

    /// The recovery round's transaction, from when we have signed for it: another peer may have all the signatures
    /// before we do, or without our ever getting them.
    pub fn awaited(&self) -> Option<Finished> {
        let state = self.recovery.as_ref()?;
        Some(self.finish(state.plan.as_ref()?.tx.clone(), state.coins()))
    }

    /// Our node does not have `coins` as they were registered: spent, never there, not confirmed, or of another value
    /// or scriptPubKey. A transaction with one of them is invalid, so those registrations stop counting, and a first
    /// round that was finished with one is open again: for a registration that came too late to be among the first
    /// `peers`, or for the recovery round. That one is over when a coin of its ring is among them: the ring is fixed.
    /// Fails when our own coin is.
    pub fn refuse_coins(&mut self, coins: &[Coin]) -> Result<Vec<Action>, SessionError> {
        if coins.contains(&self.coin) {
            return Err(SessionError::OurCoin);
        }
        if let Some(state) = &mut self.recovery
            && state.coins().iter().any(|coin| coins.contains(coin))
        {
            let why = SessionError::Recovery("one of its coins is not there");
            state.stuck.get_or_insert(why);
        }
        self.mark(coins, true)
    }

    /// Our node has these refused coins after all: one that had not reached it when it was asked may be there by the
    /// time the recovery round is due. Then the first round may be complete with it, and if not, every peer must come
    /// to the same ring.
    pub fn count_again(&mut self, coins: &[Coin]) -> Result<Vec<Action>, SessionError> {
        self.mark(coins, false)
    }

    fn mark(&mut self, coins: &[Coin], refused: bool) -> Result<Vec<Action>, SessionError> {
        if coins.is_empty() {
            return Ok(Vec::new());
        }
        for kept in &mut self.inputs {
            if coins.contains(&kept.registration.spent()) {
                kept.refused = refused;
            }
        }
        self.finished = false;
        self.step()
    }

    /// How many outputs of the others are registered.
    pub fn others(&self) -> usize {
        let ours = self.address.script_pubkey();
        let others = self.outputs.iter().filter(|a| a.script_pubkey() != ours);
        others.count()
    }

    /// Whether more outputs were registered than the pool has peers. Which of them count is decided by the order in which
    /// the relay got them. It sends those it has stored in another one, the newest first as a rule.
    pub fn has_surplus(&self) -> bool {
        self.surplus
    }

    /// Whether a coin was registered for other outputs than those we count. That is a sign that somebody counts
    /// those, and no proof: whoever is in the pool can make up such a coin.
    pub fn is_split(&self) -> bool {
        self.split
    }

    /// Begin: register our output.
    pub fn start(&mut self) -> Result<Vec<Action>, SessionError> {
        let address = self.address.to_string();
        rules::register_output(&mut self.outputs, &address, self.pool.peers, self.network);
        let mut actions = vec![Action::Send(PoolMessage::Output { address })];
        actions.extend(self.step()?);
        Ok(actions)
    }

    /// A decrypted message of the pool's channel arrived (ours included, if the relay echoes them).
    pub fn on_message(&mut self, plaintext: &str) -> Result<Vec<Action>, SessionError> {
        self.take(plaintext);
        self.step()
    }

    /// The inputs did not all arrive: start the recovery round, which pays us at the address `fresh` hands out. That
    /// must be a new one: no address of ours is registered twice. `fresh` is asked only when the recovery round does
    /// start: not when somebody may be missing in the ring, nor when all the others have begun it without us, nor when
    /// the fee of its transaction, which the coins decide, would be refused. A no-op before our registration, while
    /// the first round is finished, or once recovery has started. When it fails nothing has changed: the first round
    /// may still be finished with what comes.
    pub fn on_timeout(
        &mut self,
        fresh: impl FnOnce() -> Result<Address, String>,
    ) -> Result<Vec<Action>, SessionError> {
        if self.template.is_none() || self.finished || self.recovery.is_some() {
            return Ok(Vec::new());
        }
        if self.crowded {
            return Err(SessionError::Recovery(
                "messages were lost, so somebody may be missing in its ring",
            ));
        }
        if self.split {
            return Err(SessionError::Recovery(
                "somebody counts other outputs, and would be missing in its ring",
            ));
        }
        // Some of the others may have left because of it: those whose input was not out yet.
        if self.surplus {
            return Err(SessionError::Recovery(
                "more outputs were registered than the pool has peers, so somebody may be missing in its ring",
            ));
        }
        let ring = self.for_the_ring();
        // Whichever of them we left out, others would leave out other ones. And somebody with many places could have
        // each of the others make a ring of all theirs and one more: whose the new output is would be plain then.
        if ring.len() > self.pool.peers as usize {
            return Err(SessionError::Recovery(
                "more coins were registered than the pool has peers",
            ));
        }
        let members = recovery::ring_members(ring);
        if members.len() < 2 {
            return Err(SessionError::Recovery(
                "fewer than two usable inputs were registered",
            ));
        }
        if !members.iter().any(|m| m.outpoint == self.coin.0) {
            return Err(SessionError::Recovery(
                "our input is not in the ring (only P2WPKH coins are)",
            ));
        }
        recovery::recovery_amount(&members, self.pool.denomination, self.pool.fee_rate, true)
            .map_err(SessionError::Tx)?;
        let ring: Vec<PublicKey> = members.iter().map(|m| m.key).collect();
        let others = members.iter().filter(|m| m.outpoint != self.coin.0);
        let others: Vec<PublicKey> = others.map(|m| m.key).collect();
        // Our input came too late for all of them: nobody would take what we sign under a ring that has our coin in it.
        let early = self.registered_in(&ring);
        if early.is_empty() && self.registered_in(&others).len() == others.len() {
            return Err(SessionError::Recovery(
                "the others have begun it without our coin",
            ));
        }
        let address = fresh().map_err(SessionError::Address)?;
        let script = address.script_pubkey();
        if script == self.address.script_pubkey() || script == self.coin.1.script_pubkey {
            return Err(SessionError::Address("this one is used already".into()));
        }
        let message =
            recovery::build_reregister(&address.to_string(), &self.pool.id, &ring, &self.key)
                .map_err(SessionError::Lsag)?;
        self.recovery = Some(RecoveryState {
            address,
            members,
            ring,
            outputs: early,
            plan: None,
            witnesses: Vec::new(),
            stuck: None,
            finished: false,
        });
        self.early_reregisters = Waiting::default();
        let mut actions = vec![self.send(message)];
        actions.extend(self.step()?);
        Ok(actions)
    }

    /// The outputs that the others have registered again in `ring`, before ours is made.
    fn registered_in(&self, ring: &[PublicKey]) -> Vec<Reregistered> {
        let early = self.early_reregisters.texts.iter().map(String::as_str);
        recovery::collect_reregistrations(early, &self.pool.id, ring, self.network)
    }

    /// Take in a message of the channel, ours or another's. One that cannot be used is skipped (R4.5).
    fn take(&mut self, text: &str) {
        match PoolMessage::parse(text) {
            Some(PoolMessage::Output { address }) => {
                let (peers, network) = (self.pool.peers, self.network);
                self.surplus |= rules::register_output(&mut self.outputs, &address, peers, network);
                let ours = self.address.script_pubkey();
                self.seen |= rules::output_address(&address, network)
                    .is_some_and(|address| address.script_pubkey() == ours);
            }
            Some(PoolMessage::Input { .. }) => self.take_input(text),
            Some(PoolMessage::Reregister { .. }) => match &mut self.recovery {
                // A ring signature takes work for every member of the ring.
                Some(state) if state.outputs.len() < state.ring.len() => {
                    state.outputs.extend(recovery::accept_reregister(
                        text,
                        &self.pool.id,
                        &state.ring,
                        self.network,
                        &state.outputs,
                    ));
                }
                Some(_) => {}
                None => self.crowded |= self.early_reregisters.push(text),
            },
            Some(PoolMessage::Resign { psbt }) => match &mut self.recovery {
                Some(RecoveryState {
                    plan: Some(plan),
                    witnesses,
                    ..
                }) => {
                    // A chunk for another transaction, or one that does not parse, is skipped.
                    for (index, witness) in recovery::accept_resign(&psbt, plan).unwrap_or_default()
                    {
                        if let Some(slot) = witnesses.get_mut(index) {
                            slot.get_or_insert(witness);
                        }
                    }
                }
                _ => self.crowded |= self.early_resigns.push(text),
            },
            Some(PoolMessage::JoinPool { .. } | PoolMessage::Reject { .. }) | None => {}
        }
    }

    /// Keep a registration that can count, each coin once, and the reason why another cannot.
    fn take_input(&mut self, text: &str) {
        let Some(template) = &self.template else {
            self.crowded |= self.early_inputs.push(text);
            return;
        };
        let registration = match tx::read_input(text, Some(template), self.terms()) {
            None => return,
            Some(Ok((_, registration))) => registration,
            Some(Err(why)) => {
                self.split |= why == TxError::Outputs;
                return self.unusable.count(why);
            }
        };
        if let Some(why) = registration.defect() {
            return self.unusable.count(why);
        }
        let mut kept = self.inputs.iter().map(|kept| &kept.registration);
        if let Some(known) = kept.find(|r| r.spent() == registration.spent()) {
            // The relay's echo, or the same again, is no other registration.
            if *known != registration {
                self.unusable.count("its coin is registered already");
            }
            return;
        }
        if self.inputs.len() >= MAX_INPUTS {
            self.crowded = true;
            let Some(oldest) = self.inputs.iter().position(|kept| kept.refused) else {
                return self.unusable.count("there was no room for it");
            };
            self.inputs.remove(oldest);
            self.unusable.count(NO_SUCH_COIN);
        }
        self.inputs.push(Kept {
            registration,
            refused: false,
        });
    }

    /// Go as far as what is there allows.
    fn step(&mut self) -> Result<Vec<Action>, SessionError> {
        let mut actions = Vec::new();
        actions.extend(self.settle()?);
        actions.extend(self.first_round());
        actions.extend(self.resign());
        actions.extend(self.recovery_round());
        Ok(actions)
    }

    /// Once all outputs are registered, and ours has come back: make our registration for them, and judge those that came
    /// earlier.
    fn settle(&mut self) -> Result<Option<Action>, SessionError> {
        if self.template.is_some() || self.outputs.len() < self.pool.peers as usize {
            return Ok(None);
        }
        let scripts: Vec<ScriptBuf> = self.outputs.iter().map(Address::script_pubkey).collect();
        // One that finds no place here before ours has come back has ours with the others. When the relay was away
        // meanwhile that need not be so, and nobody knows whose outputs the others count.
        if !scripts.contains(&self.address.script_pubkey()) || (self.surplus && !self.seen) {
            return Err(SessionError::Full);
        }
        if !self.seen {
            return Ok(None);
        }
        let (outpoint, txout) = &self.coin;
        let sats = rules::check_amounts(
            self.pool.denomination,
            self.pool.fee_rate,
            self.pool.peers,
            &scripts,
        )
        .map_err(SessionError::Amount)?;
        rules::check_input(txout.value.to_sat(), self.pool.denomination, sats)
            .map_err(SessionError::Amount)?;
        let template = tx::template(&scripts, sats);
        let psbt = tx::build_registration(
            *outpoint,
            txout,
            &template,
            &self.address.script_pubkey(),
            self.pool.peers,
            &self.key,
            self.previous.as_ref(),
        )
        .map_err(SessionError::Tx)?;
        self.template = Some(template);
        let psbt = tx::text(&psbt);
        let input = self.send(PoolMessage::Input { psbt });
        for text in self.early_inputs.take() {
            self.take(&text);
        }
        Ok(Some(input))
    }

    /// The first round's transaction, as soon as enough registrations count. That may be when the recovery round runs
    /// already: its last registration came after our time was up, and before that of a peer who then finished it.
    fn first_round(&mut self) -> Option<Action> {
        if self.finished {
            return None;
        }
        let template = self.template.as_deref()?;
        let chosen = self.for_the_transaction();
        if chosen.len() < self.pool.peers as usize {
            self.uncombined = None;
            return None;
        }
        let coins: Vec<Coin> = chosen.iter().map(|r| r.spent()).collect();
        if self.uncombined.as_ref().is_some_and(|(_, c)| *c == coins) {
            return None;
        }
        let chosen: Vec<Registration> = chosen.into_iter().cloned().collect();
        match tx::combine(&chosen, template, self.fee_bounds()) {
            Ok(tx) => {
                self.finished = true;
                self.uncombined = None;
                Some(Action::Broadcast(self.finish(tx, coins)))
            }
            // Only the fee can still be wrong with them (R7.4).
            Err(why) => {
                self.uncombined = Some((why, coins.clone()));
                Some(Action::Check(coins))
            }
        }
    }

    /// Once everybody in the ring has registered an output again: sign our coin for the transaction that makes. If it
    /// makes none, only the recovery round is over: the first one may still be finished.
    fn resign(&mut self) -> Option<Action> {
        let state = self.recovery.as_mut()?;
        if state.plan.is_some() || state.stuck.is_some() || state.outputs.len() < state.ring.len() {
            return None;
        }
        let outputs = state.outputs.iter();
        let scripts: Vec<ScriptBuf> = outputs.map(|o| o.address.script_pubkey()).collect();
        let (denomination, fee_rate) = (self.pool.denomination, self.pool.fee_rate);
        let signed =
            recovery::recovery_transaction(&state.members, &scripts, denomination, fee_rate, true)
                .and_then(|plan| {
                    let (ours, previous) = (state.address.script_pubkey(), self.previous.as_ref());
                    let resign = recovery::build_resign(&plan, &ours, &self.key, previous)?;
                    Ok((plan, resign))
                });
        let (plan, resign) = match signed {
            Ok(signed) => signed,
            Err(why) => {
                state.stuck = Some(SessionError::Tx(why));
                return None;
            }
        };
        state.witnesses = vec![None; state.members.len()];
        state.plan = Some(plan);
        let resign = self.send(resign);
        for text in self.early_resigns.take() {
            self.take(&text);
        }
        Some(resign)
    }

    /// The recovery round's transaction, once every input is signed.
    fn recovery_round(&mut self) -> Option<Action> {
        let state = self.recovery.as_mut().filter(|state| !state.finished)?;
        let tx = recovery::finish(state.plan.as_ref()?, &state.witnesses)?;
        state.finished = true;
        let coins = state.coins();
        Some(Action::Broadcast(self.finish(tx, coins)))
    }

    /// How far the round got.
    fn standing(&self) -> String {
        let peers = self.pool.peers;
        let Some(recovery) = &self.recovery else {
            if self.template.is_some() {
                let count = self.for_the_transaction().len();
                return format!("{count} of {peers} inputs count");
            }
            let count = self.outputs.len();
            let ours = self.address.script_pubkey();
            let ours = self.outputs.iter().any(|a| a.script_pubkey() == ours);
            let but = if ours && !self.seen && count == peers as usize {
                ", but ours has not come back from the relay"
            } else {
                ""
            };
            return format!("{count} of {peers} outputs were registered{but}");
        };
        let ring = recovery.ring.len();
        if recovery.plan.is_some() {
            let signed = recovery.witnesses.iter().flatten().count();
            return format!("in the recovery round {signed} of {ring} inputs were signed");
        }
        let outputs = recovery.outputs.len();
        format!("in the recovery round {outputs} of {ring} outputs were registered")
    }

    /// What a round that ended without a transaction was short of, for its user: how far it got, and the registrations
    /// that did not count, with the reasons (R7.3: a registration is never dropped silently).
    pub fn shortfalls(&self) -> Vec<String> {
        let mut reasons = self.unusable.clone();
        let mut chosen: Vec<&Registration> = Vec::new();
        for Kept {
            registration,
            refused,
        } in &self.inputs
        {
            if *refused {
                reasons.count(NO_SUCH_COIN);
                continue;
            }
            match registration.objection(&chosen, self.template.as_deref()) {
                Some(why) => reasons.count(why),
                None => chosen.push(registration),
            }
        }
        let why = if self.outputs.len() < self.pool.peers as usize {
            "not all outputs were registered"
        } else {
            "the relay had not shown our own output"
        };
        for _ in &self.early_inputs.texts {
            reasons.count(why);
        }
        let mut short = vec![self.standing()];
        for (why, times) in reasons.0 {
            short.push(format!("{times} registration(s) did not count: {why}"));
        }
        short.extend(self.uncombined.as_ref().map(|(why, _)| why.to_string()));
        let stuck = self.recovery.as_ref().and_then(|r| r.stuck.as_ref());
        short.extend(stuck.map(SessionError::to_string));
        if self.crowded {
            short.push("there were more messages than could be kept".to_string());
        }
        short
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Message, Secp256k1};
    use bitcoin::sighash::SighashCache;
    use bitcoin::{
        Amount, CompressedPublicKey, EcdsaSighashType, Psbt, Sequence, Txid, WitnessProgram,
        WitnessVersion, ecdsa,
    };

    use super::*;

    fn key(byte: u8) -> SecretKey {
        SecretKey::from_slice(&[byte; 32]).unwrap()
    }

    fn address(k: &SecretKey) -> Address {
        Address::p2wpkh(
            &CompressedPublicKey(k.public_key(&Secp256k1::new())),
            Network::Regtest,
        )
    }

    /// The address the recovery round pays the owner of `key(i)` at.
    fn fresh(i: u8) -> Address {
        address(&key(180 + i))
    }

    /// The first messages of the recovery round: `peers` are `peer(1)`, `peer(2)` and so on.
    fn time_out(peers: &mut [Peer]) -> Vec<String> {
        (1..)
            .zip(peers)
            .flat_map(|(i, p)| sends(p.on_timeout(|| Ok(fresh(i))).unwrap()))
            .collect()
    }

    fn pool(peers: u32) -> Pool {
        Pool::create(
            &key(200),
            "pool1",
            0.001,
            peers,
            2_000_000_000,
            "wss://relay.example",
            2.5,
        )
        .unwrap()
    }

    fn peer(i: u8, peers: u32) -> Peer {
        let coin = TxOut {
            value: Amount::from_sat(101_000 + u64::from(i)),
            script_pubkey: address(&key(i)).script_pubkey(),
        };
        let outpoint = OutPoint {
            txid: Txid::from_byte_array([i; 32]),
            vout: u32::from(i),
        };
        Peer::new(
            pool(peers),
            Network::Regtest,
            address(&key(100 + i)),
            outpoint,
            coin,
            key(i),
        )
        .unwrap()
    }

    /// Deliver every sent message to every peer until the channel is quiet. Returns what each peer finished.
    fn finish(peers: &mut [Peer], queue: Vec<String>) -> Vec<Option<Finished>> {
        let mut finished: Vec<Option<Finished>> = vec![None; peers.len()];
        let mut queue = VecDeque::from(queue);
        while let Some(message) = queue.pop_front() {
            for (peer, finished) in peers.iter_mut().zip(&mut finished) {
                for action in peer.on_message(&message).unwrap() {
                    match action {
                        Action::Send(message) => queue.push_back(message.to_plaintext()),
                        Action::Broadcast(f) => *finished = Some(f),
                        Action::Check(_) => {}
                    }
                }
            }
        }
        finished
    }

    /// [`finish`], for the transactions alone.
    fn run(peers: &mut [Peer], queue: Vec<String>) -> Vec<Option<Transaction>> {
        let finished = finish(peers, queue).into_iter();
        finished.map(|f| f.map(|f| f.tx)).collect()
    }

    fn sends(actions: Vec<Action>) -> Vec<String> {
        actions
            .into_iter()
            .filter_map(|a| match a {
                Action::Send(message) => Some(message.to_plaintext()),
                Action::Broadcast(_) | Action::Check(_) => None,
            })
            .collect()
    }

    /// The first messages of a round.
    fn start(peers: &mut [Peer]) -> Vec<String> {
        let first = peers.iter_mut().map(|p| sends(p.start().unwrap()));
        first.flatten().collect()
    }

    /// The registration of an output to an address on another network.
    fn elsewhere() -> String {
        let public = CompressedPublicKey(key(9).public_key(&Secp256k1::new()));
        let address = Address::p2wpkh(&public, Network::Bitcoin).to_string();
        PoolMessage::Output { address }.to_plaintext()
    }

    /// The registration of an output to the address of `key(k)`.
    fn output(k: u8) -> String {
        let address = address(&key(k)).to_string();
        PoolMessage::Output { address }.to_plaintext()
    }

    /// The outputs of a pool whose peers are paid at the addresses of `keys`.
    fn template_for(keys: &[u8]) -> Vec<TxOut> {
        let scripts: Vec<ScriptBuf> = keys
            .iter()
            .map(|k| address(&key(*k)).script_pubkey())
            .collect();
        tx::template(&scripts, 99_750)
    }

    #[test]
    fn three_peers_reach_the_same_coinjoin() {
        let mut peers: Vec<Peer> = (1..=3).map(|i| peer(i, 3)).collect();
        let queue = start(&mut peers);
        let finished: Vec<Finished> = finish(&mut peers, queue)
            .into_iter()
            .map(|f| f.expect("a transaction"))
            .collect();
        let first = &finished[0].tx;
        assert!(
            finished.iter().all(|f| f.tx == *first),
            "every peer builds the same transaction"
        );
        assert_eq!((first.input.len(), first.output.len()), (3, 3));
        assert!(first.output.iter().all(|o| o.value.to_sat() == 99_750));
        for (i, (p, f)) in (1..).zip(peers.iter().zip(&finished)) {
            let paid = &first.output[f.ours.vout as usize].script_pubkey;
            assert_eq!(*paid, address(&key(100 + i)).script_pubkey());
            assert_eq!(f.ours.txid, first.compute_txid());
            // Our own coin first, and each registration once, the relay's echo of ours too.
            assert_eq!(f.coins.len(), 3);
            assert_eq!(f.coins[0], *p.our_coin());
            assert_eq!(p.inputs.len(), 3);
            assert_eq!(p.shortfalls(), ["3 of 3 inputs count"]);
        }
        // Nothing more happens after the round, and a timeout is a no-op.
        assert!(peers[0].on_message("anything").unwrap().is_empty());
        let unasked = || panic!("no recovery round, no address");
        assert!(peers[0].on_timeout(unasked).unwrap().is_empty());
    }

    #[test]
    fn junk_takes_no_room_from_the_messages_that_count() {
        // The third peer has a coin and a place. It knows the others' outputs, and its own, before it says it.
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 3)).collect();
        let sound = registration(
            &coin(3, 101_000, 3),
            3,
            &template_for(&[101, 102, 150]),
            tx::REGISTRATION_SEQUENCE,
        );
        let mut queue = vec![input(&sound)];
        for i in 0..10 * MAX_INPUTS as u32 {
            // PSBTs that can be read and are no registrations, and things that cannot be read at all.
            let mut psbt = sound.clone();
            psbt.unsigned_tx.lock_time = bitcoin::absolute::LockTime::from_consensus(1 + i);
            let psbt = psbt.to_string();
            queue.push(PoolMessage::Resign { psbt: psbt.clone() }.to_plaintext());
            queue.push(PoolMessage::Input { psbt }.to_plaintext());
            queue.push(format!("junk {i}"));
            queue.push(format!(r#"{{"type": "reject", "reason": "{i}"}}"#));
            queue.push(format!(r#"{{"type": "output", "address": "nowhere {i}"}}"#));
            queue.push(format!(r#"{{"type": "input", "psbt": "none {i}"}}"#));
            // A place that is taken already, claimed again in other words.
            let again = output(150);
            let again = again.trim_end_matches('}');
            queue.push(format!(r#"{again}, "n": {i}}}"#));
            // Signatures over nothing.
            queue.push(
                PoolMessage::Reregister {
                    address: address(&key(151)).to_string(),
                    sig: base64_json(r#"{"Y0":"","S":[],"C":[]}"#),
                    key_image: format!("{i}"),
                    pool_id: "pool1".into(),
                }
                .to_plaintext(),
            );
        }
        let junk = queue.clone();
        queue.extend(start(&mut peers));
        let txs = run(&mut peers, queue);
        assert!(txs[0].is_some() && txs[0] == txs[1]);
        for p in &peers {
            assert_eq!(p.inputs.len(), 3);
            assert!(!p.crowded);
        }

        // The same before a round that has to be recovered.
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 3)).collect();
        let mut queue = junk[1..].to_vec();
        queue.extend(start(&mut peers));
        let txs = run(&mut peers, queue);
        assert!(txs.iter().all(Option::is_none));
        recover(peers);
    }

    /// The text of a `sig` field that holds this JSON.
    fn base64_json(json: &str) -> String {
        use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
        BASE64_STANDARD.encode(json)
    }

    #[test]
    fn nobody_signs_for_a_ring_that_somebody_may_be_missing_in() {
        let lost = Err(SessionError::Recovery(
            "messages were lost, so somebody may be missing in its ring",
        ));
        let unasked = || panic!("no recovery round, no address");
        // More than can wait, before all outputs are there: the oldest have to go, whoever sent them.
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 3)).collect();
        let psbt = "A".repeat(MAX_WAITING / 4);
        let flood = |i: usize| PoolMessage::Input {
            psbt: format!("{i}{psbt}"),
        };
        let mut queue: Vec<String> = (0..3).map(|i| flood(i).to_plaintext()).collect();
        queue.extend(start(&mut peers));
        queue.push(output(150));
        let txs = run(&mut peers, queue);
        assert!(txs.iter().all(Option::is_none));
        assert!(peers.iter().all(|p| !p.crowded && p.inputs.len() == 2));
        recover(peers);

        let mut one = peer(1, 3);
        one.start().unwrap();
        for i in 0..5 {
            assert!(one.on_message(&flood(i).to_plaintext()).unwrap().is_empty());
        }
        assert!(one.early_inputs.bytes <= MAX_WAITING);
        assert_eq!(
            one.shortfalls(),
            [
                "1 of 3 outputs were registered",
                "3 registration(s) did not count: not all outputs were registered",
                "there were more messages than could be kept",
            ]
        );
        for k in [101, 150, 151] {
            one.on_message(&output(k)).unwrap();
        }
        assert!(one.has_registered());
        assert_eq!(one.on_timeout(unasked), lost);

        // More coins than anybody has: there is no telling which of them are there.
        let (mut peers, _) = spoiled(|_| Vec::new());
        let template = peers[0].template.clone().unwrap();
        let p = &mut peers[0];
        let made_up = |i: usize| {
            let k = u8::try_from(20 + i).unwrap();
            let coin = coin(k, 101_000, k);
            let psbt = registration(&coin, k, &template, tx::REGISTRATION_SEQUENCE);
            (coin, input(&psbt))
        };
        for i in p.inputs.len()..MAX_INPUTS {
            p.on_message(&made_up(i).1).unwrap();
        }
        assert_eq!((p.inputs.len(), p.crowded), (MAX_INPUTS, false));
        p.on_message(&made_up(MAX_INPUTS).1).unwrap();
        assert_eq!((p.inputs.len(), p.crowded), (MAX_INPUTS, true));
        let short = p.shortfalls();
        let no_room = "1 registration(s) did not count: there was no room for it";
        assert!(short.iter().any(|s| s == no_room), "{short:?}");
        // One that is not there makes room.
        let (gone, _) = made_up(2);
        p.refuse_coins(std::slice::from_ref(&gone)).unwrap();
        p.on_message(&made_up(MAX_INPUTS).1).unwrap();
        assert_eq!(p.inputs.len(), MAX_INPUTS);
        assert!(!p.registered_coins().contains(&gone));
        assert!(p.shortfalls().iter().any(|s| s.contains(NO_SUCH_COIN)));
    }

    #[test]
    fn there_is_no_ring_after_an_output_too_many() {
        let (mut peers, _) = spoiled(|_| Vec::new());
        let unasked = || panic!("no recovery round, no address");
        assert!(peers[0].on_message(&output(151)).unwrap().is_empty());
        assert_eq!(
            peers[0].on_timeout(unasked),
            Err(SessionError::Recovery(
                "more outputs were registered than the pool has peers, so somebody may be missing in its ring",
            ))
        );
    }

    #[test]
    fn there_is_no_ring_that_the_others_have_begun_without_us() {
        // Four slots: three honest peers and one that registers an output and never an input.
        let four = || {
            let mut peers: Vec<Peer> = (1..=3).map(|i| peer(i, 4)).collect();
            let mut queue = vec![output(150)];
            queue.extend(start(&mut peers));
            let mut inputs = Vec::new();
            for text in queue {
                for p in &mut peers {
                    inputs.extend(sends(p.on_message(&text).unwrap()));
                }
            }
            assert_eq!(inputs.len(), 3);
            (peers, inputs)
        };
        let unasked = || panic!("no recovery round, no address");
        let (mut peers, inputs) = four();
        // The first two have not heard of the third one's input when their time is up.
        for p in &mut peers {
            for input in &inputs[..2] {
                p.on_message(input).unwrap();
            }
        }
        let theirs = time_out(&mut peers[..2]);
        assert_eq!(theirs.len(), 2);
        for text in &theirs {
            peers[2].on_message(text).unwrap();
        }
        let without_us = SessionError::Recovery("the others have begun it without our coin");
        assert_eq!(peers[2].on_timeout(unasked), Err(without_us));

        // It takes all of them, and not one.
        let (mut peers, inputs) = four();
        for text in inputs[..2].iter().chain(&theirs[..1]).chain(&theirs[..1]) {
            peers[2].on_message(text).unwrap();
        }
        let begun = peers[2].on_timeout(|| Ok(fresh(3))).unwrap();
        assert_eq!(sends(begun).len(), 1);

        // One that has begun it with us is enough.
        let (mut peers, inputs) = four();
        for p in &mut peers {
            for input in &inputs {
                p.on_message(input).unwrap();
            }
        }
        let first = time_out(&mut peers[..1]);
        for text in theirs.iter().chain(&first) {
            peers[2].on_message(text).unwrap();
        }
        assert_eq!(
            sends(peers[2].on_timeout(|| Ok(fresh(3))).unwrap()).len(),
            1
        );
        assert_eq!(peers[2].recovery.as_ref().unwrap().outputs.len(), 2);
    }

    #[test]
    fn a_pool_for_too_many_peers_is_not_entered() {
        let coin = |peers| {
            Peer::new(
                pool(peers),
                Network::Regtest,
                address(&key(101)),
                OutPoint::null(),
                TxOut {
                    value: Amount::from_sat(101_000),
                    script_pubkey: address(&key(1)).script_pubkey(),
                },
                key(1),
            )
        };
        assert!(coin(MAX_PEERS).is_ok());
        for peers in [MAX_PEERS + 1, u32::MAX] {
            assert_eq!(coin(peers).err(), Some(SessionError::TooManyPeers));
        }
    }

    #[test]
    fn a_withheld_input_is_recovered_from_by_the_others() {
        // Four slots: three honest peers and one that registers an output and never an input.
        let mut peers: Vec<Peer> = (1..=3).map(|i| peer(i, 4)).collect();
        let mut queue = vec![output(150)];
        queue.extend(start(&mut peers));
        let txs = run(&mut peers, queue);
        assert!(
            txs.iter().all(Option::is_none),
            "three inputs for four outputs: no transaction"
        );
        assert!(peers.iter().all(Peer::has_registered));

        // The inputs never complete: every honest peer times out and the recovery round runs.
        let queue = time_out(&mut peers);
        let finished: Vec<Finished> = finish(&mut peers, queue)
            .into_iter()
            .map(|f| f.expect("a recovery transaction"))
            .collect();
        let first = &finished[0].tx;
        assert!(finished.iter().all(|f| f.tx == *first));
        assert_eq!(
            (first.input.len(), first.output.len()),
            (3, 3),
            "the absent peer's output is gone"
        );
        // 100 * 3 + 68 * 3 + 100 = 604 vbytes at 2.5 sat/vB: 1510 // 3 = 503 per output.
        assert!(
            first
                .output
                .iter()
                .all(|o| o.value.to_sat() == 100_000 - 503)
        );
        assert!(first.input.iter().all(|i| i.witness.len() == 2));
        // Nobody is paid at the address registered in the first round.
        for (i, f) in (1..).zip(&finished) {
            let paid = &first.output[f.ours.vout as usize].script_pubkey;
            assert_eq!(*paid, fresh(i).script_pubkey());
            assert_eq!(f.coins.len(), 3);
        }
    }

    #[test]
    fn the_recovery_round_needs_an_address_that_was_not_used() {
        let (mut peers, _) = spoiled(|_| Vec::new());
        for used in [address(&key(101)), address(&key(1))] {
            let refused = peers[0].on_timeout(|| Ok(used));
            assert!(matches!(refused, Err(SessionError::Address(_))));
        }
        let none = peers[0].on_timeout(|| Err("the wallet is locked".into()));
        assert_eq!(
            none,
            Err(SessionError::Address("the wallet is locked".into()))
        );
        recover(peers);
    }

    /// A coin worth `sats` at the address of `key(k)`, named by `i`.
    fn coin(i: u8, sats: u64, k: u8) -> (OutPoint, TxOut) {
        let outpoint = OutPoint {
            txid: Txid::from_byte_array([i; 32]),
            vout: u32::from(i),
        };
        let txout = TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: address(&key(k)).script_pubkey(),
        };
        (outpoint, txout)
    }

    /// The registration of `coin`, signed by `key(k)` for `template` with any nSequence.
    fn registration(
        coin: &(OutPoint, TxOut),
        k: u8,
        template: &[TxOut],
        sequence: Sequence,
    ) -> Psbt {
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: coin.0,
                sequence,
                ..Default::default()
            }],
            output: template.to_vec(),
        };
        let sighash_type = EcdsaSighashType::AllPlusAnyoneCanPay;
        let digest = SighashCache::new(&mut tx)
            .p2wpkh_signature_hash(0, &coin.1.script_pubkey, coin.1.value, sighash_type)
            .unwrap();
        let secp = Secp256k1::new();
        let signature = ecdsa::Signature {
            signature: secp.sign_ecdsa(&Message::from_digest(digest.to_byte_array()), &key(k)),
            sighash_type,
        };
        let witness = Witness::p2wpkh(&signature, &key(k).public_key(&secp));
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(coin.1.clone());
        psbt.inputs[0].final_script_witness = Some(witness);
        psbt
    }

    fn input(psbt: &Psbt) -> String {
        PoolMessage::Input {
            psbt: psbt.to_string(),
        }
        .to_plaintext()
    }

    /// Two honest peers in a pool of three whose third peer pays `address(&key(150))` and sends the inputs
    /// `spoil` makes for the template, before theirs. Returns the two and what they broadcast.
    fn spoiled(spoil: impl Fn(&[TxOut]) -> Vec<Psbt>) -> (Vec<Peer>, Vec<Option<Transaction>>) {
        let template = template_for(&[101, 102, 150]);
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 3)).collect();
        let mut queue: Vec<String> = spoil(&template).iter().map(input).collect();
        queue.extend(start(&mut peers));
        queue.push(output(150));
        let txs = run(&mut peers, queue);
        (peers, txs)
    }

    /// The transaction both peers reach in the recovery round, which spends their two coins only.
    fn recover(mut peers: Vec<Peer>) {
        let queue = time_out(&mut peers);
        let txs = run(&mut peers, queue);
        let first = txs[0].clone().expect("a recovery transaction");
        assert_eq!(txs[1].as_ref(), Some(&first));
        let spent: Vec<OutPoint> = first.input.iter().map(|i| i.previous_output).collect();
        assert_eq!(spent, [peers[0].coin.0, peers[1].coin.0]);
        assert_eq!(first.output.len(), 2);
    }

    #[test]
    fn a_registration_that_would_spoil_the_transaction_is_skipped() {
        let honest = tx::REGISTRATION_SEQUENCE;
        // Sound, it completes the round: the cases below differ from it in one thing each.
        let sound = coin(3, 101_000, 3);
        let (_, txs) = spoiled(|t| vec![registration(&sound, 3, t, honest)]);
        assert!(txs.iter().all(Option::is_some));

        // A coin whose signature cannot be checked here.
        let unchecked = |t: &[TxOut]| {
            let mut psbt = registration(&sound, 3, t, honest);
            let script = ScriptBuf::from_bytes(vec![0x51]).to_p2wsh();
            psbt.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey = script;
            psbt.inputs[0].final_script_witness = Some(Witness::from_slice(&[[7u8; 3]]));
            vec![psbt]
        };
        // Its nSequence keeps the whole transaction out of the chain for 65,535 blocks.
        let locked = |t: &[TxOut]| vec![registration(&sound, 3, t, Sequence(0xffff))];
        let cases = [
            ("can be checked", spoiled(unchecked)),
            ("relative lock time", spoiled(locked)),
        ];
        for (why, (peers, txs)) in cases {
            assert!(txs.iter().all(Option::is_none), "{why}");
            for p in &peers {
                let short = p.shortfalls();
                assert!(short.iter().any(|s| s.contains(why)), "{short:?}");
            }
            recover(peers);
        }
        // It spends the address that the same peer has itself paid at. That spoils this transaction only: the
        // recovery round has other outputs, and waits for this peer too.
        let reused = coin(3, 101_000, 150);
        let (peers, txs) = spoiled(|t| vec![registration(&reused, 150, t, honest)]);
        assert!(txs.iter().all(Option::is_none));
        for p in &peers {
            assert_eq!(p.for_the_transaction().len(), 2);
            assert_eq!(p.for_the_ring().len(), 3);
            assert!(p.registered_coins().contains(&reused));
        }
        // Of two coins at one address the first counts, and the second leaves its place to somebody else.
        let twin = coin(4, 102_000, 3);
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 4)).collect();
        let template = template_for(&[101, 102, 150, 151]);
        let mut queue = vec![output(150), output(151)];
        for (coin, k) in [(&sound, 3), (&twin, 3), (&coin(5, 101_500, 5), 5)] {
            queue.push(input(&registration(coin, k, &template, honest)));
        }
        queue.extend(start(&mut peers));
        let txs = run(&mut peers, queue);
        let first = txs[0].clone().expect("a transaction");
        assert_eq!(txs[1].as_ref(), Some(&first));
        assert!(first.input.iter().all(|i| i.previous_output != twin.0));
    }

    #[test]
    fn an_output_to_a_coins_address_does_not_put_its_owner_out_of_the_ring() {
        // The third peer knows where the first one's coin is, registers an output there, and no input.
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 3)).collect();
        let mut queue = vec![output(1)];
        queue.extend(start(&mut peers));
        let txs = run(&mut peers, queue);
        assert!(txs.iter().all(Option::is_none));
        for p in &peers {
            let short = p.shortfalls();
            assert!(
                short.iter().any(|s| s.contains("pays its coin's address")),
                "{short:?}"
            );
        }
        recover(peers);
    }

    #[test]
    fn a_made_up_coin_does_not_end_the_round_on_the_fee() {
        // At 70 sat/vB three honest coins of 2,750 over the denomination pay 29,250 sats of 30,000. One of 5,000
        // over it, which nobody has to own, takes the transaction past that.
        let relay = "wss://relay.example";
        let pool = Pool::create(&key(200), "p", 0.001, 3, 2_000_000_000, relay, 70.0).unwrap();
        let on_signet = |k: u8| {
            let public = CompressedPublicKey(key(k).public_key(&Secp256k1::new()));
            Address::p2wpkh(&public, Network::Signet)
        };
        let mut peers: Vec<Peer> = (1..=3)
            .map(|i| {
                let (outpoint, txout) = coin(i, 102_750, i);
                let ours = on_signet(100 + i);
                Peer::new(pool.clone(), Network::Signet, ours, outpoint, txout, key(i)).unwrap()
            })
            .collect();
        let scripts: Vec<ScriptBuf> = [101, 102, 103]
            .map(|k| on_signet(k).script_pubkey())
            .to_vec();
        let made_up = coin(9, 105_000, 9);
        let template = tx::template(&scripts, 93_000);
        let false_one = registration(&made_up, 9, &template, tx::REGISTRATION_SEQUENCE);
        let mut queue = VecDeque::from([input(&false_one)]);
        queue.extend(start(&mut peers));
        let mut asked: Vec<Vec<Vec<Coin>>> = vec![Vec::new(); 3];
        while let Some(message) = queue.pop_front() {
            for (p, asked) in peers.iter_mut().zip(&mut asked) {
                for action in p.on_message(&message).unwrap() {
                    match action {
                        Action::Send(message) => queue.push_back(message.to_plaintext()),
                        Action::Check(coins) => asked.push(coins),
                        Action::Broadcast(_) => panic!("the fee is too high"),
                    }
                }
            }
        }
        for (p, asked) in peers.iter_mut().zip(asked) {
            // The transport is told at once, before anybody can have finished the round without us, and once.
            let [coins] = asked.as_slice() else {
                panic!("{asked:?}")
            };
            assert!(coins.contains(p.our_coin()) && coins.contains(&made_up));
            assert!(p.registered_coins().contains(&made_up));
            let short = p.shortfalls();
            assert!(short.iter().any(|s| s.contains("fee outside")), "{short:?}");
            // Without it the third honest coin counts, and the round completes.
            let actions = p.refuse_coins(std::slice::from_ref(&made_up)).unwrap();
            let [Action::Broadcast(finished)] = actions.as_slice() else {
                panic!("{actions:?}")
            };
            let inputs = finished.tx.input.iter();
            let spent: Vec<OutPoint> = inputs.map(|i| i.previous_output).collect();
            assert_eq!(spent, [1, 2, 3].map(|i| coin(i, 0, i).0));
        }
    }

    #[test]
    fn a_ring_signature_is_checked_once() {
        let (mut peers, _) = spoiled(|_| Vec::new());
        let mut queue = sends(peers[0].on_timeout(|| Ok(fresh(1))).unwrap());
        let ring = peers[0].recovery.as_ref().unwrap().ring.clone();
        let before = crate::lsag::CHECKED.get();
        for i in 0..20u8 {
            // Well formed, and signed for another pool.
            let address = address(&key(60 + i)).to_string();
            let message = recovery::build_reregister(&address, "elsewhere", &ring, &key(2));
            let text = message.unwrap().to_plaintext();
            assert!(peers[0].on_message(&text).unwrap().is_empty());
        }
        assert_eq!(crate::lsag::CHECKED.get() - before, 20);
        // They take nobody's place.
        queue.extend(sends(peers[1].on_timeout(|| Ok(fresh(2))).unwrap()));
        let txs = run(&mut peers, queue);
        assert!(txs[0].is_some() && txs[0] == txs[1]);
    }

    #[test]
    fn a_failed_round_says_what_it_was_short_of() {
        let mut one = peer(1, 3);
        one.start().unwrap();
        assert_eq!(one.shortfalls(), ["1 of 3 outputs were registered"]);
        let (mut peers, _) = spoiled(|_| Vec::new());
        for psbt in ["none", "nothing"] {
            let unreadable = PoolMessage::Input { psbt: psbt.into() }.to_plaintext();
            assert!(peers[0].on_message(&unreadable).unwrap().is_empty());
        }
        assert_eq!(
            peers[0].shortfalls(),
            [
                "2 of 3 inputs count",
                "2 registration(s) did not count: not a registration: unreadable PSBT",
            ]
        );
        peers[0].on_timeout(|| Ok(fresh(1))).unwrap();
        let standing = "in the recovery round 1 of 2 outputs were registered";
        assert_eq!(peers[0].shortfalls()[0], standing);
        let theirs = sends(peers[1].on_timeout(|| Ok(fresh(2))).unwrap());
        peers[0].on_message(&theirs[0]).unwrap();
        let standing = "in the recovery round 1 of 2 inputs were signed";
        assert_eq!(peers[0].shortfalls()[0], standing);
    }

    #[test]
    fn our_input_waits_until_our_output_has_come_back() {
        let mut one = peer(1, 3);
        one.start().unwrap();
        for k in [150, 151] {
            assert!(one.on_message(&output(k)).unwrap().is_empty());
        }
        // It would be for outputs that the others may not have yet.
        assert!(!one.has_registered());
        let unasked = || panic!("no recovery round, no address");
        assert_eq!(one.on_timeout(unasked), Ok(Vec::new()));
        let standing = "3 of 3 outputs were registered, but ours has not come back from the relay";
        assert_eq!(one.shortfalls(), [standing]);
        let input = PoolMessage::Input {
            psbt: "theirs".into(),
        };
        assert!(one.on_message(&input.to_plaintext()).unwrap().is_empty());
        let waits = "1 registration(s) did not count: the relay had not shown our own output";
        assert_eq!(one.shortfalls(), [standing, waits]);
        let sent = sends(one.on_message(&output(101)).unwrap());
        assert_eq!(sent.len(), 1);
        assert!(one.has_registered() && !one.has_surplus());
    }

    #[test]
    fn a_place_that_another_output_has_taken_before_ours_is_not_ours() {
        let one = || {
            let mut one = peer(1, 3);
            assert!(one.on_message(&output(150)).unwrap().is_empty());
            one.start().unwrap();
            assert!(one.on_message(&output(151)).unwrap().is_empty());
            // The same again, and ones that are not of this network, take nobody's place.
            let elsewhere = elsewhere();
            for text in [&output(151), &output(150), &elsewhere] {
                assert!(one.on_message(text).unwrap().is_empty());
            }
            one
        };
        // The relay had three others before it had ours.
        let mut late = one();
        assert_eq!(late.on_message(&output(152)), Err(SessionError::Full));
        assert!(!late.has_registered());
        // It had ours before the third, which is one too many then.
        let mut there = one();
        assert_eq!(sends(there.on_message(&output(101)).unwrap()).len(), 1);
        assert!(there.on_message(&output(152)).unwrap().is_empty());
        assert!(there.has_registered() && there.has_surplus());
    }

    #[test]
    fn there_is_no_ring_without_somebody_who_counts_other_outputs() {
        let theirs = coin(3, 101_000, 3);
        let elsewhere = |template: &[TxOut]| {
            vec![registration(
                &theirs,
                3,
                template,
                tx::REGISTRATION_SEQUENCE,
            )]
        };
        let split = Err(SessionError::Recovery(
            "somebody counts other outputs, and would be missing in its ring",
        ));
        let unasked = || panic!("no recovery round, no address");
        // Whether that shows before all of ours are there or after.
        let (mut early, _) = spoiled(|_| elsewhere(&template_for(&[101, 102, 151])));
        let (mut late, _) = spoiled(|_| Vec::new());
        assert!(early.iter().all(Peer::is_split) && !late.iter().any(Peer::is_split));
        for psbt in elsewhere(&template_for(&[101, 102, 151])) {
            late[0].on_message(&input(&psbt)).unwrap();
        }
        assert!(late[0].is_split());
        for p in [&mut early[0], &mut late[0]] {
            assert_eq!(p.on_timeout(unasked), split);
            assert_eq!(
                p.shortfalls(),
                [
                    "2 of 3 inputs count",
                    "1 registration(s) did not count: registration signs different outputs",
                ]
            );
        }
        // One that would count nowhere says nothing about what somebody counts.
        let (mut none, _) = spoiled(|_| {
            let mut unsigned = elsewhere(&template_for(&[101, 102, 151]));
            unsigned[0].inputs[0].final_script_witness = None;
            let mut signed_by_another = elsewhere(&template_for(&[101, 102, 151]));
            signed_by_another[0].inputs[0].witness_utxo = Some(coin(4, 101_000, 4).1);
            [unsigned, signed_by_another].concat()
        });
        assert!(!none.iter().any(Peer::is_split));
        assert!(none[0].on_timeout(|| Ok(fresh(1))).is_ok());
        // The first round can still be finished by one that is for ours.
        let sound = registration(
            &theirs,
            3,
            &template_for(&[101, 102, 150]),
            tx::REGISTRATION_SEQUENCE,
        );
        let last = late[0].on_message(&input(&sound)).unwrap();
        assert!(matches!(last.as_slice(), [Action::Broadcast(_)]));
    }

    #[test]
    fn a_refused_coin_opens_the_round_again() {
        // The third peer says its coin is worth more than it is, and signs that.
        let false_coin = coin(3, 104_000, 3);
        let lie = |t: &[TxOut]| vec![registration(&false_coin, 3, t, tx::REGISTRATION_SEQUENCE)];
        let (mut peers, txs) = spoiled(lie);
        assert!(txs.iter().all(Option::is_some));
        for p in &mut peers {
            assert!(p.registered_coins().contains(&false_coin));
            // Nothing to refuse changes nothing.
            assert!(p.refuse_coins(&[]).unwrap().is_empty() && p.finished);
            let after = p.refuse_coins(std::slice::from_ref(&false_coin)).unwrap();
            assert!(after.is_empty() && !p.finished);
            assert_eq!(p.for_the_transaction().len(), 2);
            let short = p.shortfalls();
            assert!(short.iter().any(|s| s.contains(NO_SUCH_COIN)), "{short:?}");
            // Judged again before the recovery round, it may be there by then, and the round is complete with it.
            assert!(p.registered_coins().contains(&false_coin));
            assert!(p.count_again(&[]).unwrap().is_empty() && !p.finished);
            let again = p.count_again(std::slice::from_ref(&false_coin)).unwrap();
            assert!(matches!(again.as_slice(), [Action::Broadcast(_)]));
            assert_eq!(p.for_the_transaction().len(), 3);
            p.refuse_coins(std::slice::from_ref(&false_coin)).unwrap();
            assert_eq!(p.for_the_transaction().len(), 2);
        }
        recover(peers);

        // The coin as it is, sent later, still counts, and so does one the lie had named as its own.
        let (mut peers, _) = spoiled(lie);
        let sound = coin(3, 101_000, 3);
        let template = peers[0].template.clone().unwrap();
        let late = input(&registration(
            &sound,
            3,
            &template,
            tx::REGISTRATION_SEQUENCE,
        ));
        let refuse = |p: &mut Peer| p.refuse_coins(std::slice::from_ref(&false_coin)).unwrap();
        // Whether it comes before the lie is found out or after.
        assert!(peers[0].on_message(&late).unwrap().is_empty());
        let completed = [refuse(&mut peers[0]), {
            assert!(refuse(&mut peers[1]).is_empty());
            peers[1].on_message(&late).unwrap()
        }];
        for actions in completed {
            let [Action::Broadcast(finished)] = actions.as_slice() else {
                panic!("{actions:?}")
            };
            assert!(finished.coins.contains(&sound));
        }
    }

    #[test]
    fn a_peer_stops_when_its_own_coin_is_gone() {
        let (mut peers, _) = spoiled(|_| Vec::new());
        let ours = peers[0].our_coin().clone();
        let gone = peers[0].refuse_coins(std::slice::from_ref(&ours));
        assert_eq!(gone, Err(SessionError::OurCoin));
        assert!(SessionError::OurCoin.to_string().contains("has paid us"));
        // Somebody else's false claim to our coin is not our coin.
        let claimed = (ours.0, coin(1, 104_000, 9).1);
        assert_eq!(peers[0].refuse_coins(&[claimed]), Ok(Vec::new()));
    }

    /// The registrations of a coin at `key(k)` for each of `ks`, for the outputs of `peer`'s pool.
    fn late(peer: &Peer, ks: &[u8]) -> Vec<String> {
        let template = peer.template.as_deref().expect("all outputs");
        let value = u64::try_from(peer.pool.denom_sats()).unwrap() + 1_000;
        let one = |k: &u8| {
            let coin = coin(*k, value, *k);
            input(&registration(
                &coin,
                *k,
                template,
                tx::REGISTRATION_SEQUENCE,
            ))
        };
        ks.iter().map(one).collect()
    }

    #[test]
    fn a_recovery_round_that_is_over_leaves_the_first_one_open() {
        // A coin of its ring is gone.
        let (mut gone, _) = spoiled(|_| Vec::new());
        let ring = time_out(&mut gone);
        let theirs = gone[1].our_coin().clone();
        assert_eq!(gone[0].refuse_coins(&[theirs]), Ok(Vec::new()));
        assert!(gone[0].on_message(&ring[1]).unwrap().is_empty());
        // The outputs of the first round are above the dust limit of 294 sats, and those of the recovery round of two,
        // which pay more of the fee, are not.
        let relay = "wss://relay.example";
        let tiny = Pool::create(&key(200), "p", 0.000004, 5, 2_000_000_000, relay, 1.0).unwrap();
        let mut dust: Vec<Peer> = (1..=2)
            .map(|i| {
                let (outpoint, txout) = coin(i, 1_400, i);
                let ours = address(&key(100 + i));
                Peer::new(
                    tiny.clone(),
                    Network::Regtest,
                    ours,
                    outpoint,
                    txout,
                    key(i),
                )
                .unwrap()
            })
            .collect();
        let mut queue = start(&mut dust);
        queue.extend([150, 151, 152].map(output));
        run(&mut dust, queue);
        let queue = time_out(&mut dust);
        assert_eq!(queue.len(), 2);
        assert_eq!(run(&mut dust, queue), [None, None]);
        for (p, missing, why) in [
            (&mut gone[0], &[3, 4][..], "one of its coins is not there"),
            (&mut dust[0], &[3, 4, 5][..], "outputs below dust"),
        ] {
            assert!(p.awaited().is_none());
            let short = p.shortfalls();
            assert!(short.iter().any(|s| s.contains(why)), "{short:?}");
            // Those whose registrations were missing send them after all.
            let mut last = Vec::new();
            for text in late(p, missing) {
                assert!(last.is_empty());
                last = p.on_message(&text).unwrap();
            }
            let [Action::Broadcast(first)] = last.as_slice() else {
                panic!("{last:?}")
            };
            assert_eq!(Some(&first.tx.output), p.template.as_ref());
        }
    }

    #[test]
    fn there_is_no_ring_of_more_coins_than_the_pool_has_peers() {
        // The other two places are one party's. The coins it registers for them are at the addresses it is paid at, so
        // the first round is not finished with them, and then it registers one more.
        let template = template_for(&[101, 102, 150, 151]);
        let extra = coin(5, 101_500, 5);
        let mut queue = vec![output(150), output(151)];
        for (coin, k) in [
            (&coin(3, 101_000, 150), 150),
            (&coin(4, 101_000, 151), 151),
            (&extra, 5),
        ] {
            let psbt = registration(coin, k, &template, tx::REGISTRATION_SEQUENCE);
            queue.push(input(&psbt));
        }
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 4)).collect();
        queue.extend(start(&mut peers));
        let txs = run(&mut peers, queue);
        assert!(txs.iter().all(Option::is_none));
        for p in &mut peers {
            let too_many = p.on_timeout(|| panic!("no recovery round, no address"));
            let why = "more coins were registered than the pool has peers";
            assert_eq!(too_many, Err(SessionError::Recovery(why)));
            // One that is not there does not count.
            p.refuse_coins(std::slice::from_ref(&extra)).unwrap();
        }
        assert_eq!(time_out(&mut peers).len(), 2);
        assert_eq!(peers[0].recovery.as_ref().unwrap().ring.len(), 4);
    }

    #[test]
    fn the_recovery_transaction_is_known_before_all_have_signed() {
        let (mut peers, _) = spoiled(|_| Vec::new());
        let ring = time_out(&mut peers);
        assert!(peers.iter().all(|p| p.awaited().is_none()));
        // The first one never gets the other's signature.
        let ours = sends(peers[0].on_message(&ring[1]).unwrap());
        peers[1].on_message(&ring[0]).unwrap();
        let theirs = peers[1].on_message(&ours[0]).unwrap();
        let [Action::Broadcast(finished)] = theirs.as_slice() else {
            panic!("{theirs:?}")
        };
        let awaited = peers[0].awaited().unwrap();
        assert_eq!(awaited.tx.compute_txid(), finished.tx.compute_txid());
        assert_eq!(awaited.ours.txid, finished.ours.txid);
        assert_eq!(awaited.coins, finished.coins);
        let paid = |f: &Finished| f.tx.output[f.ours.vout as usize].script_pubkey.clone();
        assert_eq!(paid(&awaited), fresh(1).script_pubkey());
        assert_eq!(paid(finished), fresh(2).script_pubkey());
    }

    #[test]
    fn the_transaction_our_coin_comes_from_is_shown_in_both_rounds() {
        let previous = |i: u8| Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![peer(i, 3).coin.1],
        };
        let showing = |i: u8, shown: Transaction| {
            let outpoint = OutPoint::new(previous(i).compute_txid(), 0);
            let txout = peer(i, 3).coin.1;
            let ours = address(&key(100 + i));
            let peer = Peer::new(pool(3), Network::Regtest, ours, outpoint, txout, key(i));
            peer.unwrap().showing(Some(shown))
        };
        // Another one is not.
        assert_eq!(showing(1, previous(2)).previous, None);
        let mut alike = previous(1);
        alike.lock_time = bitcoin::absolute::LockTime::from_consensus(1);
        assert_eq!(showing(1, alike).previous, None);
        let mut peers: Vec<Peer> = (1..=2).map(|i| showing(i, previous(i))).collect();
        let mut signed = Vec::new();
        for recovering in [false, true] {
            let mut said = VecDeque::from(if recovering {
                time_out(&mut peers)
            } else {
                let mut first = start(&mut peers);
                first.push(output(150));
                first
            });
            while let Some(text) = said.pop_front() {
                for p in &mut peers {
                    said.extend(sends(p.on_message(&text).unwrap()));
                }
                if let Some(PoolMessage::Input { psbt } | PoolMessage::Resign { psbt }) =
                    PoolMessage::parse(&text)
                {
                    signed.push(psbt.parse::<Psbt>().unwrap());
                }
            }
        }
        assert_eq!(signed.len(), 4);
        for psbt in signed {
            let inputs = psbt.inputs.iter().zip(&psbt.unsigned_tx.input);
            for (input, spending) in inputs {
                // Each shows that of its own coin, which is the one it signs for.
                let shown = input.non_witness_utxo.as_ref();
                let own = input.final_script_witness.is_some();
                assert_eq!(
                    shown.map(Transaction::compute_txid),
                    own.then_some(spending.previous_output.txid)
                );
            }
        }
    }

    #[test]
    fn the_largest_transaction_goes_out_with_both_of_its_messages() {
        let sized = |size: usize| {
            let mut tx = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn::default()],
                output: vec![peer(1, 3).coin.1, TxOut::NULL],
            };
            // The length of a script this long takes two bytes more.
            tx.output[1].script_pubkey = vec![0; size - tx.total_size() - 2].into();
            assert_eq!(tx.total_size(), size);
            tx
        };
        let showing = |size: usize| {
            let (tx, (_, txout)) = (sized(size), peer(1, 3).coin);
            let (ours, outpoint) = (address(&key(101)), OutPoint::new(tx.compute_txid(), 0));
            let peer = Peer::new(
                pool(MAX_PEERS),
                Network::Regtest,
                ours,
                outpoint,
                txout,
                key(1),
            );
            peer.unwrap().showing(Some(tx))
        };
        assert_eq!(showing(MAX_PREVIOUS + 1).previous, None);
        let mut peer = showing(MAX_PREVIOUS);
        let previous = peer.previous.clone();
        assert!(previous.is_some());
        // As many outputs as there can be, of the longest kind.
        let scripts = (1..MAX_PEERS as u8).map(|i| {
            let program = WitnessProgram::new(WitnessVersion::V16, &[i; 40]).unwrap();
            ScriptBuf::new_witness_program(&program)
        });
        let mut said = sends(peer.start().unwrap());
        for script in scripts.clone() {
            let address = Address::from_script(&script, Network::Regtest).unwrap();
            let address = address.to_string();
            said.push(PoolMessage::Output { address }.to_plaintext());
        }
        let mut registered = Vec::new();
        for text in said {
            registered.extend(sends(peer.on_message(&text).unwrap()));
        }
        let [input] = registered.as_slice() else {
            panic!("{} messages", registered.len())
        };
        // And in the recovery round as many coins.
        let (outpoint, coin) = peer.coin.clone();
        let ours = coin.script_pubkey.clone();
        let mut tx = sized(1_000);
        tx.input = vec![bitcoin::TxIn::default(); MAX_PEERS as usize];
        tx.input[0].previous_output = outpoint;
        tx.output = std::iter::once(ours.clone())
            .chain(scripts)
            .map(|script_pubkey| TxOut {
                script_pubkey,
                ..coin.clone()
            })
            .collect();
        let coins = vec![coin; MAX_PEERS as usize];
        let all = recovery::Recovery { tx, coins };
        let again = recovery::build_resign(&all, &ours, &key(1), previous.as_ref()).unwrap();
        for text in [input, &again.to_plaintext()] {
            let (PoolMessage::Input { psbt } | PoolMessage::Resign { psbt }) =
                PoolMessage::parse(text).unwrap()
            else {
                panic!("{text}")
            };
            let shown = psbt.parse::<Psbt>().unwrap().inputs[0].clone();
            assert_eq!(shown.non_witness_utxo, previous);
            // NIP-04 pads it to 16 bytes, puts that in base64, and adds 28 characters. The event around it takes less
            // than 500 more, and relays refuse one of more than 64 KiB as a rule.
            let content = ((text.len() / 16 + 1) * 16).div_ceil(3) * 4 + 28;
            assert!(content + 500 <= 64 << 10, "{content}");
        }
    }

    #[test]
    fn a_pool_whose_fee_can_never_be_accepted_is_not_entered() {
        let enter = |fee_rate: f64, network: Network, sats: u64| {
            let relay = "wss://relay.example";
            let pool = Pool::create(&key(200), "p", 0.001, 3, 2_000_000_000, relay, fee_rate);
            let mine = Address::p2wpkh(
                &CompressedPublicKey(key(101).public_key(&Secp256k1::new())),
                network,
            );
            let (outpoint, txout) = coin(1, sats, 1);
            Peer::new(pool.unwrap(), network, mine, outpoint, txout, key(1)).map(|_| ())
        };
        // 9,500 sats an output and 500 over the denomination: 10,000 per input, the most there may be.
        assert_eq!(enter(95.0, Network::Signet, 100_500), Ok(()));
        let refused = Err(SessionError::Tx(TxError::Combine(
            "fee outside 100 to 10000 sats per input",
        )));
        assert_eq!(enter(95.0, Network::Signet, 100_501), refused);
        assert_eq!(enter(96.0, Network::Signet, 100_500), refused);
        // Regtest pools have no such bound (R7.4).
        assert_eq!(enter(96.0, Network::Regtest, 100_500), Ok(()));
    }

    #[test]
    fn a_peer_leaves_rounds_that_would_cost_it() {
        // A coin outside the window never enters.
        let coin = TxOut {
            value: Amount::from_sat(120_000),
            script_pubkey: address(&key(1)).script_pubkey(),
        };
        let outpoint = OutPoint {
            txid: Txid::from_byte_array([1; 32]),
            vout: 0,
        };
        let refused = Peer::new(
            pool(2),
            Network::Regtest,
            address(&key(101)),
            outpoint,
            coin.clone(),
            key(1),
        );
        assert_eq!(
            refused.unwrap_err(),
            SessionError::Amount(AmountError::InputWindow)
        );
        // Paying back to the address being spent is address reuse.
        let small = TxOut {
            value: Amount::from_sat(101_000),
            script_pubkey: coin.script_pubkey,
        };
        let reuse = Peer::new(
            pool(2),
            Network::Regtest,
            address(&key(1)),
            outpoint,
            small,
            key(1),
        );
        assert!(matches!(reuse.unwrap_err(), SessionError::Tx(_)));
        // The pool fills with other people's outputs before ours arrives: we do not sign.
        let mut late = peer(1, 2);
        late.on_message(&output(150)).unwrap();
        assert_eq!(late.on_message(&output(151)), Err(SessionError::Full));
        // Recovery needs our input in a ring of at least two.
        let mut alone = peer(1, 2);
        let mut queue = sends(alone.start().unwrap());
        queue.push(output(150));
        run(std::slice::from_mut(&mut alone), queue);
        let unasked = || panic!("no recovery round, no address");
        assert_eq!(
            alone.on_timeout(unasked).unwrap_err(),
            SessionError::Recovery("fewer than two usable inputs were registered")
        );
    }

    #[test]
    fn a_registration_that_comes_during_the_recovery_round_still_finishes_the_first() {
        // The third peer keeps its registration back until the others' time is up. Whoever still waits for it
        // finishes the round, and that spends the coins of those who do not.
        let (mut peers, _) = spoiled(|_| Vec::new());
        let ring = time_out(&mut peers);
        let template = peers[0].template.clone().unwrap();
        let third = coin(3, 101_000, 3);
        let late = input(&registration(
            &third,
            3,
            &template,
            tx::REGISTRATION_SEQUENCE,
        ));
        for p in &mut peers {
            let actions = p.on_message(&late).unwrap();
            let [Action::Broadcast(first)] = actions.as_slice() else {
                panic!("{actions:?}")
            };
            assert_eq!(first.tx.output, template);
            assert!(first.coins.contains(&third) && first.coins.contains(p.our_coin()));
            // Not finished after all: the recovery round goes on, since its ring has nothing to do with that coin.
            let refused = p.refuse_coins(std::slice::from_ref(&third));
            assert_eq!(refused, Ok(Vec::new()));
        }
        let finished = finish(&mut peers, ring);
        let coins = finished.iter().map(|f| f.as_ref().unwrap().coins.len());
        assert_eq!(coins.collect::<Vec<_>>(), [2, 2]);
    }

    #[test]
    fn what_the_others_send_before_our_time_is_up_is_not_lost() {
        let (mut peers, _) = spoiled(|_| Vec::new());
        let [one, two] = peers.as_mut_slice() else {
            panic!("two peers")
        };
        // The second peer is first in the recovery round, and hears from us before we have its message.
        let theirs = sends(two.on_timeout(|| Ok(fresh(2))).unwrap());
        assert!(one.on_message(&theirs[0]).unwrap().is_empty());
        let ours = sends(one.on_timeout(|| Ok(fresh(1))).unwrap());
        assert_eq!(ours.len(), 2, "our output, and with theirs our signature");
        // Our signature overtakes our output.
        assert!(two.on_message(&ours[1]).unwrap().is_empty());
        let actions = two.on_message(&ours[0]).unwrap();
        let [Action::Send(signed), Action::Broadcast(finished)] = actions.as_slice() else {
            panic!("{actions:?}")
        };
        let last = one.on_message(&signed.to_plaintext()).unwrap();
        let [Action::Broadcast(same)] = last.as_slice() else {
            panic!("{last:?}")
        };
        assert_eq!(same.tx, finished.tx);
        for p in &peers {
            let early = [&p.early_inputs, &p.early_reregisters, &p.early_resigns];
            assert!(early.iter().all(|w| w.texts.is_empty() && w.bytes == 0));
        }
    }

    #[test]
    fn a_recovery_round_whose_fee_would_be_refused_is_not_started() {
        // At 40 sat/vB three peers pay 20,250 sats of 30,000. Two of them would pay 22,940 of 20,000 in the recovery
        // round.
        let on_signet = |k: u8| {
            let public = CompressedPublicKey(key(k).public_key(&Secp256k1::new()));
            Address::p2wpkh(&public, Network::Signet)
        };
        let round = |fee_rate: f64| {
            let relay = "wss://relay.example";
            let pool = Pool::create(&key(200), "p", 0.001, 3, 2_000_000_000, relay, fee_rate);
            let pool = pool.unwrap();
            let mut peers: Vec<Peer> = (1..=2)
                .map(|i| {
                    let (outpoint, txout) = coin(i, 102_750, i);
                    let ours = on_signet(100 + i);
                    Peer::new(pool.clone(), Network::Signet, ours, outpoint, txout, key(i)).unwrap()
                })
                .collect();
            let address = on_signet(150).to_string();
            let mut queue = vec![PoolMessage::Output { address }.to_plaintext()];
            queue.extend(start(&mut peers));
            run(&mut peers, queue);
            peers
        };
        let refused = SessionError::Tx(TxError::Combine("fee outside 100 to 10000 sats per input"));
        for p in &mut round(40.0) {
            let unasked = || panic!("no recovery round, no address");
            assert_eq!(p.on_timeout(unasked), Err(refused.clone()));
        }
        for p in &mut round(30.0) {
            let actions = p.on_timeout(|| Ok(on_signet(180))).unwrap();
            assert_eq!(sends(actions).len(), 1);
        }
    }

    #[test]
    fn our_own_registration_is_never_one_too_many() {
        // Four coins for three places, two of them before ours.
        let template = template_for(&[101, 102, 150]);
        let more = [(3, 101_000), (4, 101_500)].map(|(k, sats)| {
            let coin = coin(k, sats, k);
            input(&registration(
                &coin,
                k,
                &template,
                tx::REGISTRATION_SEQUENCE,
            ))
        });
        let mut one = peer(1, 3);
        let mut queue = more.to_vec();
        queue.extend(sends(one.start().unwrap()));
        queue.extend([output(102), output(150)]);
        let finished = finish(std::slice::from_mut(&mut one), queue);
        let coins = &finished[0].as_ref().expect("a transaction").coins;
        assert_eq!(coins.len(), 3);
        assert!(coins.contains(one.our_coin()));
        assert_eq!(one.registered_coins()[0], *one.our_coin());
    }

    #[test]
    fn our_signatures_look_like_those_of_other_wallets() {
        // Bitcoin Core and Electrum sign with a low R. Without that every second signature has a high one.
        let low_r = |witness: &Witness| {
            let signature = ecdsa::Signature::from_slice(witness.nth(0).unwrap()).unwrap();
            signature.signature.serialize_compact()[0] < 0x80
        };
        for i in 0..4 {
            let mut peers: Vec<Peer> = (1..=2).map(|k| peer(10 * i + k, 3)).collect();
            let mut queue = vec![output(250)];
            queue.extend(start(&mut peers));
            run(&mut peers, queue);
            for kept in &peers[0].inputs {
                assert!(low_r(&kept.registration.witness));
            }
            let queue = time_out(&mut peers);
            let txs = run(&mut peers, queue);
            let tx = txs[0].as_ref().expect("a recovery transaction");
            assert!(tx.input.iter().all(|i| low_r(&i.witness)));
        }
    }

    #[test]
    fn a_transaction_is_out_when_one_of_its_outputs_is_there() {
        let mut peers: Vec<Peer> = (1..=4).map(|i| peer(i, 4)).collect();
        let queue = start(&mut peers);
        let finished = finish(&mut peers, queue).pop().flatten().unwrap();
        let ours = finished.ours.vout;
        let asked = |there: Option<u32>| {
            let mut asked = Vec::new();
            let out = finished.is_out(|output| {
                assert_eq!(output.txid, finished.tx.compute_txid());
                asked.push(output.vout);
                Ok::<bool, ()>(Some(output.vout) == there)
            });
            (out, asked)
        };
        let others: Vec<u32> = (0..4).filter(|vout| *vout != ours).collect();
        assert_eq!(asked(Some(ours)), (Ok(true), vec![ours]));
        // A command on our wallet has spent it already.
        assert_eq!(asked(Some(others[0])), (Ok(true), vec![ours, others[0]]));
        assert_eq!(asked(None), (Ok(false), vec![ours, others[0], others[1]]));
        assert_eq!(finished.is_out(|_| Err("no answer")), Err("no answer"));
    }

    #[test]
    fn junk_and_repeats_do_not_disturb_a_round() {
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 2)).collect();
        let mut queue = vec![
            "junk".to_string(),
            r#"{"type": "input", "psbt": "AAAA"}"#.to_string(),
        ];
        for p in &mut peers {
            let sent = sends(p.start().unwrap());
            queue.extend(sent.clone());
            queue.extend(sent); // the relay echoes, or a peer repeats itself
        }
        queue.push(elsewhere());
        let txs = run(&mut peers, queue);
        assert!(txs[0].is_some() && txs[0] == txs[1]);
    }
}
