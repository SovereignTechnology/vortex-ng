//! One peer's part in a pool, as a state machine with no I/O.
//!
//! The transport feeds it every decrypted message of the pool's channel, in arrival order; it answers with
//! messages to send and, at the end, the transaction to broadcast. Its state is the log of what the channel
//! said: after each message the round is derived again from the whole log with the same functions every
//! client's rules fix ([`crate::rules::collect_outputs`], [`crate::tx::collect_inputs`], ...), so two peers
//! that saw the same messages reach the same transaction whatever order they acted in.
//!
//! The happy path is: our `output`; once `peers` outputs are registered, our `input` (a registration
//! PSBT); once `peers` inputs are registered, the combined transaction. If the inputs do not all arrive,
//! the transport calls [`Peer::on_timeout`] and the recovery round starts ([`crate::recovery`]).
//!
//! Every admitted peer can post what it likes on the channel, and one bad input makes the whole transaction
//! invalid. So a registration that could never be part of a valid one is skipped as if it had not been sent, and
//! a registered coin that the chain does not have, which only the transport can find out, is taken out again
//! with [`Peer::refuse_coins`]: the round goes on with the others.

use std::collections::HashMap;
use std::mem::{Discriminant, discriminant};
use std::str::FromStr;

use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{Address, Network, OutPoint, Psbt, ScriptBuf, Transaction, TxOut, Witness};

use crate::lsag::{LsagError, Signature};
use crate::message::PoolMessage;
use crate::pool::Pool;
use crate::recovery::{self, Recovery, RingMember};
use crate::rules::{self, AmountError};
use crate::tx::{self, Terms, TxError};

/// The most peers a pool may have for us to take part. joinstr sets no maximum (R1.4), but in the recovery round
/// every member checks a ring signature as long as the ring from every other, and a pool may announce any number.
pub const MAX_PEERS: u32 = 100;

/// What the transport must do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Encrypt this plaintext to the pool key and publish it as the pool key.
    Send(String),
    /// The round is complete: broadcast this transaction.
    Broadcast(Transaction),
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
    /// Our own coin is not there any more.
    OurCoin,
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
            SessionError::OurCoin => f.write_str("our own coin is spent, or was never there"),
            SessionError::TooManyPeers => write!(f, "the pool is for more than {MAX_PEERS} peers"),
            SessionError::Lsag(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SessionError {}

struct RecoveryState {
    members: Vec<RingMember>,
    plan: Option<Recovery>,
    witnesses: Vec<Option<Witness>>,
}

/// One peer in one pool.
pub struct Peer {
    pool: Pool,
    network: Network,
    address: Address,
    coin: OutPoint,
    coin_txout: TxOut,
    key: SecretKey,
    log: Vec<String>,
    /// How many of the others' messages of each type are in the log.
    kept: HashMap<Discriminant<PoolMessage>, usize>,
    template: Option<Vec<TxOut>>,
    /// Coins that are not there as somebody registered them: see [`Peer::refuse_coins`].
    refused: Vec<(OutPoint, TxOut)>,
    recovery: Option<RecoveryState>,
    done: bool,
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer")
            .field("pool", &self.pool.id)
            .field("messages", &self.log.len())
            .field("registered", &self.template.is_some())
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
            coin,
            coin_txout,
            key,
            log: Vec::new(),
            kept: HashMap::new(),
            template: None,
            refused: Vec::new(),
            recovery: None,
            done: false,
        })
    }

    /// The most messages of one type a peer keeps: enough for a full pool several times over. Everybody in the
    /// pool posts with its key, so there is no telling who sent one too many.
    fn type_cap(&self) -> usize {
        16 * self.pool.peers as usize + 64
    }

    /// Whether some step of the round could use this message. The others are not kept, so they take no room from
    /// those that count.
    fn is_usable(&self, message: &PoolMessage) -> bool {
        let address = |a: &str| rules::output_address(a, self.network).is_some();
        match message {
            PoolMessage::Output { address: a } => address(a),
            PoolMessage::Input { psbt } | PoolMessage::Resign { psbt } => {
                Psbt::from_str(psbt.trim()).is_ok()
            }
            // Not its `pool_id`: what counts is the one the signature is over.
            PoolMessage::Reregister {
                address: a, sig, ..
            } => address(a) && Signature::from_field(sig).is_some(),
            PoolMessage::JoinPool { .. } | PoolMessage::Reject { .. } => false,
        }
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

    fn send(&mut self, message: &PoolMessage) -> Action {
        let text = message.to_plaintext();
        // What we send is part of the channel whether or not the relay echoes it back to us.
        self.log.push(text.clone());
        Action::Send(text)
    }

    /// Whether the round has produced its transaction.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Whether our registration has been sent (the moment from which missing inputs mean recovery).
    pub fn has_registered(&self) -> bool {
        self.template.is_some()
    }

    /// The registrations that count so far, in arrival order.
    fn registrations(&self, template: &[TxOut]) -> Vec<tx::Registration> {
        tx::collect_usable(
            self.log.iter().map(String::as_str),
            template,
            self.terms(),
            &self.refused,
        )
    }

    /// The coins the round spends as it stands, each as its registration describes it: what the transport holds
    /// against the chain before it uses the transaction or starts the recovery round.
    pub fn registered_coins(&self) -> Vec<(OutPoint, TxOut)> {
        if let Some(recovery) = &self.recovery {
            return recovery
                .members
                .iter()
                .map(|m| (m.outpoint, m.coin.clone()))
                .collect();
        }
        self.template
            .as_deref()
            .map(|template| self.registrations(template))
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.outpoint, r.coin))
            .collect()
    }

    /// The chain does not have `coins` as they were registered: spent, never there, or of another value or
    /// scriptPubKey. A transaction with one of them is invalid, so those registrations stop counting, and a round
    /// that was done is open again: for a registration that came too late to be among the first `peers`, or for
    /// the recovery round. Fails when our own coin is one of them, and once the recovery round runs: its ring is
    /// fixed.
    pub fn refuse_coins(
        &mut self,
        coins: &[(OutPoint, TxOut)],
    ) -> Result<Vec<Action>, SessionError> {
        if coins
            .iter()
            .any(|(outpoint, coin)| *outpoint == self.coin && *coin == self.coin_txout)
        {
            return Err(SessionError::OurCoin);
        }
        if coins.is_empty() {
            return Ok(Vec::new());
        }
        if self.recovery.is_some() {
            return Err(SessionError::Recovery("one of its coins is not there"));
        }
        self.refused.extend_from_slice(coins);
        self.done = false;
        self.step()
    }

    /// Begin: register our output.
    pub fn start(&mut self) -> Result<Vec<Action>, SessionError> {
        let output = PoolMessage::Output {
            address: self.address.to_string(),
        };
        let mut actions = vec![self.send(&output)];
        actions.extend(self.step()?);
        Ok(actions)
    }

    /// A decrypted message of the pool's channel arrived (ours included, if the relay echoes them).
    pub fn on_message(&mut self, plaintext: &str) -> Result<Vec<Action>, SessionError> {
        if self.done || self.log.iter().any(|m| m == plaintext) {
            return Ok(Vec::new());
        }
        let Some(message) = PoolMessage::parse(plaintext).filter(|m| self.is_usable(m)) else {
            return Ok(Vec::new());
        };
        let cap = self.type_cap();
        let kept = self.kept.entry(discriminant(&message)).or_default();
        if *kept >= cap {
            return Ok(Vec::new());
        }
        *kept += 1;
        self.log.push(plaintext.to_string());
        self.step()
    }

    /// The inputs did not all arrive: start the recovery round. A no-op before our registration, after
    /// the round is done, or once recovery has started.
    pub fn on_timeout(&mut self) -> Result<Vec<Action>, SessionError> {
        let Some(template) = self.template.clone() else {
            return Ok(Vec::new());
        };
        if self.done || self.recovery.is_some() {
            return Ok(Vec::new());
        }
        let members = recovery::ring_members(&self.registrations(&template));
        if members.len() < 2 {
            return Err(SessionError::Recovery(
                "fewer than two usable inputs were registered",
            ));
        }
        if !members.iter().any(|m| m.outpoint == self.coin) {
            return Err(SessionError::Recovery(
                "our input is not in the ring (only P2WPKH coins are)",
            ));
        }
        let ring: Vec<PublicKey> = members.iter().map(|m| m.key).collect();
        let message =
            recovery::build_reregister(&self.address.to_string(), &self.pool.id, &ring, &self.key)
                .map_err(SessionError::Lsag)?;
        let witnesses = vec![None; members.len()];
        self.recovery = Some(RecoveryState {
            members,
            plan: None,
            witnesses,
        });
        let mut actions = vec![self.send(&message)];
        actions.extend(self.step()?);
        Ok(actions)
    }

    fn step(&mut self) -> Result<Vec<Action>, SessionError> {
        if self.done {
            return Ok(Vec::new());
        }
        if self.recovery.is_some() {
            return self.recovery_step();
        }
        let mut actions = Vec::new();
        let outputs = rules::collect_outputs(
            self.log.iter().map(String::as_str),
            self.pool.peers,
            self.network,
        );
        if outputs.len() < self.pool.peers as usize {
            return Ok(actions);
        }
        let template = match &self.template {
            Some(template) => template.clone(),
            None => {
                let scripts: Vec<ScriptBuf> = outputs.iter().map(Address::script_pubkey).collect();
                let sats = rules::check_amounts(
                    self.pool.denomination,
                    self.pool.fee_rate,
                    self.pool.peers,
                    &scripts,
                )
                .map_err(SessionError::Amount)?;
                rules::check_input(self.coin_txout.value.to_sat(), self.pool.denomination, sats)
                    .map_err(SessionError::Amount)?;
                let template = tx::template(&scripts, sats);
                let psbt = tx::build_registration(
                    self.coin,
                    &self.coin_txout,
                    &template,
                    &self.address.script_pubkey(),
                    self.pool.peers,
                    &self.key,
                )
                .map_err(SessionError::Tx)?;
                self.template = Some(template.clone());
                let input = PoolMessage::Input {
                    psbt: psbt.to_string(),
                };
                actions.push(self.send(&input));
                template
            }
        };
        let registrations = self.registrations(&template);
        if registrations.len() >= self.pool.peers as usize {
            let transaction = tx::combine(&registrations, &template, self.fee_bounds())
                .map_err(SessionError::Tx)?;
            self.done = true;
            actions.push(Action::Broadcast(transaction));
        }
        Ok(actions)
    }

    fn recovery_step(&mut self) -> Result<Vec<Action>, SessionError> {
        let mut actions = Vec::new();
        let Some((members, planned)) = self
            .recovery
            .as_ref()
            .map(|s| (s.members.clone(), s.plan.clone()))
        else {
            return Ok(actions);
        };
        let ring: Vec<PublicKey> = members.iter().map(|m| m.key).collect();
        let outputs = recovery::collect_reregistrations(
            self.log.iter().map(String::as_str),
            &self.pool.id,
            &ring,
            self.network,
        );
        if outputs.len() < ring.len() {
            return Ok(actions);
        }
        let plan = match planned {
            Some(plan) => plan,
            None => {
                let scripts: Vec<ScriptBuf> =
                    outputs.iter().map(|o| o.address.script_pubkey()).collect();
                let plan = recovery::recovery_transaction(
                    &members,
                    &scripts,
                    self.pool.denomination,
                    self.pool.fee_rate,
                    true,
                )
                .map_err(SessionError::Tx)?;
                let resign =
                    recovery::build_resign(&plan, &self.address.script_pubkey(), &self.key)
                        .map_err(SessionError::Tx)?;
                if let Some(state) = self.recovery.as_mut() {
                    state.plan = Some(plan.clone());
                }
                actions.push(self.send(&resign));
                plan
            }
        };
        let chunks: Vec<String> = self
            .log
            .iter()
            .filter_map(|m| match PoolMessage::parse(m) {
                Some(PoolMessage::Resign { psbt }) => Some(psbt),
                _ => None,
            })
            .collect();
        let Some(state) = self.recovery.as_mut() else {
            return Ok(actions);
        };
        for chunk in chunks {
            // A chunk for another transaction, or one that does not parse, is skipped.
            for (index, witness) in recovery::accept_resign(&chunk, &plan).unwrap_or_default() {
                if let Some(slot) = state.witnesses.get_mut(index) {
                    slot.get_or_insert(witness);
                }
            }
        }
        if let Some(transaction) = recovery::finish(&plan, &state.witnesses) {
            self.done = true;
            actions.push(Action::Broadcast(transaction));
        }
        Ok(actions)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Message, Secp256k1};
    use bitcoin::sighash::SighashCache;
    use bitcoin::{Amount, CompressedPublicKey, EcdsaSighashType, Psbt, Sequence, Txid, ecdsa};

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

    /// Deliver every sent message to every peer until the channel is quiet. Returns the transactions
    /// broadcast, per peer.
    fn run(peers: &mut [Peer], mut queue: Vec<String>) -> Vec<Option<Transaction>> {
        let mut txs: Vec<Option<Transaction>> = vec![None; peers.len()];
        while !queue.is_empty() {
            let message = queue.remove(0);
            for (i, peer) in peers.iter_mut().enumerate() {
                for action in peer.on_message(&message).unwrap() {
                    match action {
                        Action::Send(text) => queue.push(text),
                        Action::Broadcast(tx) => txs[i] = Some(tx),
                    }
                }
            }
        }
        txs
    }

    fn sends(actions: Vec<Action>) -> Vec<String> {
        actions
            .into_iter()
            .filter_map(|a| match a {
                Action::Send(text) => Some(text),
                Action::Broadcast(_) => None,
            })
            .collect()
    }

    #[test]
    fn three_peers_reach_the_same_coinjoin() {
        let mut peers: Vec<Peer> = (1..=3).map(|i| peer(i, 3)).collect();
        let mut queue = Vec::new();
        for p in &mut peers {
            queue.extend(sends(p.start().unwrap()));
        }
        let txs = run(&mut peers, queue);
        let first = txs[0].clone().expect("a transaction");
        assert!(
            txs.iter().all(|t| t.as_ref() == Some(&first)),
            "every peer builds the same transaction"
        );
        assert_eq!((first.input.len(), first.output.len()), (3, 3));
        assert!(first.output.iter().all(|o| o.value.to_sat() == 99_750));
        assert!(peers.iter().all(Peer::is_done));
        // Nothing more happens after the round, and a timeout is a no-op.
        assert!(peers[0].on_message("anything").unwrap().is_empty());
        assert!(peers[0].on_timeout().unwrap().is_empty());
    }

    #[test]
    fn junk_takes_no_room_from_the_messages_that_count() {
        let mut peers: Vec<Peer> = (1..=3).map(|i| peer(i, 3)).collect();
        let cap = peers[0].type_cap();
        let mut queue = Vec::new();
        // Nothing here can be used, whatever its type.
        for i in 0..5 * cap {
            queue.push(format!("junk {i}"));
            queue.push(format!(r#"{{"type": "reject", "reason": "{i}"}}"#));
            queue.push(format!(r#"{{"type": "output", "address": "nowhere {i}"}}"#));
            queue.push(format!(r#"{{"type": "input", "psbt": "none {i}"}}"#));
            queue.push(format!(r#"{{"type": "resign", "psbt": "none {i}"}}"#));
        }
        for p in &mut peers {
            assert!(queue.iter().all(|m| p.on_message(m).unwrap().is_empty()));
            assert!(p.log.is_empty());
        }
        // One type kept to its limit: an output that is there already, said again and again in other words.
        let mut queue: Vec<String> = Vec::new();
        for p in &mut peers {
            queue.extend(sends(p.start().unwrap()));
        }
        let first = queue[0].trim_end_matches('}').to_string();
        queue.extend((0..5 * cap).map(|i| format!(r#"{first}, "n": {i}}}"#)));
        let txs = run(&mut peers, queue);
        assert!(txs[0].is_some());
        assert!(txs.iter().all(|t| t == &txs[0]));
        assert!(peers.iter().all(|p| p.log.len() <= cap + 2 * 3 + 1));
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
        let mut queue = vec![
            PoolMessage::Output {
                address: address(&key(150)).to_string(),
            }
            .to_plaintext(),
        ];
        for p in &mut peers {
            queue.extend(sends(p.start().unwrap()));
        }
        let txs = run(&mut peers, queue);
        assert!(
            txs.iter().all(Option::is_none),
            "three inputs for four outputs: no transaction"
        );
        assert!(peers.iter().all(|p| p.has_registered() && !p.is_done()));

        // The inputs never complete: every honest peer times out and the recovery round runs.
        let mut queue = Vec::new();
        for p in &mut peers {
            queue.extend(sends(p.on_timeout().unwrap()));
        }
        let txs = run(&mut peers, queue);
        let first = txs[0].clone().expect("a recovery transaction");
        assert!(txs.iter().all(|t| t.as_ref() == Some(&first)));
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
        let scripts: Vec<ScriptBuf> = [101, 102, 150]
            .map(|k| address(&key(k)).script_pubkey())
            .to_vec();
        let template = tx::template(&scripts, 99_750);
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 3)).collect();
        let mut queue: Vec<String> = spoil(&template).iter().map(input).collect();
        for p in &mut peers {
            queue.extend(sends(p.start().unwrap()));
        }
        queue.push(
            PoolMessage::Output {
                address: address(&key(150)).to_string(),
            }
            .to_plaintext(),
        );
        let txs = run(&mut peers, queue);
        (peers, txs)
    }

    /// The transaction both peers reach in the recovery round, which spends their two coins only.
    fn recover(mut peers: Vec<Peer>) {
        let mut queue = Vec::new();
        for p in &mut peers {
            queue.extend(sends(p.on_timeout().unwrap()));
        }
        let txs = run(&mut peers, queue);
        let first = txs[0].clone().expect("a recovery transaction");
        assert_eq!(txs[1].as_ref(), Some(&first));
        let spent: Vec<OutPoint> = first.input.iter().map(|i| i.previous_output).collect();
        assert_eq!(spent, [peers[0].coin, peers[1].coin]);
        assert_eq!(first.output.len(), 2);
    }

    #[test]
    fn a_registration_that_would_spoil_the_transaction_is_skipped() {
        let honest = tx::REGISTRATION_SEQUENCE;
        // Sound, it completes the round: the cases below differ from it in one thing each.
        let sound = coin(3, 101_000, 3);
        let (peers, txs) = spoiled(|t| vec![registration(&sound, 3, t, honest)]);
        assert!(txs.iter().all(Option::is_some) && peers.iter().all(Peer::is_done));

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
        // It spends the address that the same peer has itself paid at.
        let reused = coin(3, 101_000, 150);
        let paid = |t: &[TxOut]| vec![registration(&reused, 150, t, honest)];
        let cases = [
            ("unchecked", spoiled(unchecked)),
            ("locked", spoiled(locked)),
            ("paid", spoiled(paid)),
        ];
        for (case, (peers, txs)) in cases {
            assert!(txs.iter().all(Option::is_none), "{case}");
            recover(peers);
        }
        // Of two coins at one address the first counts, and the second leaves its place to somebody else.
        let twin = coin(4, 102_000, 3);
        let mut peers: Vec<Peer> = (1..=2).map(|i| peer(i, 4)).collect();
        let scripts: Vec<ScriptBuf> = [101, 102, 150, 151]
            .map(|k| address(&key(k)).script_pubkey())
            .to_vec();
        let template = tx::template(&scripts, 99_750);
        let mut queue: Vec<String> = [150, 151]
            .map(|k| {
                PoolMessage::Output {
                    address: address(&key(k)).to_string(),
                }
                .to_plaintext()
            })
            .to_vec();
        for (coin, k) in [(&sound, 3), (&twin, 3), (&coin(5, 101_500, 5), 5)] {
            queue.push(input(&registration(coin, k, &template, honest)));
        }
        for p in &mut peers {
            queue.extend(sends(p.start().unwrap()));
        }
        let txs = run(&mut peers, queue);
        let first = txs[0].clone().expect("a transaction");
        assert_eq!(txs[1].as_ref(), Some(&first));
        assert!(first.input.iter().all(|i| i.previous_output != twin.0));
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
            assert!(p.refuse_coins(&[]).unwrap().is_empty() && p.is_done());
            let after = p.refuse_coins(std::slice::from_ref(&false_coin)).unwrap();
            assert!(after.is_empty() && !p.is_done());
            assert_eq!(p.registered_coins().len(), 2);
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
        for p in &mut peers {
            p.refuse_coins(std::slice::from_ref(&false_coin)).unwrap();
            let actions = p.on_message(&late).unwrap();
            assert!(matches!(actions.as_slice(), [Action::Broadcast(_)]));
            assert!(p.registered_coins().contains(&sound));
        }
    }

    #[test]
    fn a_peer_stops_when_its_own_coin_or_the_recovery_rounds_is_gone() {
        let (mut peers, _) = spoiled(|_| Vec::new());
        let ours = (peers[0].coin, peers[0].coin_txout.clone());
        assert_eq!(peers[0].refuse_coins(&[ours]), Err(SessionError::OurCoin));
        // Somebody else's false claim to our coin is not our coin.
        let claimed = (peers[0].coin, coin(1, 104_000, 9).1);
        assert_eq!(peers[0].refuse_coins(&[claimed]), Ok(Vec::new()));

        peers[0].on_timeout().unwrap();
        let coins = peers[0].registered_coins();
        assert_eq!(coins.len(), 2);
        let theirs = coins.iter().find(|c| c.0 != peers[0].coin).unwrap().clone();
        assert!(matches!(
            peers[0].refuse_coins(&[theirs]),
            Err(SessionError::Recovery(_))
        ));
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
        let others: Vec<String> = (150..152)
            .map(|i| {
                PoolMessage::Output {
                    address: address(&key(i)).to_string(),
                }
                .to_plaintext()
            })
            .collect();
        late.on_message(&others[0]).unwrap();
        assert!(matches!(
            late.on_message(&others[1]),
            Err(SessionError::Tx(TxError::Template(_)))
        ));
        // Recovery needs our input in a ring of at least two.
        let mut alone = peer(1, 2);
        let mut queue = sends(alone.start().unwrap());
        queue.push(
            PoolMessage::Output {
                address: address(&key(150)).to_string(),
            }
            .to_plaintext(),
        );
        run(std::slice::from_mut(&mut alone), queue);
        assert_eq!(
            alone.on_timeout().unwrap_err(),
            SessionError::Recovery("fewer than two usable inputs were registered")
        );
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
        queue.push(
            r#"{"type": "output", "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"}"#
                .to_string(),
        );
        let txs = run(&mut peers, queue);
        assert!(txs[0].is_some() && txs[0] == txs[1]);
    }
}
