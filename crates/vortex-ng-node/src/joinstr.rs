//! Drives joinstr pools over their relay (ADR 0006): listing pools, joining one, and running a peer's
//! [`Peer`] session on the pool's channel, for a joiner or for the pool's creator.
//!
//! The session (`vortex-ng-joinstr`) decides everything; this module moves messages between it and a
//! [`PoolClient`], hands out credentials when we host the pool, starts the recovery round when inputs stay
//! missing, and holds the coins of a finished transaction against the chain before returning it. Broadcasting
//! is the caller's step. Pools that require aut-ct are joined and hosted through a local aut-ct server
//! (`vortex-ng-autct`): a joiner sends a proof with its join request, a creator verifies it and admits each
//! key image once.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use vortex_ng_autct::keyfile::KeyFile;
use vortex_ng_autct::rpc::Client as AutctClient;

use vortex_ng_chain::ChainLookup;
use vortex_ng_core::bitcoin::secp256k1::SecretKey;
use vortex_ng_core::bitcoin::{Address, OutPoint};
use vortex_ng_core::tx::random_u64;
use vortex_ng_joinstr::message::{PoolMessage, admit_join};
use vortex_ng_joinstr::pool::{Pool, Transport, accept_credentials};
use vortex_ng_joinstr::session::{Action, Coin, Finished, MAX_PEERS, Peer, SessionError};
use vortex_ng_nostr::client::unix_now;
use vortex_ng_nostr::is_local_relay;
use vortex_ng_nostr::nostr::key::PublicKey;
use vortex_ng_nostr::nostr::types::RelayUrl;
use vortex_ng_nostr::pool::{
    OwnMessages, PoolAnswers, PoolClient, PoolIncoming, PoolPoster, keys_from_secret,
};
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_taker::COINBASE_MATURITY;

use crate::{CONNECT_TIMEOUT, NodeError, blocking};

/// Most pools kept from one listing.
pub const MAX_POOLS: usize = 500;
/// The longest that a pool may be open for us to take part, in seconds. joinstr sets no maximum (R1.6), but our coin is
/// held until the pool has closed, and anybody can announce any time.
pub const LONGEST_OPEN: u32 = 86_400;
/// How much later than that a pool may close by our clock: its creator's may be ahead.
const CLOCKS_APART: i64 = 600;
/// A pool's creator admits at most this many joiners per peer slot, one after another when they do not come.
pub const JOINS_PER_SLOT: usize = 4;
/// Joiners refused that a pool's creator remembers, so as to answer each of them once.
const REFUSED_KEPT: usize = 10_000;
/// Join requests kept while another is being answered, and until a place is free. When too many wait for a place, the
/// one that has waited longest is dropped.
const JOINS_WAITING: usize = 128;
/// How long the place of somebody who was let in is kept for their output. The Electrum plugin asks the relay every few
/// seconds, each time by a new Tor circuit, so it can be a minute before the output is there.
const PLACE_KEPT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 90 });
/// How often our node is asked again about our own coin, and about what is not settled: a coin, or a transaction that
/// another peer broadcast, may reach it a little after theirs.
const LOOK_AGAIN: Duration = Duration::from_secs(5);
/// How long a finished transaction waits for a node that does not answer.
const FINISHED_PATIENCE: Duration = Duration::from_secs(600);
/// The most transactions kept that have a coin our node does not have. The newest are: a peer can register any number
/// of made-up coins, and each of them may complete another one.
const MOST_SET_ASIDE: usize = 256;
/// How long a round goes on when our coin was spent by a transaction we do not know. It may be the round's own, and the
/// message we lack for it still on its way.
const SPENT_PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 6 } else { 60 });
/// How long our node is asked which coins the ring of the recovery round is made of, and the pause before one that does
/// not answer is asked again. The others are waiting for us then. This is looked at between two questions: one that the
/// node takes its time for is not cut short.
const RECOVERY_PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 10 } else { 30 });
const NODE_RETRY: Duration = Duration::from_secs(2);
/// How long the relay has to answer, before the ring of the recovery round is made, that it is there. The connection to
/// it can be dead for two minutes before that shows, and an input be missing here that the others have.
const THERE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });
/// How long its answer counts, and how long one that does not answer is asked: it may be there all the same.
const STILL_THERE: Duration = Duration::from_secs(60);
const THERE_OR_NOT: Duration = Duration::from_secs(if cfg!(test) { 15 } else { 120 });
/// The time everybody has for an input after the last output, also in a pool that closes sooner, and once more after
/// the relay was away, as long as the recovery round has as much at the end.
const LEAST_INPUT_WAIT: Duration = Duration::from_secs(120);
/// How long a finished round waits for the last of our messages to be out: the others cannot finish it without them, and
/// each of them has its pause first.
const LAST_WORDS: Duration = Duration::from_secs(180);
/// The most messages per peer, and in all, that a pool may hold until our input is out, and when the recovery round
/// is to begin: each peer has an output to send and an input, and a client that starts again may repeat its own. A
/// relay returns only so many of the newest, 500 as a rule, and somebody may have hidden the outputs of the others
/// behind that many of their own.
const SAID_PER_PEER: usize = 10;
const MOST_SAID: usize = 400;
/// An input waits for this many times the spread at the least ([`pause`]).
const LEAST_SPREADS: u32 = 2;
/// Why our input stays back when others may count an output too many ([`Peer::has_surplus`]), and when
/// [`Peer::is_split`].
const SURPLUS: &str =
    "more outputs were registered than the pool has peers, and we do not know which of them count";
const SPLIT: &str = "somebody has registered a coin for other outputs than those we count";
/// Why a round is given up that has all its inputs.
const UNANSWERED: &str = "our node does not say whether the coins of the finished round are there";
/// What a joiner is told whom nobody lets in: a creator does not say that its pool is full.
const NO_ANSWER: &str = "its creator does not answer, or others have the last places";
/// Most characters of a stranger's text that are shown.
const MAX_SHOWN: usize = 200;
/// More outputs than a block has room for: 4,000,000 weight units, and an output takes 36 at least.
const MOST_OUTPUTS: u32 = 4_000_000 / 36;

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// Connect to `relay` as the pool key `secret` (the creator's, or a joiner's once it has credentials).
pub async fn pool_client(
    secret: &SecretKey,
    relay: &str,
    outbound: &Outbound,
) -> Result<PoolClient, NodeError> {
    let keys = keys_from_secret(&secret.secret_bytes())?;
    Ok(PoolClient::connect(keys, relay, outbound, CONNECT_TIMEOUT).await?)
}

/// Whether the URLs `one` and `other` name the same relay.
pub fn same_relay(one: &str, other: &str) -> bool {
    match (RelayUrl::parse(one), RelayUrl::parse(other)) {
        (Ok(one), Ok(other)) => one == other,
        _ => false,
    }
}

/// Which of the pools on a relay are looked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sought {
    /// All of them, [`MAX_POOLS`] at the most.
    All,
    /// The one with this key. The relay is asked for that key's announcements and no others, so that it is found
    /// however many there are.
    Key(PublicKey),
    /// Those with this id, as it is or as it is [`shown`].
    Id(String),
}

impl Sought {
    /// The pool that somebody calls `name`. What looks like a key is not looked for among the ids: anybody can give a
    /// pool any id, the key of another one too.
    pub fn named(name: &str) -> Sought {
        // `from_hex` also takes a longer text, and reads the key in front.
        match PublicKey::from_hex(name) {
            Ok(key) if name.len() == 64 => Sought::Key(key),
            _ => Sought::Id(name.into()),
        }
    }

    /// Whether `pool` is one of them.
    pub fn is(&self, pool: &Pool) -> bool {
        match self {
            Sought::All => true,
            Sought::Key(key) => key.to_hex() == pool.public_key,
            Sought::Id(id) => pool.id == *id || shown(&pool.id) == *id,
        }
    }
}

/// The pools announced on `relay` since `since` that are `sought` and that we could join now: well-formed, signed by
/// their own key, still open, for a day at the most, and over Tor; those with an aut-ct requirement only with
/// `with_autct` (we have a server to prove with). A pool on a relay of our own machine or network counts only when
/// that is `relay` itself: anybody can announce one, and joining it would make us knock there. Listens for `wait`.
pub async fn list_pools(
    relay: &str,
    outbound: &Outbound,
    since: u64,
    wait: Duration,
    with_autct: bool,
    sought: &Sought,
) -> Result<Vec<Pool>, NodeError> {
    let keys = vortex_ng_nostr::nostr::key::Keys::generate();
    let mut client = PoolClient::connect(keys, relay, outbound, CONNECT_TIMEOUT).await?;
    let of = match sought {
        Sought::Key(key) => Some(*key),
        Sought::All | Sought::Id(_) => None,
    };
    client.subscribe_pools(since, of).await?;
    let until = Instant::now() + wait;
    let mut pools: Vec<Pool> = Vec::new();
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        let Some(incoming) = client.next(left).await else {
            break;
        };
        let PoolIncoming::Announcement {
            author, content, ..
        } = incoming
        else {
            continue;
        };
        // One announcement we cannot read never hides the others (R1.9).
        let Ok(pool) = Pool::from_announcement(&author, &content) else {
            continue;
        };
        if is_local_relay(&pool.relay) && !same_relay(&pool.relay, relay) {
            continue;
        }
        let joinable = pool.open_at(now())
            && pool.timeout <= now() + i64::from(LONGEST_OPEN) + CLOCKS_APART
            && pool.peers <= MAX_PEERS
            && pool.transport == Transport::Tor
            && (with_autct || pool.autct.is_none())
            && sought.is(&pool);
        if joinable
            && pools.len() < MAX_POOLS
            && !pools.iter().any(|p| p.public_key == pool.public_key)
        {
            pools.push(pool);
        }
    }
    client.shutdown().await;
    Ok(pools)
}

/// What a joiner proves an aut-ct pool's requirement with.
#[derive(Clone, Copy, Debug)]
pub struct AutctProver<'a> {
    /// The local aut-ct server, already serving this pool's context and keyset.
    pub server: &'a AutctClient,
    /// The directory holding keyset files; the pool names one by its canonical file name.
    pub keysets: &'a Path,
    /// A private directory for the one-call key file.
    pub scratch: &'a Path,
    /// The proving UTXO's private key, WIF. It must satisfy `Autct::accepts` and is never the coin that
    /// enters the coinjoin.
    pub wif: &'a str,
    /// The Bitcoin network as aut-ct names it: `mainnet`, `signet` or `regtest`.
    pub network: &'a str,
}

/// What a creator verifies joiners' proofs with.
#[derive(Clone, Copy, Debug)]
pub struct AutctVerifier<'a> {
    /// The local aut-ct server, already serving this pool's context and keyset.
    pub server: &'a AutctClient,
    /// The directory holding keyset files.
    pub keysets: &'a Path,
}

/// The pool we created and what we host it with.
#[derive(Clone, Copy, Debug)]
pub struct Hosting<'a> {
    /// The pool as announced.
    pub pool: &'a Pool,
    /// Its private key, handed to every admitted joiner.
    pub key: &'a SecretKey,
    /// The proof verifier, for a pool with an aut-ct requirement.
    pub autct: Option<AutctVerifier<'a>>,
}

fn autct_error(e: vortex_ng_autct::AutctError) -> NodeError {
    NodeError::Pool(e.to_string())
}

/// A stranger's text for the terminal, such as a pool's id: escaped and cut short, so that it cannot write lines of its
/// own.
pub fn shown(text: &str) -> String {
    text.escape_default().take(MAX_SHOWN).collect()
}

/// Ask to join `pool` from a fresh key and wait up to `wait` for its credentials. Anyone reading the relay
/// can answer a join request; only an answer carrying the announced pool's private key and unchanged terms
/// is accepted. Returns that key. A refusal counts only when the pool key signed it, and only once `wait` is over:
/// every peer in the pool holds that key, and the credentials may still come. A pool with an aut-ct requirement
/// needs `prover`.
pub async fn join_pool(
    pool: &Pool,
    outbound: &Outbound,
    wait: Duration,
    prover: Option<AutctProver<'_>>,
) -> Result<SecretKey, NodeError> {
    let join = match (&pool.autct, prover) {
        (None, _) => PoolMessage::JoinPool {
            autct_proof: None,
            autct_token: None,
        },
        (Some(_), None) => return Err(NodeError::Pool("the pool requires an aut-ct proof".into())),
        (Some(autct), Some(prover)) => {
            let context = vortex_ng_autct::context(&pool.id, &pool.public_key);
            let key_file = KeyFile::create(prover.scratch, prover.wif).map_err(autct_error)?;
            let proof = prover
                .server
                .prove(
                    &context,
                    &prover.keysets.join(&autct.keyset),
                    &key_file,
                    prover.network,
                )
                .await
                .map_err(autct_error)?;
            PoolMessage::JoinPool {
                autct_proof: Some(proof.proof),
                autct_token: Some(proof.key_image),
            }
        }
    };
    let keys = vortex_ng_nostr::nostr::key::Keys::generate();
    let mut client = PoolClient::connect(keys, &pool.relay, outbound, CONNECT_TIMEOUT).await?;
    client.subscribe_direct().await?;
    client.send(&pool.public_key, &join.to_plaintext()).await?;
    let until = Instant::now() + wait;
    let mut result = Err(NodeError::Pool(NO_ANSWER.into()));
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        let (sender, plaintext) = match client.next(left).await {
            Some(PoolIncoming::Direct {
                sender, plaintext, ..
            }) => (sender, plaintext),
            Some(PoolIncoming::Announcement { .. } | PoolIncoming::Again) => continue,
            None => break,
        };
        match accept_credentials(&plaintext, pool) {
            Ok(key) => {
                result = Ok(key);
                break;
            }
            // Credentials prove themselves; a refusal carries nothing but its sender, who is any of the peers.
            Err(vortex_ng_joinstr::pool::CredentialsError::Rejected(why))
                if sender == pool.public_key =>
            {
                let why = format!("join request refused: {}", shown(&why));
                result = Err(NodeError::Pool(why));
            }
            // Somebody else's answer, or noise: keep waiting for the pool's.
            Err(_) => {}
        }
    }
    client.shutdown().await;
    result
}

/// Whether the creator admits a join request: always in a plain pool; in an aut-ct pool only with a proof
/// that verifies for this pool's context and whose key image (as the verifier returns it, never as the
/// joiner states it) has not been admitted before. The error is the `reject` reason.
async fn admission(
    host: &Hosting<'_>,
    proof: Option<&str>,
    key_images: &mut Vec<String>,
) -> Result<(), &'static str> {
    let Some(autct) = &host.pool.autct else {
        return Ok(());
    };
    let proof = proof.ok_or("missing_proof")?;
    let verifier = host.autct.ok_or("invalid_proof")?;
    let context = vortex_ng_autct::context(&host.pool.id, &host.pool.public_key);
    let key_image = verifier
        .server
        .verify(&context, &verifier.keysets.join(&autct.keyset), proof)
        .await
        .map_err(|_| "invalid_proof")?;
    if key_images.contains(&key_image) {
        return Err("duplicate_token");
    }
    key_images.push(key_image);
    Ok(())
}

/// Answer the join requests of the pool we host, one after another: with the credentials, or, in an aut-ct pool, with
/// a `reject` when the proof is missing, does not verify, or reuses a key image. This runs beside the round and not in
/// it: a proof takes seconds to verify, anybody can send one, and the pool's own messages must not wait for that. It
/// never ends by itself. When it is dropped, credentials that are still on their way go no further.
///
/// Nobody is let in without a place that is free ([`until_free`]). If all who ask were, there would soon be more
/// outputs than places, and the round would be over ([`Peer::has_surplus`]). `came` is how many outputs of the others
/// are there. While the relay is away nobody is let in at all: somebody may have come for the places that look free.
/// Of those who wait for a place the one whose request came last goes first, because the others may have given up.
/// Requests that the relay had stored while it was away come in another order, the newest first as a rule.
async fn keep_the_door(
    hosting: Option<Hosting<'_>>,
    mut answers: PoolAnswers,
    mut requests: mpsc::Receiver<(String, Option<String>)>,
    came: &AtomicUsize,
) -> Infallible {
    let mut admitted: Vec<(String, Instant)> = Vec::new();
    let mut refused: VecDeque<String> = VecDeque::new();
    let mut key_images: Vec<String> = Vec::new();
    let mut waiting: VecDeque<(String, Option<String>)> = VecDeque::new();
    if let Some(host) = hosting {
        let peers = host.pool.peers as usize;
        let until_one_is_free = |admitted: &[(String, Instant)], answers: &PoolAnswers| {
            if answers.is_behind() {
                return LOOK_AGAIN;
            }
            let let_in = admitted.iter().map(|(_, at)| *at);
            until_free(peers - 1, came.load(Ordering::Relaxed), let_in)
        };
        loop {
            let wait = until_one_is_free(&admitted, &answers);
            tokio::select! {
                biased;
                Some(request) = requests.recv() => {
                    waiting.push_back(request);
                    if waiting.len() > JOINS_WAITING {
                        waiting.pop_front();
                    }
                    continue;
                }
                () = tokio::time::sleep(wait), if !waiting.is_empty() => {}
                else => break,
            }
            // Somebody else may have come meanwhile.
            if !wait.is_zero() {
                continue;
            }
            let Some((joiner, proof)) = waiting.pop_back() else {
                continue;
            };
            // Each is answered once (R2.2), and none when the pool has closed: nobody can join it any more (R1.6).
            if !host.pool.open_at(now())
                || admitted.len() >= JOINS_PER_SLOT * peers
                || admitted.iter().any(|(key, _)| *key == joiner)
                || refused.contains(&joiner)
            {
                continue;
            }
            // Only a key that is none is refused, and nobody can have sent a request with it.
            let _ = match admission(&host, proof.as_deref(), &mut key_images).await {
                Ok(()) => {
                    // The proof took its time, and the place may not be free any more.
                    loop {
                        let wait = until_one_is_free(&admitted, &answers);
                        if wait.is_zero() {
                            break;
                        }
                        tokio::time::sleep(wait).await;
                    }
                    let now = now();
                    if !host.pool.open_at(now) {
                        continue;
                    }
                    admitted.push((joiner.clone(), Instant::now()));
                    let credentials = host.pool.credentials(host.key);
                    // Part of the second we are in is over.
                    let left = u64::try_from(host.pool.timeout - now - 1).unwrap_or(0);
                    answers.admit(&joiner, &credentials, Duration::from_secs(left))
                }
                // Takes no place from those with a proof: anybody can send a request without one.
                Err(reason) => {
                    refused.push_back(joiner.clone());
                    if refused.len() > REFUSED_KEPT {
                        refused.pop_front();
                    }
                    let refusal = PoolMessage::Reject {
                        reason: reason.into(),
                    };
                    answers.refuse(&joiner, &refusal.to_plaintext())
                }
            };
        }
    }
    std::future::pending().await
}

/// How long until one more can be let in: no time when one of the `places` for others is free. It is not when an output
/// has come for it, nor for [`PLACE_KEPT`] after somebody was let in. `came` outputs are there, and they are taken for
/// those of the first who were `let_in`.
fn until_free(places: usize, came: usize, let_in: impl Iterator<Item = Instant>) -> Duration {
    let left = |at: Instant| PLACE_KEPT.checked_sub(at.elapsed());
    let kept: Vec<Duration> = let_in.skip(came).filter_map(left).collect();
    if came + kept.len() < places {
        return Duration::ZERO;
    }
    kept.into_iter().min().unwrap_or(PLACE_KEPT)
}

/// The coins among `coins` that `chain` does not have as they were registered: spent or never there, of another
/// value or scriptPubKey than the registration says (its signature commits to both), or from a coinbase still too
/// young to spend. Any one of them makes a transaction that spends it invalid. An unconfirmed coin is not there
/// either: its owner can still replace the transaction it comes from, and another peer's node may not have it, or
/// not take a transaction that spends it.
fn false_coins(chain: &impl ChainLookup, coins: &[Coin]) -> Result<Vec<Coin>, String> {
    let mut found = Vec::new();
    for (outpoint, coin) in coins {
        // Some nodes answer a number no transaction can have with an error, which would read as "ask again".
        let utxo = if outpoint.vout < MOST_OUTPUTS {
            chain.utxo(outpoint)?
        } else {
            None
        };
        let as_registered = utxo.is_some_and(|utxo| {
            let least = if utxo.coinbase { COINBASE_MATURITY } else { 1 };
            utxo.value == coin.value
                && utxo.script_pubkey == coin.script_pubkey
                && utxo.confirmations >= least
        });
        if !as_registered {
            found.push((*outpoint, coin.clone()));
        }
    }
    Ok(found)
}

/// What stands in the way of returning the transaction of `finished`: nothing when `chain` has every coin it spends as
/// it was registered, or already has the transaction ([`Finished::is_out`]); else the coins it does not have.
///
/// The coins are asked first and the transaction second, and the order matters. Every peer finishes the round
/// at the same moment, and any of them may broadcast it. Asked the other way round, a peer finds the
/// transaction absent, a second peer broadcasts it, and the peer then finds its coins spent and fails a round
/// that is done. Asked in this order, a coin that is seen spent was spent by something that was already on the
/// node, and the transaction is looked for after that: if it is ours, it is there.
fn coins_in_the_way(chain: &impl ChainLookup, finished: &Finished) -> Result<Vec<Coin>, String> {
    let found = false_coins(chain, &finished.coins)?;
    if found.is_empty() || is_out(chain, finished)? {
        return Ok(Vec::new());
    }
    Ok(found)
}

/// Whether `chain` has the transaction of `finished`.
fn is_out(chain: &impl ChainLookup, finished: &Finished) -> Result<bool, String> {
    finished.is_out(|output| Ok(chain.utxo(output)?.is_some()))
}

/// What became of our coin, once the others can spend it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum OurCoin {
    /// It is still there.
    There,
    /// Another peer broadcast this transaction.
    SpentBy(Finished),
    /// A transaction we do not know spent it.
    Spent,
}

/// What `chain` says became of `coin`, ours, which each of `transactions` spends. The coin is asked first and they
/// second, for the reason [`coins_in_the_way`] has.
fn our_coin<'a>(
    chain: &impl ChainLookup,
    coin: &OutPoint,
    transactions: impl IntoIterator<Item = &'a Finished>,
) -> Result<OurCoin, String> {
    if chain.utxo(coin)?.is_some() {
        return Ok(OurCoin::There);
    }
    for finished in transactions {
        if is_out(chain, finished)? {
            return Ok(OurCoin::SpentBy(finished.clone()));
        }
    }
    Ok(OurCoin::Spent)
}

/// What our node has not settled yet, once our input is out.
struct Unsettled {
    /// Finished transactions, each since when. One is returned once our node shows its coins.
    finished: VecDeque<(Finished, Instant)>,
    /// Those with a coin it does not have: the round goes on without that coin. Such a transaction may be a good one
    /// all the same, when our node is a little behind the others: then one of them broadcasts it.
    set_aside: VecDeque<Finished>,
    /// The coins that a transaction could not be made of ([`Action::Check`]).
    doubtful: Vec<Coin>,
    /// Since when our own coin is spent, by a transaction that we do not know.
    spent: Option<Instant>,
    /// When it is asked again.
    at: Instant,
}

impl Unsettled {
    fn new() -> Unsettled {
        Unsettled {
            finished: VecDeque::new(),
            set_aside: VecDeque::new(),
            doubtful: Vec::new(),
            spent: None,
            at: Instant::now(),
        }
    }

    /// Ask about a finished transaction, now.
    fn add(&mut self, finished: Finished) {
        self.at = Instant::now();
        self.finished.push_back((finished, self.at));
    }

    /// Our node was not asked about any of them before now.
    fn wait_anew(&mut self) {
        for (_, since) in &mut self.finished {
            *since = Instant::now();
        }
    }

    /// Keep a transaction with a coin that our node does not have.
    fn put_aside(&mut self, finished: Finished) {
        if !self.set_aside.contains(&finished) {
            self.set_aside.push_back(finished);
        }
        if self.set_aside.len() > MOST_SET_ASIDE {
            self.set_aside.pop_front();
        }
    }

    /// Ask about `coins`, now.
    fn doubt(&mut self, coins: Vec<Coin>) {
        self.at = Instant::now();
        self.doubtful = coins;
    }

    /// Whether nothing keeps the recovery round waiting: no transaction of the first one may turn out to be good.
    fn lets_recover(&self) -> bool {
        self.finished.is_empty() && self.spent.is_none()
    }

    /// What became of `peer`'s own coin. Every transaction of the round that we know is looked for, also the one of the
    /// recovery round when only others have all its signatures.
    fn our_coin(&self, chain: &impl ChainLookup, peer: &Peer) -> Result<OurCoin, String> {
        let awaited = peer.awaited();
        let finished = self.finished.iter().map(|(finished, _)| finished);
        let known = self.set_aside.iter().chain(finished).chain(&awaited);
        our_coin(chain, &peer.our_coin().0, known)
    }

    /// Ask our node about all of it. Returns the transaction to broadcast, if there is one now. What `peer` makes of
    /// the answers goes to `actions`.
    fn look(
        &mut self,
        chain: &impl ChainLookup,
        peer: &mut Peer,
        actions: &mut VecDeque<Action>,
    ) -> Result<Option<Finished>, NodeError> {
        let answer = blocking(|| self.ask(chain, peer, actions));
        // The answers may have taken a while: the messages have their turn before the next look.
        self.at = Instant::now() + LOOK_AGAIN;
        answer
    }

    fn ask(
        &mut self,
        chain: &impl ChainLookup,
        peer: &mut Peer,
        actions: &mut VecDeque<Action>,
    ) -> Result<Option<Finished>, NodeError> {
        match self.our_coin(chain, peer) {
            Ok(OurCoin::There) => self.spent = None,
            Ok(OurCoin::SpentBy(finished)) => return Ok(Some(finished)),
            Ok(OurCoin::Spent) => {
                let since = *self.spent.get_or_insert_with(Instant::now);
                return if since.elapsed() < SPENT_PATIENCE {
                    Ok(None)
                } else {
                    Err(SessionError::OurCoin.into())
                };
            }
            Err(why) => return self.unanswered(&why),
        }
        while let Some((finished, since)) = self.finished.pop_front() {
            match coins_in_the_way(chain, &finished) {
                Ok(none) if none.is_empty() => return Ok(Some(finished)),
                Ok(missing) => {
                    self.put_aside(finished);
                    actions.extend(peer.refuse_coins(&missing)?);
                }
                Err(why) => {
                    self.finished.push_front((finished, since));
                    return self.unanswered(&why);
                }
            }
        }
        match false_coins(chain, &self.doubtful) {
            Ok(missing) => {
                self.doubtful.clear();
                actions.extend(peer.refuse_coins(&missing)?);
                Ok(None)
            }
            Err(why) => self.unanswered(&why),
        }
    }

    /// Our node did not answer. It is asked again later, unless a finished transaction has waited for it too long.
    fn unanswered(&self, why: &str) -> Result<Option<Finished>, NodeError> {
        let waited = self.finished.front().map(|(_, since)| since.elapsed());
        if waited.is_some_and(|waited| waited >= FINISHED_PATIENCE) {
            return Err(NodeError::Pool(format!("{UNANSWERED}: {why}")));
        }
        Ok(None)
    }
}

/// What the node says, asked again until it answers or `limit` has come.
async fn answered<T>(limit: Instant, ask: impl Fn() -> Result<T, String>) -> Result<T, String> {
    loop {
        match blocking(&ask) {
            Err(_) if Instant::now() + NODE_RETRY < limit => tokio::time::sleep(NODE_RETRY).await,
            answer => return answer,
        }
    }
}

/// The coins that the ring of the recovery round is made of. Everybody in it has to answer, and all peers must
/// come to the same one, so all the coins are held against the chain right before, as the others do at about the same
/// time.
struct Ring {
    /// How long our node is asked about them.
    until: Instant,
    /// What it said of each: whether it is there.
    answers: HashMap<Coin, bool>,
    /// Whether it answered about some of them and not about all. Then no ring is made: those it had no time for may be
    /// the others', and anybody can make up any number of coins to keep it busy with.
    unasked: bool,
}

impl Ring {
    /// Ask `chain` about every registered coin that it was not asked about yet. Those that are not there no longer count.
    /// `None` when there was none to ask about, or when it does not answer at all: then they count as they stand.
    async fn settle(
        &mut self,
        peer: &mut Peer,
        chain: &impl ChainLookup,
    ) -> Result<Option<Vec<Action>>, NodeError> {
        let mut news = false;
        self.unasked = false;
        for coin in peer.registered_coins() {
            if self.answers.contains_key(&coin) {
                continue;
            }
            let mut there = None;
            if Instant::now() < self.until {
                let one = std::slice::from_ref(&coin);
                let missing = answered(self.until, || false_coins(chain, one)).await;
                there = missing.ok().map(|missing| missing.is_empty());
            }
            let Some(there) = there else {
                self.unasked = !self.answers.is_empty();
                break;
            };
            self.answers.insert(coin, there);
            news = true;
        }
        if !news {
            return Ok(None);
        }
        let said = |there: bool| {
            let mut coins = peer.registered_coins();
            coins.retain(|coin| self.answers.get(coin) == Some(&there));
            coins
        };
        let (there, missing) = (said(true), said(false));
        let mut actions = peer.refuse_coins(&missing)?;
        // One that had not reached our node when the first round needed it may be there by now.
        actions.extend(peer.count_again(&there)?);
        Ok(Some(actions))
    }
}

/// How long `message` waits before it goes out: up to a few times `spread`, drawn. The peer whose output is the last
/// one knows first that all are there. If it registered its input at once, that would be the first one, and whoever
/// reads the channel would know which output belongs to it. Users of the Electrum plugin pick their coin by hand
/// then, which takes them a minute, and an input that comes much sooner than theirs is a vortex-ng peer's: ours waits
/// for a third of that at the least. The ring signature of an output registered again is there to hide whose it is,
/// so that one waits longer than a signature too.
fn pause(message: &PoolMessage, spread: Duration) -> Duration {
    let (least, longest) = match message {
        PoolMessage::Input { .. } => (LEAST_SPREADS * spread, 3 * LEAST_SPREADS * spread),
        PoolMessage::Reregister { .. } => (Duration::ZERO, 3 * spread),
        _ => (Duration::ZERO, spread),
    };
    least + (longest - least).mul_f64(random_u64() as f64 / u64::MAX as f64)
}

/// Our input until it goes out. It waits in the round and not with the [`Voice`]: what comes meanwhile may say that the
/// others count other outputs, and is read first.
struct Unsent {
    input: PoolMessage,
    /// When it was made: the last of the outputs that count was here then.
    made: Instant,
    /// When its time comes.
    at: Instant,
}

/// What we say in the pool after our output, beside the round, which goes on meanwhile: our input first. One message
/// goes out after the other, each after its pause, and is offered to the relay until that takes it or the round is
/// over.
struct Voice {
    to_say: mpsc::UnboundedSender<(Duration, String)>,
    /// How many messages it was given, and how many of them are out.
    given: usize,
    out: watch::Receiver<usize>,
    /// Ends when this is dropped.
    _speaking: JoinSet<()>,
}

impl Voice {
    fn new(poster: PoolPoster, pool_key: String, times: RoundTimes) -> Voice {
        let (to_say, mut next) = mpsc::unbounded_channel::<(Duration, String)>();
        let (count, out) = watch::channel(0);
        let mut speaking = JoinSet::new();
        speaking.spawn(async move {
            while let Some((pause, text)) = next.recv().await {
                tokio::time::sleep(pause).await;
                let Some(patience) = times.left() else {
                    return;
                };
                // When this fails the round is over, and the relay has not said that it took it.
                if poster.send(&pool_key, &text, patience).await.is_err() {
                    return;
                }
                count.send_modify(|count| *count += 1);
            }
        });
        Voice {
            to_say,
            given: 0,
            out,
            _speaking: speaking,
        }
    }

    fn say(&mut self, pause: Duration, text: String) {
        self.given += 1;
        let _ = self.to_say.send((pause, text));
    }

    /// Whether it was given anything: then our input may be out.
    fn has_begun(&self) -> bool {
        self.given > 0
    }

    /// Whether our input is out for certain.
    fn is_heard(&self) -> bool {
        *self.out.borrow() > 0
    }

    /// Wait until everything it was given is out.
    async fn done(&mut self) {
        let given = self.given;
        let _ = self.out.wait_for(|out| *out >= given).await;
    }
}

/// Why a round failed, with what it was short of ([`Peer::shortfalls`]).
fn explained(why: NodeError, peer: &Peer) -> NodeError {
    let what = match why {
        NodeError::Pool(what) => what,
        other => other.to_string(),
    };
    NodeError::Pool(format!("{what} ({})", peer.shortfalls().join("; ")))
}

/// When a pool's round speaks, waits and ends.
#[derive(Clone, Copy, Debug)]
pub struct RoundTimes {
    /// How long after the last output the recovery round starts, if inputs are missing. Sooner when the pool closes
    /// before that, but not before everybody has had two minutes for an input, nor before two minutes have gone by
    /// since the relay was away, as long as the last two minutes of the round are left for it.
    pub input_wait: Duration,
    /// When the pool closes.
    pub closes: Instant,
    /// Up to this long our signature waits before it goes out, up to three times as long an output registered again,
    /// and two to six times as long our input: a time drawn for each, so that none of them tells by its timing which of
    /// the others is ours.
    pub spread: Duration,
    /// When the round is given up.
    pub until: Instant,
    /// The same as unix time. While this machine sleeps, `until` stands still, and the round goes on without us.
    pub ends: u64,
}

impl RoundTimes {
    /// When the recovery round is due, if the last output came at `full`.
    fn inputs_until(&self, full: Instant) -> Instant {
        (full + self.input_wait).min(self.closes.max(self.least(full)))
    }

    /// When it is due at the earliest, if the others can send their inputs from `then` on.
    fn least(&self, then: Instant) -> Instant {
        then + self.input_wait.min(LEAST_INPUT_WAIT)
    }

    /// When it is due after the relay was away until `now`, if it was due at `due` before. The last two minutes of the
    /// round are left to it all the same.
    fn due_again(&self, due: Instant, now: Instant) -> Instant {
        let latest = self.until - self.input_wait.min(LEAST_INPUT_WAIT);
        due.max(self.least(now).min(latest))
    }

    /// Have all of it come as much sooner as this machine has slept until `now`, which is `unix` as unix time: these
    /// times stood still meanwhile, and those of the others did not. The recovery round, which is `due`, comes sooner
    /// too, but leaves the others as much time as after an outage ([`RoundTimes::due_again`]). And the relay was
    /// `there` as much longer ago. A clock that is put forward passes for sleep.
    fn catch_up(
        &mut self,
        now: Instant,
        unix: u64,
        due: &mut Option<Instant>,
        there: &mut Option<Instant>,
    ) {
        let left = Duration::from_secs(self.ends.saturating_sub(unix));
        let slept = self.until.saturating_duration_since(now);
        let slept = slept.saturating_sub(left);
        // Unix time comes in whole seconds here.
        if slept < Duration::from_secs(2) {
            return;
        }
        let sooner = |at: Instant| at.checked_sub(slept).unwrap_or(at);
        (self.closes, self.until) = (sooner(self.closes), sooner(self.until));
        *due = due.map(|due| self.due_again(sooner(due), now));
        *there = there.map(sooner);
    }

    /// How long the round may still go on. `None` once it is over: whatever we said then would come too late, and our
    /// coin may be in another transaction.
    fn left(&self) -> Option<Duration> {
        let left = self.until.checked_duration_since(Instant::now());
        left.filter(|_| unix_now() < self.ends)
    }
}

/// Run `peer`'s session on the pool's channel until it yields a transaction, and return that with our output in it.
///
/// `client` is connected as the pool key (see [`pool_client`]). With `hosting` we are the creator and also answer
/// join requests, until every output is registered: the pool is full then. What the channel holds already is read
/// first, so nothing is said in a pool that is full without us, or whose messages we may not have all. If our
/// registration is out, and [`RoundTimes::input_wait`] is over without the round completing, the recovery round starts,
/// which pays us at an address from `fresh`: a new one, never handed out before. When there is none for us, the round
/// goes on all the same: the inputs that are missing may still come, and whoever has them all can spend our coin.
///
/// Our input is for the outputs that we count, and goes out only while nothing says that others count other ones. If
/// it was the only one for its outputs, it would show everybody which of them is ours. So when its time has come, all
/// that has reached us by then is read first, and until the relay has taken it, it can still be called back. `chain`
/// is asked nothing before, unless all inputs are here, because the answer may take minutes. A connection that is
/// dead without our knowing it can hide something all the same.
///
/// When the relay was away, neither our output nor our input goes out, nor does the recovery round begin, before it
/// has sent what it has: until then we do not know whose messages we lack. What is on its way by then still goes out,
/// and so does what we say in a recovery round that has begun. Others may have had to wait for the relay too, so there
/// is time for their inputs then.
/// Before that round the relay is also asked whether it is there at all. What keeps our input back may have kept back
/// another peer's, who would be missing in the ring then: after that the round does not begin either.
///
/// Every coin the finished transaction spends must be on `chain` as it was registered, and confirmed, unless `chain`
/// already has the transaction itself: any peer may broadcast it, and the first to do so spends every coin in it. A
/// registration whose coin is not there no longer counts, so whoever sent it does not end the round for the others,
/// who go on to the recovery round. The ring of that round is made of the coins each peer's own node shows, so `chain`
/// must have caught up with the network. Once our input is out it is also asked whether our own coin is still there:
/// another peer may finish the round with a message that never reached us. The error of a round that failed says what
/// it was short of, and [`Peer::has_registered`] tells afterwards whether our signed input may be out: nobody can finish
/// the round without it.
pub async fn run_pool(
    peer: &mut Peer,
    client: &mut PoolClient,
    hosting: Option<Hosting<'_>>,
    chain: &impl ChainLookup,
    fresh: impl FnMut() -> Result<Address, String>,
    times: RoundTimes,
) -> Result<Finished, NodeError> {
    let mut voice = Voice::new(client.poster(), client.public_key(), times);
    let mut unsettled = Unsettled::new();
    let ours = (&mut voice, &mut unsettled);
    let round = drive(peer, client, hosting, chain, fresh, times, ours).await;
    // The error counts no input that nobody got.
    if round.is_err() && !voice.has_begun() {
        peer.withdraw();
    }
    // What is still on its way goes no further.
    drop(voice);
    let why = match round {
        Ok(finished) => return Ok(finished),
        Err(why) => explained(why, peer),
    };
    if !peer.has_registered() {
        return Err(why);
    }
    // One of the others may have broadcast a transaction that we could not return, or that we do not know.
    match blocking(|| unsettled.our_coin(chain, peer)) {
        Ok(OurCoin::SpentBy(finished)) => Ok(finished),
        Ok(OurCoin::Spent) => Err(explained(SessionError::OurCoin.into(), peer)),
        Ok(OurCoin::There) | Err(_) => Err(why),
    }
}

/// Why some of what was said in `pool` may not have reached us, or may not reach whoever joins after us, if it may be so,
/// by what our client knows of the pool's messages. To a peer who lacks some of the outputs, a pool that is full looks
/// open, and somebody can fill it for that one alone. The two sides count different outputs then.
fn hidden(pool: &Pool, own: OwnMessages) -> Option<&'static str> {
    let most = MOST_SAID.min(SAID_PER_PEER * pool.peers as usize);
    let closes = u64::try_from(pool.timeout).unwrap_or(0);
    if own.deleted {
        Some("messages of the pool were deleted, or may have been")
    } else if own.expires.is_some_and(|at| at < closes) {
        Some("messages of the pool expire before it closes")
    } else if own.lost {
        Some("there were more messages in the pool than can be kept until they are read")
    } else if own.count > most {
        Some("there are more messages in the pool than its peers have to send")
    } else {
        None
    }
}

/// [`run_pool`], saying all but our output with `voice` and leaving the finished transactions it did not return in
/// `unsettled`.
async fn drive(
    peer: &mut Peer,
    client: &mut PoolClient,
    hosting: Option<Hosting<'_>>,
    chain: &impl ChainLookup,
    mut fresh: impl FnMut() -> Result<Address, String>,
    mut times: RoundTimes,
    (voice, unsettled): (&mut Voice, &mut Unsettled),
) -> Result<Finished, NodeError> {
    let pool_key = client.public_key();
    client.subscribe_channel().await?;
    let mut requests = match hosting {
        Some(_) => Some(client.subscribe_direct().await?),
        None => None,
    };
    let (ask_to_join, to_answer) = mpsc::channel(JOINS_WAITING);
    let came = AtomicUsize::new(0);
    let door = keep_the_door(hosting, client.answers(), to_answer, &came);
    let mut door = Some(Box::pin(door));
    let mut actions = VecDeque::new();
    let mut started = false;
    // Whether others may count an output too many, and not one that we count.
    let mut one_more = false;
    let mut unsent: Option<Unsent> = None;
    let mut inputs_until: Option<Instant> = None;
    let mut ring: Option<Ring> = None;
    // When the relay last showed that it is there, and since when it has been asked whether it is.
    let mut there: Option<Instant> = None;
    let mut asked_there: Option<Instant> = None;
    let mut recovering = false;
    let mut unrecovered: Option<NodeError> = None;
    loop {
        let own = client.own_messages();
        came.store(peer.others(), Ordering::Relaxed);
        // Our input would be for outputs that may not be those the others count.
        let doubt = hidden(peer.pool(), own)
            .or_else(|| one_more.then_some(SURPLUS))
            .or_else(|| peer.is_split().then_some(SPLIT));
        if let Some(why) = doubt.filter(|_| started && !voice.is_heard()) {
            let ours = if voice.has_begun() {
                "may be out"
            } else {
                "was not sent"
            };
            return Err(NodeError::Pool(format!("{why}: our input {ours}")));
        }
        if inputs_until.is_none() && peer.has_registered() {
            inputs_until = Some(times.inputs_until(Instant::now()));
        }
        while let Some(action) = actions.pop_front() {
            match action {
                // There is no round for us without it.
                Action::Send(output @ PoolMessage::Output { .. }) => {
                    client.send(&pool_key, &output.to_plaintext()).await?;
                }
                Action::Send(input @ PoolMessage::Input { .. }) => {
                    let made = Instant::now();
                    unsent = Some(Unsent {
                        at: made + pause(&input, times.spread),
                        made,
                        input,
                    });
                }
                Action::Send(message) => {
                    voice.say(pause(&message, times.spread), message.to_plaintext());
                }
                Action::Check(coins) => unsettled.doubt(coins),
                Action::Broadcast(finished) => unsettled.add(finished),
            }
        }
        // Our node may take minutes for an answer, and what comes meanwhile could still call our input back. So it is
        // asked once that is out for certain, or once all inputs are here: then the others count the same outputs.
        let heard = voice.is_heard();
        let may_finish = unsent.is_none() && (heard || !unsettled.finished.is_empty());
        if inputs_until.is_some()
            && may_finish
            && unsettled.at <= Instant::now()
            && let Some(finished) = unsettled.look(chain, peer, &mut actions)?
        {
            let _ = tokio::time::timeout(LAST_WORDS, voice.done()).await;
            return Ok(finished);
        }

        let now = Instant::now();
        let Some(mut left) = times.left() else {
            let away = "the pool's relay was away or had ended our subscription, and has not sent in time what it has";
            return Err(match unrecovered {
                _ if may_finish && !unsettled.finished.is_empty() => {
                    NodeError::Pool(UNANSWERED.into())
                }
                Some(why) => why,
                None if own.behind => NodeError::Pool(away.into()),
                None if voice.has_begun() && !voice.is_heard() => {
                    NodeError::Pool("the pool's relay has not said that it took our input".into())
                }
                None => NodeError::Timeout,
            });
        };
        // The time for our input has come.
        let mut speak = false;
        if let Some(input) = unsent.as_ref().filter(|_| !own.behind) {
            let wait = input.at.saturating_duration_since(now);
            speak = wait.is_zero();
            left = left.min(wait);
        }
        // No message brings some of the doubts, and none says that our input is out.
        if started && !heard {
            left = left.min(LOOK_AGAIN);
        }
        // The recovery round is due when the time for the inputs is up. It waits for our own input to be out, for our
        // node to settle a finished first round, and for the relay when that was away.
        let mut due = false;
        if let Some(until) = inputs_until.filter(|_| may_finish) {
            left = left.min(unsettled.at.saturating_duration_since(now));
            if !recovering && unsettled.lets_recover() {
                due = until <= now;
                if !due {
                    left = left.min(until - now);
                }
            }
        }
        let recover = due && !own.behind;
        let start = !started && !own.behind;
        // Whatever came before our output, before our input's time, or before the ring is made, is read before that.
        if start || recover || !actions.is_empty() {
            left = Duration::ZERO;
        }
        // Once every output is in, the pool is full, and nobody else is let in, nor gets the credentials.
        let open = !peer.has_registered();
        if !open {
            door = None;
            if let Some(requests) = requests.take() {
                client.unsubscribe(requests).await;
            }
        }
        let answering = async {
            match &mut door {
                Some(door) => door.await,
                None => std::future::pending().await,
            }
        };
        let incoming = tokio::select! {
            incoming = client.next(left) => incoming,
            never = answering => match never {},
        };
        times.catch_up(Instant::now(), unix_now(), &mut inputs_until, &mut there);
        // The relay may have gone away meanwhile.
        let own = client.own_messages();
        match incoming {
            None if start && !own.behind => {
                if let Some(why) = hidden(peer.pool(), own) {
                    return Err(NodeError::Pool(format!("{why}: nothing was sent")));
                }
                started = true;
                actions.extend(peer.start()?);
            }
            None if speak && !own.behind && hidden(peer.pool(), own).is_none() => {
                if let Some(Unsent { input, .. }) = unsent.take() {
                    voice.say(Duration::ZERO, input.to_plaintext());
                    unsettled.wait_anew();
                }
            }
            None if recover && actions.is_empty() => {
                if there.is_none_or(|at| at.elapsed() >= STILL_THERE) {
                    let since = *asked_there.get_or_insert_with(Instant::now);
                    if client.is_there(THERE).await || since.elapsed() >= THERE_OR_NOT {
                        (there, asked_there) = (Some(Instant::now()), None);
                    }
                    // What it has sent before its answer is read first.
                    continue;
                }
                let ring = ring.get_or_insert_with(|| Ring {
                    until: times.until.min(Instant::now() + RECOVERY_PATIENCE),
                    answers: HashMap::new(),
                    unasked: false,
                });
                if let Some(more) = ring.settle(peer, chain).await? {
                    actions.extend(more);
                    continue;
                }
                let own = client.own_messages();
                if own.behind {
                    continue;
                }
                recovering = true;
                // Whatever says that messages may be hidden has made those leave whose inputs were not out yet. And
                // a relay that was told to forget the pool's key may have refused somebody's.
                let begun = if let Some(why) = hidden(peer.pool(), own) {
                    let why = format!("recovery round: somebody may be missing in its ring: {why}");
                    Err(NodeError::Pool(why))
                } else if ring.unasked {
                    let why = "our node did not say of every registered coin whether it is there";
                    Err(SessionError::Recovery(why).into())
                } else {
                    blocking(|| peer.on_timeout(&mut fresh)).map_err(NodeError::from)
                };
                match begun {
                    Ok(more) => actions.extend(more),
                    // There is none for us, but the first round may still be finished with what comes.
                    Err(why) => unrecovered = Some(why),
                }
            }
            Some(PoolIncoming::Again) if started => {
                // What came while the relay was away comes now in another order, and may be older than it looks.
                one_more |= peer.has_surplus();
                let now = Instant::now();
                // If it went out as soon as we are back, the relay would know whose it is.
                if let Some(Unsent { input, at, .. }) = &mut unsent {
                    *at = now + pause(input, times.spread);
                }
                // It was away for others too, as far as we know, and their inputs wait like ours.
                inputs_until = inputs_until.map(|due| times.due_again(due, now));
                (there, asked_there) = (Some(now), None);
                // There may be more coins to ask about, and there is as much time for them again.
                ring = None;
            }
            Some(PoolIncoming::Direct {
                sender, plaintext, ..
            }) if sender == pool_key => {
                actions.extend(peer.on_message(&plaintext)?);
                // One output too many that comes so soon after the last one may have come before it for others. As a
                // rule no vortex-ng peer's input is out by then, so all of them see it in time.
                let soon = |input: &Unsent| input.made.elapsed() < LEAST_SPREADS * times.spread;
                one_more |= peer.has_surplus() && unsent.as_ref().is_some_and(soon);
            }
            Some(PoolIncoming::Direct {
                sender, plaintext, ..
            }) if open && hosting.is_some() => {
                let request = admit_join(&plaintext, &sender, &pool_key, &[]);
                if let Some(PoolMessage::JoinPool { autct_proof, .. }) = request {
                    // Without room for it, it is as if it had not arrived: anybody can send any number.
                    let _ = ask_to_join.try_send((sender, autct_proof));
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use futures::StreamExt;
    use nostr_sdk::prelude::{
        Client, Event, EventBuilder, EventId, FinalizeEvent, Kind, LocalRelay, LocalRelayBuilder,
        MachineReadablePrefix, PublicKey, RateLimit, Tag, Timestamp, WritePolicy,
        WritePolicyResult,
    };
    use tokio::net::{TcpListener, TcpStream};
    use vortex_ng_chain::Utxo;
    use vortex_ng_core::bitcoin::absolute::LockTime;
    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_core::bitcoin::secp256k1::Secp256k1;
    use vortex_ng_core::bitcoin::transaction::Version;
    use vortex_ng_core::bitcoin::{
        Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
        TxIn, TxOut, Txid, Witness,
    };

    use vortex_ng_nostr::nostr::nips::nip04;
    use vortex_ng_nostr::pool::KIND_POOL;
    use vortex_ng_nostr::testing::{local_relay, mock_relay};

    use super::*;

    #[derive(Clone, Default)]
    struct Coins(Arc<HashMap<OutPoint, Utxo>>);

    impl ChainLookup for Coins {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
            Ok(self.0.get(outpoint).cloned())
        }
        fn tip_height(&self) -> Result<u32, String> {
            Ok(300)
        }
        fn block_time(&self, height: u32) -> Result<u32, String> {
            Ok(1_700_000_000 + height * 600)
        }
    }

    fn key(byte: u8) -> SecretKey {
        SecretKey::from_slice(&[byte; 32]).unwrap()
    }

    fn address(k: &SecretKey) -> Address {
        Address::p2wpkh(
            &CompressedPublicKey(k.public_key(&Secp256k1::new())),
            Network::Regtest,
        )
    }

    fn coin(i: u8) -> (OutPoint, TxOut) {
        let txout = TxOut {
            value: Amount::from_sat(101_000 + u64::from(i)),
            script_pubkey: address(&key(i)).script_pubkey(),
        };
        (
            OutPoint {
                txid: Txid::from_byte_array([i; 32]),
                vout: u32::from(i),
            },
            txout,
        )
    }

    fn chain() -> Coins {
        let utxos = (1..=3u8)
            .map(|i| {
                let (outpoint, txout) = coin(i);
                let utxo = Utxo {
                    value: txout.value,
                    script_pubkey: txout.script_pubkey,
                    confirmations: 6,
                    coinbase: false,
                };
                (outpoint, utxo)
            })
            .collect();
        Coins(Arc::new(utxos))
    }

    fn peer(i: u8, pool: &Pool) -> Peer {
        peer_with(i, pool, coin(i))
    }

    fn peer_with(i: u8, pool: &Pool, (outpoint, txout): (OutPoint, TxOut)) -> Peer {
        Peer::new(
            pool.clone(),
            Network::Regtest,
            address(&key(100 + i)),
            outpoint,
            txout,
            key(i),
        )
        .unwrap()
    }

    /// Longer than anything here takes, also on a machine with much else to do.
    const WAIT: Duration = Duration::from_secs(60);
    /// The time for the inputs in a round that goes on to the recovery round. They all come long before it is over.
    const INPUT_WAIT: Duration = Duration::from_secs(8);

    fn times(input_wait: Duration) -> RoundTimes {
        let until = Instant::now() + WAIT;
        RoundTimes {
            input_wait,
            closes: until,
            spread: Duration::ZERO,
            until,
            ends: u64::MAX,
        }
    }

    /// The round of `peer`, which is `peer(i)`: the recovery round pays it at another address.
    async fn run_peer(
        (i, peer): (u8, &mut Peer),
        client: &mut PoolClient,
        hosting: Option<Hosting<'_>>,
        chain: &impl ChainLookup,
        times: RoundTimes,
    ) -> Result<Transaction, NodeError> {
        let fresh = || Ok(address(&key(180 + i)));
        let round = run_pool(peer, client, hosting, chain, fresh, times).await;
        round.map(|finished| finished.tx)
    }

    /// Somebody who holds a pool's key, and whose part a test plays.
    struct Member {
        client: PoolClient,
        pool_key: String,
    }

    impl Member {
        async fn of(pool: &Pool, key: &SecretKey) -> Member {
            let client = pool_client(key, &pool.relay, &Outbound::Direct)
                .await
                .unwrap();
            client.subscribe_channel().await.unwrap();
            Member {
                client,
                pool_key: pool.public_key.clone(),
            }
        }

        async fn says(&self, message: &PoolMessage) {
            let text = message.to_plaintext();
            self.client.send(&self.pool_key, &text).await.unwrap();
        }

        /// The next message in the pool, its own ones among them.
        async fn hears(&mut self, wait: Duration) -> Option<PoolMessage> {
            match self.client.next(wait).await? {
                PoolIncoming::Direct { plaintext, .. } => PoolMessage::parse(&plaintext),
                other => panic!("not a message: {other:?}"),
            }
        }

        /// Everything up to the next input that somebody registers.
        async fn hears_an_input(&mut self) {
            loop {
                let heard = self.hears(WAIT).await;
                if let PoolMessage::Input { .. } = heard.expect("no input was registered") {
                    return;
                }
            }
        }

        /// Register the coin of `peer(3)` for other outputs than those of [`Member::fills`].
        async fn splits(&self, pool: &Pool) {
            let mut third = peer(3, pool);
            let mut said = texts(third.start().unwrap());
            said.extend([101, 150].map(|other| output(other).to_plaintext()));
            for text in said {
                for input in texts(third.on_message(&text).unwrap()) {
                    self.says(&PoolMessage::parse(&input).unwrap()).await;
                }
            }
        }

        /// Everything up to the first output that somebody registers again.
        async fn hears_of_a_ring(&mut self) {
            loop {
                let heard = self.hears(WAIT).await;
                if let PoolMessage::Reregister { .. } = heard.expect("no recovery round") {
                    return;
                }
            }
        }

        /// Nobody has registered an output again, and nobody does within `wait` of the last message.
        async fn hears_of_no_ring(&mut self, wait: Duration) {
            while let Some(incoming) = self.client.next(wait).await {
                if let PoolIncoming::Direct { plaintext, .. } = incoming {
                    let heard = PoolMessage::parse(&plaintext);
                    let again = matches!(heard, Some(PoolMessage::Reregister { .. }));
                    assert!(!again, "a recovery round");
                }
            }
        }

        /// Register the outputs of `peer(2)` and `peer(3)` in a pool of three, and wait for that of `peer(1)` unless
        /// it is `known`. Returns their inputs, which are not sent.
        async fn fills(&mut self, pool: &Pool, mut known: Option<PoolMessage>) -> [PoolMessage; 2] {
            let mut sessions = [peer(2, pool), peer(3, pool)];
            for session in &mut sessions {
                for text in texts(session.start().unwrap()) {
                    self.says(&PoolMessage::parse(&text).unwrap()).await;
                }
            }
            let mut inputs = [None, None];
            while inputs.iter().any(Option::is_none) {
                let heard = match known.take() {
                    Some(known) => known,
                    None => self.hears(WAIT).await.unwrap(),
                };
                let heard = heard.to_plaintext();
                for (session, input) in sessions.iter_mut().zip(&mut inputs) {
                    for text in texts(session.on_message(&heard).unwrap()) {
                        *input = PoolMessage::parse(&text);
                    }
                }
            }
            inputs.map(Option::unwrap)
        }
    }

    /// What is to be sent.
    fn texts(actions: Vec<Action>) -> Vec<String> {
        let sent = |action| match action {
            Action::Send(message) => Some(message.to_plaintext()),
            Action::Check(_) | Action::Broadcast(_) => None,
        };
        actions.into_iter().filter_map(sent).collect()
    }

    /// Whether `peer` was told that our node does not have one of the coins.
    fn lacks_a_coin(peer: &Peer) -> bool {
        let told = "1 registration(s) did not count: our node has no such confirmed coin";
        peer.shortfalls().iter().any(|short| short == told)
    }

    /// The registration of an output that nobody here is paid at.
    fn output(byte: u8) -> PoolMessage {
        PoolMessage::Output {
            address: address(&key(byte)).to_string(),
        }
    }

    /// The coins `tx` spends, in order.
    fn spent(tx: &Transaction) -> Vec<OutPoint> {
        let mut spent: Vec<OutPoint> = tx.input.iter().map(|i| i.previous_output).collect();
        spent.sort();
        spent
    }

    /// A joiner's whole path: find the pool on the relay, get its credentials, run the round.
    async fn join_and_run(
        i: u8,
        url: String,
        input_wait: Duration,
    ) -> Result<Transaction, NodeError> {
        let since = unix_now() - 60;
        let pools = list_pools(
            &url,
            &Outbound::Direct,
            since,
            Duration::from_secs(2),
            false,
            &Sought::All,
        )
        .await?;
        let pool = pools.first().expect("the pool is listed").clone();
        let pool_key = join_pool(&pool, &Outbound::Direct, WAIT, None).await?;
        let mut client = pool_client(&pool_key, &pool.relay, &Outbound::Direct).await?;
        let mut peer = peer(i, &pool);
        let peer = (i, &mut peer);
        run_peer(peer, &mut client, None, &chain(), times(input_wait)).await
    }

    async fn host(
        pool: Pool,
        pool_key: SecretKey,
        input_wait: Duration,
    ) -> Result<Transaction, NodeError> {
        host_on(chain(), pool, pool_key, input_wait).await
    }

    /// Create `pool` and take part in it as `peer(1)`, with a node that shows `chain`.
    async fn host_on(
        chain: impl ChainLookup,
        pool: Pool,
        pool_key: SecretKey,
        input_wait: Duration,
    ) -> Result<Transaction, NodeError> {
        host_for(chain, pool, pool_key, times(input_wait)).await
    }

    async fn host_for(
        chain: impl ChainLookup,
        pool: Pool,
        pool_key: SecretKey,
        times: RoundTimes,
    ) -> Result<Transaction, NodeError> {
        let mut client = pool_client(&pool_key, &pool.relay, &Outbound::Direct).await?;
        client.announce(&pool.announcement()).await?;
        let mut peer = peer(1, &pool);
        let hosting = Some(Hosting {
            pool: &pool,
            key: &pool_key,
            autct: None,
        });
        run_peer((1, &mut peer), &mut client, hosting, &chain, times).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pool_for_too_many_peers_or_for_too_long_is_not_listed() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let since = unix_now() - 60;
        let day = i64::from(LONGEST_OPEN);
        for (byte, id, peers, open) in [
            (207, "most", MAX_PEERS, day),
            (208, "more", MAX_PEERS + 1, day),
            (209, "too long", MAX_PEERS, day + CLOCKS_APART + 60),
            (210, "for ever", MAX_PEERS, i64::MAX / 2),
        ] {
            let pool = Pool::create(&key(byte), id, 0.001, peers, now() + open, &url, 2.5).unwrap();
            let client = pool_client(&key(byte), &url, &Outbound::Direct)
                .await
                .unwrap();
            client.announce(&pool.announcement()).await.unwrap();
        }
        let listed = list_pools(
            &url,
            &Outbound::Direct,
            since,
            Duration::from_secs(2),
            false,
            &Sought::All,
        )
        .await
        .unwrap();
        let ids: Vec<&str> = listed.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["most"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pool_that_is_named_is_found_behind_any_number_of_others() {
        let secret = |n: usize| {
            let mut secret = [1; 32];
            secret[..2].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
            SecretKey::from_slice(&secret).unwrap()
        };
        // How many announcements the relay returns at once, how many newer ones there are than ours, and whether ours
        // is found by its id too.
        for (returned, others, by_id) in [(5_000, MAX_POOLS, true), (10, 10, false)] {
            let builder = || {
                let limit = RateLimit {
                    max_reqs: 100,
                    notes_per_minute: 5_000,
                };
                let relay = LocalRelayBuilder::default().default_filter_limit(returned);
                let relay = relay.max_filter_limit(returned).max_query_results(returned);
                relay.rate_limit(limit).messages_per_minute(5_000)
            };
            let relay = local_relay(builder).await;
            let url = relay.url().await.to_string();
            let publisher = Client::builder().build();
            publisher.add_relay(&url).await.unwrap();
            publisher.connect().and_wait(CONNECT_TIMEOUT).await;
            let at = unix_now();
            for n in 0..=others {
                let (id, at) = if n == 0 {
                    ("ours", at - 60)
                } else {
                    ("another", at)
                };
                let pool = Pool::create(&secret(n), id, 0.001, 3, now() + 3600, &url, 2.5).unwrap();
                let event = EventBuilder::new(Kind::Custom(KIND_POOL), pool.announcement())
                    .custom_created_at(Timestamp::from_secs(at));
                let keys = keys_from_secret(&secret(n).secret_bytes()).unwrap();
                let event = event.finalize(&keys).unwrap();
                publisher.send_event(&event).await.unwrap();
            }
            // How many are listed, and whether ours is among them.
            let listed = async |sought: Sought| {
                let (since, wait) = (at - 3600, Duration::from_secs(3));
                let listed = list_pools(&url, &Outbound::Direct, since, wait, false, &sought)
                    .await
                    .unwrap();
                (listed.len(), listed.iter().any(|pool| pool.id == "ours"))
            };
            assert_eq!(listed(Sought::All).await, (others, false));
            let found = listed(Sought::named("ours")).await;
            assert_eq!(found, (usize::from(by_id), by_id));
            let key = keys_from_secret(&secret(0).secret_bytes()).unwrap();
            let key = key.public_key().to_hex();
            for key in [key.to_uppercase(), key] {
                assert_eq!(listed(Sought::named(&key)).await, (1, true));
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pool_on_another_relay_of_our_own_network_is_not_listed() {
        let relay = vortex_ng_nostr::testing::mock_relay().await;
        let url = relay.url().await.to_string();
        let since = unix_now() - 60;
        let pools = [
            (210, "here", url.as_str()),
            (211, "there", "ws://192.168.1.10:7777"),
            (212, "elsewhere", "wss://relay.example"),
        ];
        for (byte, id, on) in pools {
            let pool = Pool::create(&key(byte), id, 0.001, 3, now() + 3600, on, 2.5).unwrap();
            let client = pool_client(&key(byte), &url, &Outbound::Direct)
                .await
                .unwrap();
            client.announce(&pool.announcement()).await.unwrap();
        }
        let listed = list_pools(
            &url,
            &Outbound::Direct,
            since,
            Duration::from_secs(2),
            false,
            &Sought::All,
        )
        .await
        .unwrap();
        let mut ids: Vec<&str> = listed.iter().map(|p| p.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["elsewhere", "here"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pool_is_created_joined_and_completed_over_a_relay() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(200);
        let pool = Pool::create(&pool_key, "pool1", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let creator = tokio::spawn(host(pool, pool_key, WAIT));
        let joiners: Vec<_> = (2..=3u8)
            .map(|i| tokio::spawn(join_and_run(i, url.clone(), WAIT)))
            .collect();
        let tx = creator.await.unwrap().unwrap();
        for joiner in joiners {
            assert_eq!(
                joiner.await.unwrap().unwrap(),
                tx,
                "every peer builds the same transaction"
            );
        }
        assert_eq!((tx.input.len(), tx.output.len()), (3, 3));
        assert!(tx.output.iter().all(|o| o.value.to_sat() == 99_750));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_that_withholds_its_input_is_recovered_from() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(201);
        let pool = Pool::create(&pool_key, "pool2", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let creator = tokio::spawn(host(pool.clone(), pool_key, INPUT_WAIT));
        let joiner = tokio::spawn(join_and_run(2, url.clone(), INPUT_WAIT));
        // The third peer joins, registers an output, and goes silent.
        let ghost_key = join_pool(&pool, &Outbound::Direct, WAIT, None)
            .await
            .unwrap();
        let ghost = Member::of(&pool, &ghost_key).await;
        ghost.says(&output(150)).await;

        let tx = creator.await.unwrap().unwrap();
        assert_eq!(joiner.await.unwrap().unwrap(), tx);
        assert_eq!(
            (tx.input.len(), tx.output.len()),
            (2, 2),
            "the silent peer's output is gone"
        );
        // 100 * 2 + 68 * 2 + 100 = 436 vbytes at 2.5 sat/vB: 1090 // 2 = 545 per output.
        assert!(tx.output.iter().all(|o| o.value.to_sat() == 100_000 - 545));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_transaction_spending_a_missing_coin_is_not_returned() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(202);
        let pool = Pool::create(&pool_key, "pool3", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
        let mut times = times(INPUT_WAIT);
        times.until = Instant::now() + 3 * WAIT / 4;
        let creator = tokio::spawn(host_for(without_the_joiners(), pool, pool_key, times));
        let joiner = tokio::spawn(join_and_run(2, url, WAIT));
        // Without that coin the creator is alone, and there is no recovery round for one. It says so when its time is
        // over: until then somebody else could have come with another coin.
        let why = "recovery round: fewer than two usable inputs were registered (1 of 2 inputs count; \
                   1 registration(s) did not count: our node has no such confirmed coin)";
        assert_eq!(creator.await.unwrap(), Err(NodeError::Pool(why.into())));
        assert!(joiner.await.unwrap().is_ok());
    }

    /// A node that does not answer.
    struct Down;

    impl ChainLookup for Down {
        fn utxo(&self, _: &OutPoint) -> Result<Option<Utxo>, String> {
            Err("down".into())
        }
        fn tip_height(&self) -> Result<u32, String> {
            Err("down".into())
        }
        fn block_time(&self, _: u32) -> Result<u32, String> {
            Err("down".into())
        }
    }

    /// A node that answers about our own coin, `coin(1)`, and no other.
    struct OnlyOurs;

    impl ChainLookup for OnlyOurs {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
            if *outpoint == coin(1).0 {
                return chain().utxo(outpoint);
            }
            Down.utxo(outpoint)
        }
        fn tip_height(&self) -> Result<u32, String> {
            Down.tip_height()
        }
        fn block_time(&self, height: u32) -> Result<u32, String> {
            Down.block_time(height)
        }
    }

    /// A node that answers as `before` up to the question about a coin that `last` picks, and as `after` from then on.
    struct Changes<A, B> {
        last: Box<dyn Fn(&OutPoint) -> bool + Send + Sync>,
        changed: AtomicBool,
        before: A,
        after: B,
    }

    impl<A, B> Changes<A, B> {
        fn at(
            last: impl Fn(&OutPoint) -> bool + Send + Sync + 'static,
            before: A,
            after: B,
        ) -> Changes<A, B> {
            Changes {
                last: Box::new(last),
                changed: AtomicBool::new(false),
                before,
                after,
            }
        }

        /// After this many questions, one at the least.
        fn after(questions: usize, before: A, after: B) -> Changes<A, B> {
            let left = AtomicUsize::new(questions);
            Changes::at(
                move |_| left.fetch_sub(1, Ordering::SeqCst) == 1,
                before,
                after,
            )
        }
    }

    impl<A: ChainLookup, B: ChainLookup> ChainLookup for Changes<A, B> {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
            if self.changed.load(Ordering::SeqCst) {
                return self.after.utxo(outpoint);
            }
            let changes = (self.last)(outpoint);
            self.changed.store(changes, Ordering::SeqCst);
            self.before.utxo(outpoint)
        }
        fn tip_height(&self) -> Result<u32, String> {
            self.after.tip_height()
        }
        fn block_time(&self, height: u32) -> Result<u32, String> {
            self.after.block_time(height)
        }
    }

    /// Whether this is none of the peers' coins, but an output of the round's transaction.
    fn is_an_output(outpoint: &OutPoint) -> bool {
        (1..=3u8).all(|i| coin(i).0 != *outpoint)
    }

    /// Some finished transaction, another one for each `n`.
    fn some_finished(n: u32) -> Finished {
        let mut txid = [0; 32];
        txid[..4].copy_from_slice(&n.to_le_bytes());
        Finished {
            tx: Transaction {
                version: Version::TWO,
                lock_time: LockTime::from_consensus(n),
                input: Vec::new(),
                output: vec![coin(4).1],
            },
            ours: OutPoint::new(Txid::from_byte_array(txid), 0),
            coins: Vec::new(),
        }
    }

    #[test]
    fn only_so_many_transactions_are_set_aside() {
        let mut unsettled = Unsettled::new();
        let most = u32::try_from(MOST_SET_ASIDE).unwrap();
        for n in 0..=most {
            unsettled.put_aside(some_finished(n));
        }
        assert_eq!(unsettled.set_aside.len(), MOST_SET_ASIDE);
        assert_eq!(unsettled.set_aside.front(), Some(&some_finished(1)));
        assert_eq!(unsettled.set_aside.back(), Some(&some_finished(most)));
    }

    #[test]
    fn our_own_coin_tells_whether_a_transaction_was_broadcast() {
        let transactions: Vec<Finished> = (1..=3).map(some_finished).collect();
        let ours = coin(1).0;
        // A node that does not answer is not asked about each of them, nor is one that still has our coin.
        let node = Changes::after(1, Down, Changes::after(1, chain(), AlreadyBroadcast));
        let look = || our_coin(&node, &ours, &transactions);
        assert_eq!(look(), Err("down".into()));
        assert_eq!(look(), Ok(OurCoin::There));
        assert_eq!(look(), Ok(OurCoin::SpentBy(transactions[0].clone())));
        // It is gone, and none of them is there.
        let gone = our_coin(&Coins::default(), &ours, &transactions);
        assert_eq!(gone, Ok(OurCoin::Spent));
        let knows_none = our_coin(&AlreadyBroadcast, &ours, &[]);
        assert_eq!(knows_none, Ok(OurCoin::Spent));
        // What the second one pays us is spent already. What it pays another peer is there.
        let mut two = some_finished(2);
        two.tx.output.push(coin(5).1);
        let mut theirs = two.ours;
        theirs.vout = 1;
        let left = chain().0[&coin(1).0].clone();
        let node = Coins(Arc::new(HashMap::from([(theirs, left)])));
        let known = [transactions[0].clone(), two.clone()];
        assert_eq!(
            our_coin(&node, &ours, &known),
            Ok(OurCoin::SpentBy(two.clone()))
        );
        two.coins = vec![coin(1)];
        assert_eq!(coins_in_the_way(&node, &two), Ok(Vec::new()));
    }

    #[test]
    fn the_recovery_round_is_due_when_the_pool_closes_at_the_latest() {
        let full = Instant::now();
        let after = |seconds: u64| full + Duration::from_secs(seconds);
        for (input_wait, closes, due) in [
            (1_800, 3_600, 1_800),
            (1_800, 600, 600),
            // One that is about to close still has two minutes for the inputs.
            (1_800, 10, 120),
            (60, 10, 60),
        ] {
            let mut times = times(Duration::from_secs(input_wait));
            times.closes = after(closes);
            assert_eq!(times.inputs_until(full), after(due));
        }
    }

    #[test]
    fn an_outage_leaves_the_recovery_round_the_time_that_it_takes() {
        let start = Instant::now();
        let after = |seconds: u64| start + Duration::from_secs(seconds);
        let mut times = times(Duration::from_secs(1_800));
        times.until = after(1_000);
        for (back, due) in [(100, 400), (300, 420), (870, 880), (950, 880)] {
            assert_eq!(times.due_again(after(400), after(back)), after(due));
        }
        // It is due by then already.
        assert_eq!(times.due_again(after(900), after(950)), after(900));
    }

    #[test]
    fn a_machine_that_slept_is_not_late_for_the_recovery_round() {
        let start = Instant::now();
        let after = |seconds: u64| start + Duration::from_secs(seconds);
        let mut times = times(Duration::from_secs(1_800));
        (times.closes, times.until, times.ends) = (after(3_000), after(3_600), 1_003_600);
        let (mut due, mut there) = (Some(after(2_000)), Some(after(1_000)));
        // Both clocks go alike, but for a part of a second. Then it sleeps for 500 seconds.
        times.catch_up(after(100), 1_000_101, &mut due, &mut there);
        assert_eq!((times.until, due), (after(3_600), Some(after(2_000))));
        times.catch_up(after(200), 1_000_700, &mut due, &mut there);
        assert_eq!((times.closes, times.until), (after(2_500), after(3_100)));
        assert_eq!((due, there), (Some(after(1_500)), Some(after(500))));
        // That is counted once, and a clock that was put back is no sleep.
        for unix in [1_000_700, 1_000_000] {
            times.catch_up(after(200), unix, &mut due, &mut there);
            assert_eq!((times.until, due), (after(3_100), Some(after(1_500))));
        }
        // It sleeps past the time when the round was due: the others have two minutes for their inputs all the same.
        times.catch_up(after(300), 1_002_300, &mut due, &mut there);
        assert_eq!((times.until, due), (after(1_600), Some(after(420))));
    }

    /// Whether a relay takes what it was offered last, of all it was offered.
    type Takes = dyn Fn(&[EventId]) -> bool + Send + Sync;

    /// A relay in memory that takes the messages which a pool's key sends itself only as `takes` says. It remembers all
    /// it was offered.
    #[derive(Clone)]
    struct Picky {
        pool_key: String,
        offered: Arc<Mutex<Vec<EventId>>>,
        takes: Arc<Takes>,
    }

    impl std::fmt::Debug for Picky {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Picky").finish_non_exhaustive()
        }
    }

    impl Picky {
        async fn relay(
            pool_key: &SecretKey,
            takes: impl Fn(&[EventId]) -> bool + Send + Sync + 'static,
        ) -> (LocalRelay, Picky) {
            let policy = Picky {
                pool_key: vortex_ng_joinstr::pool::public_key_hex(pool_key),
                offered: Arc::default(),
                takes: Arc::new(takes),
            };
            let builder = || LocalRelayBuilder::default().write_policy(policy.clone());
            (local_relay(builder).await, policy)
        }

        /// Wait until it was offered its `nth` message (from 0) for the `times`th time.
        async fn offered(&self, nth: usize, times: usize) {
            let enough = async {
                loop {
                    let offered = self.offered.lock().unwrap().clone();
                    let known = offered.get(nth);
                    let again = offered.iter().filter(|id| Some(*id) == known);
                    if known.is_some() && again.count() >= times {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(WAIT, enough).await.unwrap();
        }
    }

    impl WritePolicy for Picky {
        fn admit_event<'a>(
            &'a self,
            event: &'a Event,
            _: &'a SocketAddr,
        ) -> Pin<Box<dyn Future<Output = WritePolicyResult> + Send + 'a>> {
            Box::pin(async move {
                // The pool's key also sends the credentials, to the joiners' keys.
                let to_the_pool = event
                    .tags
                    .public_keys()
                    .any(|to| to.to_hex() == self.pool_key);
                if !to_the_pool || event.pubkey.to_hex() != self.pool_key {
                    return WritePolicyResult::Accept;
                }
                let mut offered = self.offered.lock().unwrap();
                offered.push(event.id);
                if (self.takes)(&offered) {
                    WritePolicyResult::Accept
                } else {
                    WritePolicyResult::reject(MachineReadablePrefix::RateLimited, "later")
                }
            })
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_message_the_relay_does_not_take_at_once_does_not_end_the_round() {
        let pool_key = key(213);
        // Neither an output nor an input is taken the first time it is offered.
        let takes = |offered: &[EventId]| !matches!(offered.len(), 1 | 4);
        let (relay, _) = Picky::relay(&pool_key, takes).await;
        let url = relay.url().await.to_string();
        let pool = Pool::create(&pool_key, "p", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
        let creator = tokio::spawn(host(pool, pool_key, WAIT));
        let joiner = tokio::spawn(join_and_run(2, url, WAIT));
        let tx = joiner.await.unwrap().unwrap();
        assert_eq!(creator.await.unwrap(), Ok(tx));
    }

    /// A relay that takes everything but the fourth message. In a pool of three, where the others wait for it, that
    /// is our input. It takes that one once the last of these is set.
    async fn all_but_the_fourth(pool_key: &SecretKey) -> (LocalRelay, Picky, Arc<AtomicBool>) {
        let open = Arc::new(AtomicBool::new(false));
        let opened = Arc::clone(&open);
        let takes = move |offered: &[EventId]| {
            opened.load(Ordering::SeqCst) || offered.get(3) != offered.last()
        };
        let (relay, policy) = Picky::relay(pool_key, takes).await;
        (relay, policy, open)
    }

    /// A node that takes its time, and notes how often it was asked and how many messages a relay was offered during
    /// its last answer.
    struct Watches {
        relay: Picky,
        asked: Arc<AtomicUsize>,
        meanwhile: Arc<AtomicUsize>,
    }

    impl ChainLookup for Watches {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
            let offered = || self.relay.offered.lock().unwrap().len();
            self.asked.fetch_add(1, Ordering::SeqCst);
            // What was on its way arrives first.
            std::thread::sleep(Duration::from_millis(500));
            let before = offered();
            std::thread::sleep(Duration::from_secs(4));
            self.meanwhile.store(offered() - before, Ordering::SeqCst);
            chain().utxo(outpoint)
        }
        fn tip_height(&self) -> Result<u32, String> {
            chain().tip_height()
        }
        fn block_time(&self, height: u32) -> Result<u32, String> {
            chain().block_time(height)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn our_input_is_called_back_until_the_relay_has_taken_it() {
        let pool_key = key(247);
        let (relay, policy, open) = all_but_the_fourth(&pool_key).await;
        let url = relay.url().await.to_string();
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let (asked, meanwhile) = (Arc::<AtomicUsize>::default(), Arc::default());
        let node = Watches {
            relay: policy.clone(),
            asked: Arc::clone(&asked),
            meanwhile: Arc::clone(&meanwhile),
        };
        let round = take_part_with(node, &pool, pool_key, &url, times(WAIT));
        others.fills(&pool, None).await;
        policy.offered(3, 2).await;
        others.splits(&pool).await;
        let (Err(NodeError::Pool(why)), true) = round.await.unwrap() else {
            panic!("the round went on")
        };
        assert!(why.contains("other outputs than those we"), "{why}");
        assert!(why.contains("our input may be out"), "{why}");
        // It was offered every three seconds. The node is not asked before the round has ended for us, and by then that
        // is over.
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(meanwhile.load(Ordering::SeqCst), 0);
        open.store(true, Ordering::SeqCst);
        others.hears_an_input().await;
        assert_eq!(others.hears(Duration::from_secs(5)).await, None);
    }

    /// How the round of our peer in a pool of three ends that has twelve seconds in all. `taken` says whether the relay
    /// takes our input, and `signed` whether the others register theirs.
    async fn in_twelve_seconds(
        byte: u8,
        node: impl ChainLookup + Send + Sync + 'static,
        (taken, signed): (bool, bool),
    ) -> Ended {
        let pool_key = key(byte);
        let (relay, policy, open) = all_but_the_fourth(&pool_key).await;
        open.store(taken, Ordering::SeqCst);
        let url = relay.url().await.to_string();
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let mut times = times(WAIT);
        times.until = Instant::now() + Duration::from_secs(12);
        let round = take_part_with(node, &pool, pool_key, &url, times);
        let inputs = others.fills(&pool, None).await;
        policy.offered(3, 1).await;
        for input in inputs.iter().filter(|_| signed) {
            others.says(input).await;
        }
        round.await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_round_that_runs_out_of_time_says_whom_it_waited_for() {
        let (relay, node) = tokio::join!(
            in_twelve_seconds(253, chain(), (false, false)),
            in_twelve_seconds(254, Down, (true, true)),
        );
        let told = "the pool's relay has not said that it took our input (1 of 3 inputs count)"
            .to_string();
        assert_eq!(relay, (Err(NodeError::Pool(told)), true));
        let told = format!("{UNANSWERED} (3 of 3 inputs count)");
        assert_eq!(node, (Err(NodeError::Pool(told)), true));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_round_with_all_inputs_is_finished_though_the_relay_does_not_take_ours() {
        let round = in_twelve_seconds(252, chain(), (false, true)).await;
        assert_eq!(round.0.map(|tx| tx.input.len()), Ok(3));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_recovery_round_waits_for_our_own_input_to_be_out() {
        let pool_key = key(214);
        let (relay, policy, open) = all_but_the_fourth(&pool_key).await;
        let url = relay.url().await.to_string();
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let ours = pool.clone();
        let round = tokio::spawn(async move {
            let mut client = pool_client(&pool_key, &ours.relay, &Outbound::Direct).await?;
            let mut peer = peer(1, &ours);
            let times = times(Duration::from_secs(3));
            run_peer((1, &mut peer), &mut client, None, &chain(), times).await
        });
        let [second, third] = others.fills(&pool, None).await;
        policy.offered(3, 1).await;
        others.says(&second).await;
        // The time for the inputs is over: ours is offered every three seconds. With the second one there are enough
        // for a ring, and none is made: nobody else knows of ours.
        policy.offered(3, 3).await;
        assert!(!round.is_finished());
        others.says(&third).await;
        open.store(true, Ordering::SeqCst);
        let tx = round.await.unwrap().unwrap();
        assert_eq!(tx.input.len(), 3, "the first round");
        others.hears_of_no_ring(Duration::from_secs(1)).await;
    }

    #[test]
    fn a_pool_that_may_hide_messages_is_told_from_one_that_does_not() {
        let closes = unix_now() + 3600;
        let known = |count| OwnMessages {
            count,
            ..OwnMessages::default()
        };
        let mut lost = known(0);
        lost.lost = true;
        let mut deleted = known(0);
        deleted.deleted = true;
        let expires = |at| OwnMessages {
            expires: Some(at),
            ..known(1)
        };
        for (peers, own, why) in [
            (2, known(0), None),
            (2, known(20), None),
            (2, known(21), Some("more messages in the pool than its")),
            (MAX_PEERS, known(400), None),
            (MAX_PEERS, known(401), Some("than its peers have to send")),
            (MAX_PEERS, lost, Some("than can be kept")),
            (MAX_PEERS, deleted, Some("were deleted")),
            (2, expires(closes), None),
            (2, expires(closes - 1), Some("expire before it closes")),
        ] {
            let closes = i64::try_from(closes).unwrap();
            let pool = Pool::create(&key(213), "p", 0.001, peers, closes, "ws://relay", 2.5);
            let told = hidden(&pool.unwrap(), own);
            assert_eq!(told.is_some(), why.is_some(), "{own:?} of {peers}");
            let [told, why] = [told, why].map(Option::unwrap_or_default);
            assert!(told.contains(why), "{told}");
        }
    }

    /// Have the relay at `url` delete a message of the pool, as whoever holds its key can.
    async fn have_one_deleted(url: &str, pool_key: &SecretKey) {
        let what = Tag::event(EventId::from_byte_array([1; 32]));
        let deletion = EventBuilder::new(Kind::EventDeletion, "").tag(what);
        post(url, pool_key, deletion).await;
    }

    /// Post `event` on the relay at `url` with the pool's key.
    async fn post(url: &str, pool_key: &SecretKey, event: EventBuilder) {
        let publisher = Client::builder().build();
        publisher.add_relay(url).await.unwrap();
        publisher.connect().and_wait(CONNECT_TIMEOUT).await;
        let keys = keys_from_secret(&pool_key.secret_bytes()).unwrap();
        let event = event.finalize(&keys).unwrap();
        publisher.send_event(&event).await.unwrap();
    }

    /// What a [`Line`] lets through.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Lets {
        /// Everything.
        All,
        /// Nothing: whoever is on it is cut off, and whoever calls waits.
        Nothing,
        /// Not that the relay has sent what it had, nor what comes after that.
        NoEnd,
        /// Nothing that the relay says, and nobody is cut off: it looks as if there was nothing.
        NoWord,
        /// Not that the relay has taken a message.
        NoOk,
    }

    /// Another way to a relay.
    struct Line {
        url: String,
        lets: watch::Sender<Lets>,
        /// How many events it has let through to whoever is on it.
        events: watch::Receiver<usize>,
        /// How often it did not let through that the relay has sent what it had.
        no_end: watch::Receiver<usize>,
    }

    impl Line {
        async fn to(url: &str) -> Line {
            let relay = url.trim_start_matches("ws://").trim_end_matches('/');
            let relay: SocketAddr = relay.parse().unwrap();
            let line = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("ws://{}", line.local_addr().unwrap());
            let (lets, now) = watch::channel(Lets::All);
            let (count, no_end) = watch::channel(0);
            let (brought, events) = watch::channel(0);
            tokio::spawn(async move {
                while let Ok((near, _)) = line.accept().await {
                    let (mut now, mut cut) = (now.clone(), now.clone());
                    let (count, brought) = (count.clone(), brought.clone());
                    tokio::spawn(async move {
                        if now.wait_for(|lets| *lets != Lets::Nothing).await.is_err() {
                            return;
                        }
                        let far = TcpStream::connect(relay).await.unwrap();
                        let (far, _) = tokio_tungstenite::client_async("ws://relay", far)
                            .await
                            .unwrap();
                        let Ok(near) = tokio_tungstenite::accept_async(near).await else {
                            return;
                        };
                        let (to_us, from_us) = near.split();
                        let (to_relay, from_relay) = far.split();
                        let from_relay = from_relay.then(|said| {
                            let mut now = now.clone();
                            let (count, brought) = (count.clone(), brought.clone());
                            async move {
                                let text = said.as_ref().ok().and_then(|said| said.to_text().ok());
                                let is =
                                    |what: &str| text.is_some_and(|text| text.starts_with(what));
                                if is(r#"["EOSE""#) && *now.borrow() == Lets::NoEnd {
                                    count.send_modify(|count| *count += 1);
                                    let _ = now.wait_for(|lets| *lets != Lets::NoEnd).await;
                                }
                                if is(r#"["OK""#) {
                                    let _ = now.wait_for(|lets| *lets != Lets::NoOk).await;
                                }
                                let _ = now.wait_for(|lets| *lets != Lets::NoWord).await;
                                if is(r#"["EVENT""#) {
                                    brought.send_modify(|count| *count += 1);
                                }
                                said
                            }
                        });
                        tokio::select! {
                            _ = from_us.forward(to_relay) => {}
                            _ = from_relay.forward(to_us) => {}
                            _ = cut.wait_for(|lets| *lets == Lets::Nothing) => {}
                        }
                    });
                }
            });
            Line {
                url,
                lets,
                events,
                no_end,
            }
        }

        fn lets(&self, what: Lets) {
            self.lets.send(what).unwrap();
        }

        /// Whoever is on it was sent `events` of them, and has had a moment to take them in.
        async fn has_brought(&mut self, events: usize) {
            let sent = self.events.wait_for(|count| *count >= events);
            let sent = tokio::time::timeout(WAIT, sent).await;
            sent.expect("they did not come").unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        /// Whoever is on it was sent all that the relay has, and is not told so.
        async fn held_back_an_end(&mut self) {
            let sent = tokio::time::timeout(WAIT, self.no_end.wait_for(|count| *count > 0)).await;
            sent.expect("nobody came back").unwrap();
        }
    }

    /// How a round ended, and whether its peer's input may be out.
    type Ended = (Result<Transaction, NodeError>, bool);

    /// Run `peer(1)` in `pool`, over the way to its relay that `by` is.
    fn take_part(
        pool: &Pool,
        pool_key: SecretKey,
        by: &str,
        times: RoundTimes,
    ) -> tokio::task::JoinHandle<Ended> {
        take_part_with(chain(), pool, pool_key, by, times)
    }

    /// [`take_part`] with another node.
    fn take_part_with(
        chain: impl ChainLookup + Send + Sync + 'static,
        pool: &Pool,
        pool_key: SecretKey,
        by: &str,
        times: RoundTimes,
    ) -> tokio::task::JoinHandle<Ended> {
        let (pool, by) = (pool.clone(), by.to_string());
        tokio::spawn(async move {
            let mut client = pool_client(&pool_key, &by, &Outbound::Direct)
                .await
                .unwrap();
            let mut peer = peer(1, &pool);
            let round = run_peer((1, &mut peer), &mut client, None, &chain, times).await;
            (round, peer.has_registered())
        })
    }

    /// Our peer in a pool of three, over a [`Line`] to its relay, once its input and that of `peer(2)` are out. It waits
    /// for the last one, which is that of `peer(3)` and is not sent, for `time`. Returns the round, the others, that
    /// input, the line and the relay.
    async fn signed(
        byte: u8,
        time: Duration,
    ) -> (
        tokio::task::JoinHandle<Ended>,
        Member,
        PoolMessage,
        Line,
        LocalRelay,
    ) {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let line = Line::to(&url).await;
        let pool_key = key(byte);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let round = take_part(&pool, pool_key, &line.url, times(time));
        let [second, third] = others.fills(&pool, None).await;
        others.hears_an_input().await;
        others.says(&second).await;
        others.hears_an_input().await;
        (round, others, third, line, relay)
    }

    /// `round` ended with the transaction of the first round, which has all three inputs.
    async fn with_all_inputs(round: tokio::task::JoinHandle<Ended>) {
        let (Ok(tx), true) = round.await.unwrap() else {
            panic!("the round was not finished")
        };
        assert_eq!(tx.input.len(), 3, "the first round");
    }

    /// Why `round` ended. Its peer's input is not out.
    async fn without_an_input(round: tokio::task::JoinHandle<Ended>) -> String {
        let (Err(NodeError::Pool(why)), false) = round.await.unwrap() else {
            panic!("the round went on")
        };
        why
    }

    /// What the others do in [`after_a_gap`] once their outputs are registered.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Then {
        /// One more is registered than there are places.
        OneMore,
        /// They register their inputs.
        Sign,
        /// One of them has a message deleted.
        Delete,
    }

    /// Our peer in a pool of three has registered its output when it loses the relay. Until it is back, the others
    /// register theirs, and `then` do that. When this returns, our peer was sent all that the relay has, and is not told
    /// so. With a deletion this returns before that, because our peer's round ends once it reads of it. The round has
    /// `time` in all.
    async fn after_a_gap(
        byte: u8,
        then: &[Then],
        time: Duration,
    ) -> (tokio::task::JoinHandle<Ended>, Member, Line, LocalRelay) {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let mut line = Line::to(&url).await;
        let pool_key = key(byte);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let mut times = times(WAIT);
        times.until = Instant::now() + time;
        let round = take_part(&pool, pool_key, &line.url, times);
        let first = others.hears(WAIT).await;
        assert!(matches!(first, Some(PoolMessage::Output { .. })));
        // It has a connection of its own, and learns there that its output has its place.
        line.has_brought(1).await;
        line.lets(Lets::Nothing);
        for input in others.fills(&pool, first).await {
            if then.contains(&Then::Sign) {
                others.says(&input).await;
                others.hears_an_input().await;
            }
        }
        if then.contains(&Then::OneMore) {
            others.says(&output(150)).await;
            assert_eq!(others.hears(WAIT).await, Some(output(150)));
        }
        if then.contains(&Then::Delete) {
            have_one_deleted(&url, &pool_key).await;
        }
        line.lets(Lets::NoEnd);
        if !then.contains(&Then::Delete) {
            line.held_back_an_end().await;
        }
        (round, others, line, relay)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn our_input_stays_back_until_it_is_known_whether_a_gap_has_hidden_somebody() {
        let undisturbed = async {
            let (round, mut others, line, _relay) = after_a_gap(225, &[], WAIT).await;
            // All outputs are there, and our input has no pause.
            assert_eq!(others.hears(Duration::from_secs(2)).await, None);
            line.lets(Lets::All);
            others.hears_an_input().await;
            round.abort();
        };
        let disturbed = async |byte, then, told| {
            let (round, mut others, line, _relay) = after_a_gap(byte, &[then], WAIT).await;
            line.lets(Lets::All);
            let why = without_an_input(round).await;
            assert!(why.contains(told), "{why}");
            assert!(why.contains("our input was not sent"), "{why}");
            assert_eq!(others.hears(Duration::from_secs(1)).await, None);
        };
        tokio::join!(
            undisturbed,
            disturbed(226, Then::Delete, "deleted"),
            // It has come now with those that were first, in whatever order.
            disturbed(234, Then::OneMore, "more outputs were registered"),
        );
    }

    /// A node that nobody has a reason to ask before our input is out: its answer may take minutes, and what comes
    /// meanwhile is not read.
    struct Unasked;

    impl ChainLookup for Unasked {
        fn utxo(&self, _: &OutPoint) -> Result<Option<Utxo>, String> {
            panic!("our node was asked about a coin")
        }
        fn tip_height(&self) -> Result<u32, String> {
            panic!("our node was asked for its height")
        }
        fn block_time(&self, _: u32) -> Result<u32, String> {
            panic!("our node was asked for a time")
        }
    }

    /// Run `peer(1)` in a pool of three for which all outputs are registered, and whose input waits for its time, which
    /// does not come.
    async fn about_to_sign(byte: u8) -> (tokio::task::JoinHandle<Ended>, Member, Pool, LocalRelay) {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(byte);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let mut times = times(WAIT);
        // It is twice as much at the least: years.
        times.spread = Duration::from_secs(36_000_000);
        let round = take_part_with(Unasked, &pool, pool_key, &url, times);
        others.fills(&pool, None).await;
        (round, others, pool, relay)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn our_input_stays_back_once_the_others_may_count_other_outputs() {
        let split = async {
            let (round, others, pool, _relay) = about_to_sign(235).await;
            others.splits(&pool).await;
            (without_an_input(round).await, "other outputs than those we")
        };
        let deleted = async {
            let (round, _others, pool, _relay) = about_to_sign(236).await;
            have_one_deleted(&pool.relay, &key(236)).await;
            (without_an_input(round).await, "were deleted")
        };
        let expiring = async {
            let (round, _others, pool, _relay) = about_to_sign(237).await;
            let us = PublicKey::from_hex(&pool.public_key).unwrap();
            let soon = Timestamp::from_secs(unix_now() + 600);
            let event = EventBuilder::new(Kind::EncryptedDirectMessage, "")
                .tag(Tag::public_key(us))
                .tag(Tag::expiration(soon));
            post(&pool.relay, &key(237), event).await;
            (without_an_input(round).await, "expire before it closes")
        };
        let crowded = async {
            let (round, others, _pool, _relay) = about_to_sign(238).await;
            // One that counts, again and again. With the outputs there may be 30.
            for _ in 0..28 {
                others.says(&output(102)).await;
            }
            (without_an_input(round).await, "more messages in the pool")
        };
        let soon = async {
            let (round, others, _pool, _relay) = about_to_sign(244).await;
            others.says(&output(150)).await;
            (
                without_an_input(round).await,
                "more outputs were registered",
            )
        };
        let while_away = async {
            let spread = Duration::from_secs(2);
            let (round, others, line, _relay) = waiting(243, spread).await;
            line.lets(Lets::Nothing);
            others.says(&output(150)).await;
            // It is no longer soon after the last one when our peer hears of it.
            tokio::time::sleep(LEAST_SPREADS * spread).await;
            line.lets(Lets::All);
            (
                without_an_input(round).await,
                "more outputs were registered",
            )
        };
        let (a, b, c, d, e, f) = tokio::join!(split, deleted, expiring, crowded, soon, while_away);
        for (why, told) in [&a, &b, &c, &d, &e, &f] {
            assert!(why.contains(told), "{why}");
            assert!(why.contains("our input was not sent"), "{why}");
        }
        // A deletion, or that a message expires, is known before the outputs are read that came first.
        for (why, _) in [a, d, e, f] {
            assert!(why.contains("(3 of 3 outputs were registered"), "{why}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_is_noticed_while_nobody_says_anything() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(246);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let round = take_part_with(Unasked, &pool, pool_key, &url, times(WAIT));
        let first = others.hears(WAIT).await;
        assert!(matches!(first, Some(PoolMessage::Output { .. })));
        have_one_deleted(&url, &pool_key).await;
        // The other two outputs are missing.
        let why = tokio::time::timeout(WAIT / 2, without_an_input(round)).await;
        let why = why.expect("it still waits for them");
        assert!(why.contains("were deleted"), "{why}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_is_there_is_read_before_our_input_goes_out() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let mut line = Line::to(&url).await;
        // Our peer is not told that its output was taken. It reads nothing until it is.
        line.lets(Lets::NoOk);
        let pool_key = key(242);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let round = take_part(&pool, pool_key, &line.url, times(WAIT));
        let first = others.hears(WAIT).await;
        assert!(matches!(first, Some(PoolMessage::Output { .. })));
        others.fills(&pool, first).await;
        others.splits(&pool).await;
        others.hears_an_input().await;
        // The outputs and that input.
        line.has_brought(4).await;
        line.lets(Lets::All);
        let why = without_an_input(round).await;
        assert!(why.contains("other outputs than those we"), "{why}");
        assert_eq!(others.hears(Duration::from_secs(1)).await, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_signed_when_others_have_taken_our_place() {
        let pool_key = key(239);
        // Our output is not taken before the relay is `open`, and the others have registered theirs by then.
        let open = Arc::new(AtomicBool::new(false));
        let opened = Arc::clone(&open);
        let takes = move |offered: &[EventId]| {
            opened.load(Ordering::SeqCst) || offered.first() != offered.last()
        };
        let (relay, policy) = Picky::relay(&pool_key, takes).await;
        let url = relay.url().await.to_string();
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let round = take_part(&pool, pool_key, &url, times(WAIT));
        policy.offered(0, 1).await;
        for byte in [150, 151, 152] {
            others.says(&output(byte)).await;
        }
        open.store(true, Ordering::SeqCst);
        let why = "the pool is full without us, as far as we can tell (3 of 3 outputs were registered, but \
                   ours has not come back from the relay)";
        assert_eq!(without_an_input(round).await, why);
        for byte in [150, 151, 152, 101] {
            assert_eq!(others.hears(WAIT).await, Some(output(byte)));
        }
        assert_eq!(others.hears(Duration::from_secs(1)).await, None);
    }

    /// Our peer in a pool of three, over a [`Line`] to its relay, once it has counted all outputs and its input waits
    /// for its time: twice to six times the `spread`.
    async fn waiting(
        byte: u8,
        spread: Duration,
    ) -> (tokio::task::JoinHandle<Ended>, Member, Line, LocalRelay) {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let mut line = Line::to(&url).await;
        let pool_key = key(byte);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let mut times = times(WAIT);
        times.spread = spread;
        let round = take_part(&pool, pool_key, &line.url, times);
        others.fills(&pool, None).await;
        line.has_brought(3).await;
        (round, others, line, relay)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_output_too_many_that_comes_late_does_not_keep_our_input_back() {
        let spread = Duration::from_secs(2);
        let (round, mut others, _line, _relay) = waiting(245, spread).await;
        // As a rule: its time is drawn, and may have come.
        tokio::time::sleep(LEAST_SPREADS * spread + Duration::from_secs(1)).await;
        others.says(&output(150)).await;
        others.hears_an_input().await;
        round.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn our_input_waits_anew_once_the_relay_is_back() {
        let spread = Duration::from_secs(2);
        let (round, mut others, mut line, _relay) = waiting(250, spread).await;
        line.lets(Lets::Nothing);
        // Whatever its time was, it has come meanwhile.
        tokio::time::sleep(3 * LEAST_SPREADS * spread).await;
        line.lets(Lets::NoEnd);
        line.held_back_an_end().await;
        line.lets(Lets::All);
        assert_eq!(others.hears(LEAST_SPREADS * spread * 3 / 4).await, None);
        others.hears_an_input().await;
        round.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_ring_is_made_after_what_has_made_others_leave() {
        let time = Duration::from_secs(5);
        // Our input is out, and the round goes on. That of another peer, who left, would be missing in the ring.
        let no_ring = async |mut others: Member, third, round| {
            others.hears_of_no_ring(2 * time).await;
            // The first round is open all the same.
            others.says(&third).await;
            with_all_inputs(round).await;
        };
        let one_more_while_away = async {
            let (round, others, third, mut line, _relay) = signed(240, time).await;
            line.lets(Lets::Nothing);
            others.says(&output(150)).await;
            line.lets(Lets::NoEnd);
            line.held_back_an_end().await;
            line.lets(Lets::All);
            no_ring(others, third, round).await;
        };
        let deleted = async {
            let (round, others, third, _line, relay) = signed(248, time).await;
            have_one_deleted(&relay.url().await.to_string(), &key(248)).await;
            no_ring(others, third, round).await;
        };
        tokio::join!(one_more_while_away, deleted);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn there_is_time_for_the_inputs_again_once_the_relay_is_back() {
        let time = Duration::from_secs(5);
        let (round, mut others, third, mut line, _relay) = signed(249, time).await;
        line.lets(Lets::Nothing);
        tokio::time::sleep(time).await;
        line.lets(Lets::NoEnd);
        line.held_back_an_end().await;
        line.lets(Lets::All);
        // The time for them is over. But the third one had to wait for the relay too.
        others.hears_of_no_ring(time / 2).await;
        others.says(&third).await;
        with_all_inputs(round).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_ring_is_made_of_coins_that_our_node_has_not_answered_about() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(251);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let mut times = times(Duration::from_secs(3));
        times.until = Instant::now() + 3 * RECOVERY_PATIENCE;
        let round = take_part_with(OnlyOurs, &pool, pool_key, &url, times);
        let [second, _] = others.fills(&pool, None).await;
        others.says(&second).await;
        let (Err(NodeError::Pool(why)), true) = round.await.unwrap() else {
            panic!("the round was finished")
        };
        let told = "our node did not say of every registered coin";
        assert!(why.contains(told), "{why}");
        others.hears_of_no_ring(Duration::from_secs(1)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_ring_is_made_when_a_gap_may_have_hidden_an_input() {
        let (round, mut others, third, mut line, relay) = signed(241, Duration::from_secs(3)).await;
        line.lets(Lets::Nothing);
        have_one_deleted(&relay.url().await.to_string(), &key(241)).await;
        line.lets(Lets::NoEnd);
        line.held_back_an_end().await;
        line.lets(Lets::All);
        // Three seconds later the time for the inputs is up.
        others.hears_of_no_ring(Duration::from_secs(8)).await;
        // The round goes on without one, and the input that is missing completes it.
        others.says(&third).await;
        with_all_inputs(round).await;
    }

    /// The others' inputs are there as well, so that nothing is missing in the transaction but the relay's word.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_finished_transaction_stays_back_with_our_input() {
        let undisturbed = async {
            let (round, _others, line, _relay) = after_a_gap(230, &[Then::Sign], WAIT).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(!round.is_finished());
            line.lets(Lets::All);
            with_all_inputs(round).await;
        };
        let disturbed = async {
            let then = [Then::Sign, Then::Delete];
            let (round, mut others, line, _relay) = after_a_gap(231, &then, WAIT).await;
            line.lets(Lets::All);
            let why = without_an_input(round).await;
            assert!(why.contains("our input was not sent"), "{why}");
            assert_eq!(others.hears(Duration::from_secs(1)).await, None);
        };
        // It is the relay that the round waited for, and not our node.
        let out_of_time = async {
            let (round, _others, _line, _relay) = after_a_gap(220, &[Then::Sign], WAIT / 2).await;
            let why = without_an_input(round).await;
            assert!(why.contains("the pool's relay was away"), "{why}");
        };
        tokio::join!(undisturbed, disturbed, out_of_time);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_ring_is_made_while_the_relay_is_away() {
        let time = Duration::from_secs(3);
        let (round, mut others, third, line, _relay) = signed(228, time).await;
        tokio::time::sleep(time / 6).await;
        line.lets(Lets::Nothing);
        // The last input comes meanwhile, and so does the end of the time for them. There were enough for a ring.
        others.says(&third).await;
        tokio::time::sleep(2 * time).await;
        line.lets(Lets::All);
        with_all_inputs(round).await;
        others.hears_of_no_ring(Duration::from_secs(1)).await;
    }

    /// Our peer in a pool of three, over a line that lets no word through when the time for the inputs is up. The input of
    /// `peer(2)` is there, and that of `peer(3)` comes meanwhile.
    async fn unheard(byte: u8) -> (tokio::task::JoinHandle<Ended>, Member, Line, LocalRelay) {
        let time = Duration::from_secs(5);
        let (round, mut others, third, mut line, relay) = signed(byte, time).await;
        // The outputs and the two inputs. It has a connection of its own.
        line.has_brought(5).await;
        line.lets(Lets::NoWord);
        others.says(&third).await;
        others.hears_an_input().await;
        tokio::time::sleep(time).await;
        (round, others, line, relay)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_ring_is_made_before_the_relay_has_shown_that_it_is_there() {
        let comes_back = async {
            let (round, mut others, line, _relay) = unheard(232).await;
            others.hears_of_no_ring(2 * THERE).await;
            line.lets(Lets::All);
            with_all_inputs(round).await;
            others.hears_of_no_ring(Duration::from_secs(1)).await;
        };
        let never_answers = async {
            let (round, mut others, _line, _relay) = unheard(233).await;
            others.hears_of_a_ring().await;
            round.abort();
        };
        tokio::join!(comes_back, never_answers);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_said_in_a_pool_that_may_hide_messages() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let publisher = Client::builder().build();
        publisher.add_relay(&url).await.unwrap();
        publisher.connect().and_wait(CONNECT_TIMEOUT).await;
        // Whoever holds the key can have the relay forget the output of somebody else, or bury it: under messages, or
        // under what is none. Or have it forget their own.
        for (byte, said, junk, lasts, deleted, told) in [
            (222, 1, 0, 0, true, "deleted"),
            (223, 21, 0, 0, false, "more messages"),
            (224, 0, 21, 7_200, false, "more messages"),
            (225, 0, 1, 600, false, "expire"),
        ] {
            let pool_key = key(byte);
            let pool = Pool::create(&pool_key, "p", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
            let mut member = Member::of(&pool, &pool_key).await;
            let keys = keys_from_secret(&pool_key.secret_bytes()).unwrap();
            let mut others = Vec::new();
            if deleted {
                let what = Tag::event(EventId::from_byte_array([1; 32]));
                others.push(EventBuilder::new(Kind::EventDeletion, "").tag(what));
            }
            for i in 0..junk {
                let us = Tag::public_key(keys.public_key());
                let over = Tag::expiration(Timestamp::from_secs(unix_now() + lasts));
                let text = format!("junk {i}");
                let event = EventBuilder::new(Kind::EncryptedDirectMessage, text);
                others.push(event.tag(us).tag(over));
            }
            for other in others {
                let other = other.finalize(&keys).unwrap();
                publisher.send_event(&other).await.unwrap();
            }
            for i in 0..said {
                let text = format!("message {i}");
                member.client.send(&pool.public_key, &text).await.unwrap();
            }
            let mut client = pool_client(&pool_key, &url, &Outbound::Direct)
                .await
                .unwrap();
            let mut peer = peer(1, &pool);
            let peer = (1, &mut peer);
            let round = run_peer(peer, &mut client, None, &chain(), times(WAIT)).await;
            let Err(NodeError::Pool(why)) = round else {
                panic!("{round:?}")
            };
            assert!(why.contains("nothing was sent"), "{why}");
            assert!(why.contains(told), "{why}");
            for _ in 0..said {
                assert!(member.client.next(WAIT).await.is_some());
            }
            assert_eq!(member.client.next(Duration::from_secs(1)).await, None);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_said_in_a_pool_that_is_full_without_us() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(215);
        let pool = Pool::create(&pool_key, "p", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
        let mut member = Member::of(&pool, &pool_key).await;
        for byte in [150, 151] {
            member.says(&output(byte)).await;
        }
        let mut client = pool_client(&pool_key, &url, &Outbound::Direct)
            .await
            .unwrap();
        let mut late = peer(1, &pool);
        let late = (1, &mut late);
        let round = run_peer(late, &mut client, None, &chain(), times(WAIT)).await;
        let why =
            "the pool is full without us, as far as we can tell (2 of 2 outputs were registered)";
        assert_eq!(round, Err(NodeError::Pool(why.into())));
        for byte in [150, 151] {
            assert_eq!(member.hears(WAIT).await, Some(output(byte)));
        }
        assert_eq!(member.hears(Duration::from_secs(1)).await, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_finished_round_says_first_what_the_others_need() {
        let pool_key = key(216);
        // The second input is not taken at first: whoever sends it has both before its own is out.
        let (relay, _) = Picky::relay(&pool_key, |offered: &[EventId]| offered.len() != 4).await;
        let url = relay.url().await.to_string();
        let pool = Pool::create(&pool_key, "p", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
        let rounds = [1, 2].map(|i| {
            let pool = pool.clone();
            tokio::spawn(async move {
                let mut client = pool_client(&pool_key, &pool.relay, &Outbound::Direct).await?;
                let mut peer = peer(i, &pool);
                let times = times(WAIT);
                run_peer((i, &mut peer), &mut client, None, &chain(), times).await
            })
        });
        let [one, other] = rounds;
        let tx = one.await.unwrap().unwrap();
        assert_eq!(other.await.unwrap(), Ok(tx));
    }

    #[test]
    fn how_long_a_message_waits_is_drawn_for_each() {
        let spread = Duration::from_secs(10);
        let input = PoolMessage::Input {
            psbt: String::new(),
        };
        let again = PoolMessage::Reregister {
            address: String::new(),
            sig: String::new(),
            key_image: String::new(),
            pool_id: String::new(),
        };
        let signed = PoolMessage::Resign {
            psbt: String::new(),
        };
        for (message, least, longest) in [
            (input, 2 * spread, 6 * spread),
            (again, Duration::ZERO, 3 * spread),
            (signed, Duration::ZERO, spread),
        ] {
            let mut waits: Vec<Duration> = (0..200).map(|_| pause(&message, spread)).collect();
            waits.sort();
            // Two hundred of them leave no tenth out, unless one is very unlucky (about one in 10^8).
            let tenth = (longest - least) / 10;
            assert!(waits[0] < least + tenth && waits[199] > longest - tenth);
            assert!(waits[0] >= least && waits[199] <= longest);
            assert_eq!(pause(&message, Duration::ZERO), Duration::ZERO);
        }
    }

    /// Let `peers` hear `said`, and what each of them says to it. Returns what each has finished.
    fn talk(peers: &mut [Peer], said: Vec<String>) -> Vec<Option<Finished>> {
        let mut finished = vec![None; peers.len()];
        let mut said = VecDeque::from(said);
        while let Some(text) = said.pop_front() {
            for (peer, finished) in peers.iter_mut().zip(&mut finished) {
                let actions = peer.on_message(&text).unwrap();
                for action in &actions {
                    if let Action::Broadcast(done) = action {
                        *finished = Some(done.clone());
                    }
                }
                said.extend(texts(actions));
            }
        }
        finished
    }

    /// Two peers in a pool of `peers` for whom all outputs are registered and their own two inputs, and what the first
    /// has finished.
    fn both_registered(byte: u8, peers: u32) -> ([Peer; 2], Option<Finished>) {
        let id = "p";
        let pool = Pool::create(
            &key(byte),
            id,
            0.001,
            peers,
            now() + 3600,
            "ws://relay",
            2.5,
        );
        let pool = pool.unwrap();
        let mut two = [peer(1, &pool), peer(2, &pool)];
        let first = two.iter_mut().map(|p| texts(p.start().unwrap()));
        let mut said: Vec<String> = first.flatten().collect();
        let others = u8::try_from(peers).unwrap() - 2;
        said.extend((0..others).map(|i| output(103 + i).to_plaintext()));
        let finished = talk(&mut two, said);
        (two, finished[0].clone())
    }

    #[test]
    fn what_our_node_has_not_settled_is_asked_again() {
        let ([mut peer, _], finished) = both_registered(217, 2);
        let finished = finished.unwrap();
        let mut actions = VecDeque::new();
        let mut unsettled = Unsettled::new();
        assert!(unsettled.at <= Instant::now() && unsettled.lets_recover());
        // Our own coin is asked about at once, and then every few seconds.
        assert_eq!(unsettled.look(&chain(), &mut peer, &mut actions), Ok(None));
        assert!(unsettled.at > Instant::now() && unsettled.lets_recover());
        unsettled.add(finished.clone());
        assert!(unsettled.at <= Instant::now() && !unsettled.lets_recover());
        // It does not answer: the transaction waits, and it is not asked again at once.
        assert_eq!(unsettled.look(&Down, &mut peer, &mut actions), Ok(None));
        assert_eq!(unsettled.look(&OnlyOurs, &mut peer, &mut actions), Ok(None));
        assert!(unsettled.at > Instant::now() && !unsettled.lets_recover());
        // It does not have one of the coins, and later it has the transaction.
        let behind = without_the_joiners();
        assert_eq!(unsettled.look(&behind, &mut peer, &mut actions), Ok(None));
        assert!(lacks_a_coin(&peer) && unsettled.lets_recover());
        assert_eq!(unsettled.look(&chain(), &mut peer, &mut actions), Ok(None));
        let found = unsettled.look(&AlreadyBroadcast, &mut peer, &mut actions);
        assert_eq!(found, Ok(Some(finished.clone())));

        // Finished again, it is held against the chain again, and kept once.
        assert!(actions.is_empty());
        for action in peer.count_again(&[coin(2)]).unwrap() {
            assert_eq!(action, Action::Broadcast(finished.clone()));
            unsettled.add(finished.clone());
        }
        assert_eq!(unsettled.look(&behind, &mut peer, &mut actions), Ok(None));
        assert_eq!(unsettled.set_aside, std::slice::from_ref(&finished));
        peer.count_again(&[coin(2)]).unwrap();
        unsettled.add(finished.clone());
        let found = unsettled.look(&chain(), &mut peer, &mut actions);
        assert_eq!(found, Ok(Some(finished.clone())));

        // It does not wait for ever.
        let long_ago = Instant::now().checked_sub(FINISHED_PATIENCE).unwrap();
        unsettled.finished.push_back((finished, long_ago));
        unsettled.wait_anew();
        assert_eq!(unsettled.look(&Down, &mut peer, &mut actions), Ok(None));
        unsettled.finished[0].1 = long_ago;
        let why = "our node does not say whether the coins of the finished round are there: down";
        assert_eq!(
            unsettled.look(&Down, &mut peer, &mut actions),
            Err(NodeError::Pool(why.into()))
        );
    }

    #[test]
    fn our_node_is_left_alone_for_a_while_after_its_answer() {
        let ([mut peer, _], _) = both_registered(217, 2);
        let mut unsettled = Unsettled::new();
        // However long that took.
        let answered = Arc::new(Mutex::new(Instant::now()));
        let answers = Arc::clone(&answered);
        let slow = move |_: &OutPoint| {
            std::thread::sleep(Duration::from_millis(20));
            *answers.lock().unwrap() = Instant::now();
            false
        };
        let slow = Changes::at(slow, chain(), chain());
        let looked = unsettled.look(&slow, &mut peer, &mut VecDeque::new());
        assert_eq!(looked, Ok(None));
        assert!(unsettled.at >= *answered.lock().unwrap() + LOOK_AGAIN);
    }

    #[test]
    fn a_doubtful_coin_is_asked_about_until_our_node_answers() {
        let ([mut peer, _], _) = both_registered(217, 2);
        let mut actions = VecDeque::new();
        let mut unsettled = Unsettled::new();
        unsettled.doubt(vec![coin(1), coin(2)]);
        for silent in [true, false] {
            let looked = if silent {
                unsettled.look(&Down, &mut peer, &mut actions)
            } else {
                unsettled.look(&OnlyOurs, &mut peer, &mut actions)
            };
            assert_eq!(looked, Ok(None));
            assert!(unsettled.doubtful.len() == 2 && !lacks_a_coin(&peer));
        }
        let node = without_the_joiners();
        assert_eq!(unsettled.look(&node, &mut peer, &mut actions), Ok(None));
        assert!(unsettled.doubtful.is_empty() && lacks_a_coin(&peer));
    }

    #[test]
    fn a_coin_that_an_unknown_transaction_spent_ends_the_round_after_a_while() {
        let ([mut peer, _], finished) = both_registered(217, 2);
        let mut actions = VecDeque::new();
        let mut unsettled = Unsettled::new();
        let gone = Coins::default();
        assert_eq!(unsettled.look(&gone, &mut peer, &mut actions), Ok(None));
        assert!(!unsettled.lets_recover());
        // No answer changes nothing, and it may be there after all.
        assert_eq!(unsettled.look(&Down, &mut peer, &mut actions), Ok(None));
        assert!(!unsettled.lets_recover());
        assert_eq!(unsettled.look(&chain(), &mut peer, &mut actions), Ok(None));
        assert!(unsettled.lets_recover());
        // The message that was missing for that transaction comes.
        assert_eq!(unsettled.look(&gone, &mut peer, &mut actions), Ok(None));
        unsettled.add(finished.clone().unwrap());
        let found = unsettled.look(&AlreadyBroadcast, &mut peer, &mut actions);
        assert_eq!(found, Ok(finished));
        // It never does.
        unsettled.spent = Instant::now().checked_sub(SPENT_PATIENCE);
        assert_eq!(
            unsettled.look(&gone, &mut peer, &mut actions),
            Err(SessionError::OurCoin.into())
        );
    }

    #[test]
    fn a_recovery_round_that_only_the_others_have_finished_is_found_on_the_chain() {
        // The third peer registered no input.
        let (mut two, none) = both_registered(217, 3);
        assert_eq!(none, None);
        let again: Vec<String> = (181..)
            .zip(&mut two)
            .flat_map(|(k, p)| texts(p.on_timeout(|| Ok(address(&key(k)))).unwrap()))
            .collect();
        let [mut ours, mut other] = two;
        // Each signs when it knows the other's output. What the other one signs never reaches us.
        let signed = texts(ours.on_message(&again[1]).unwrap());
        other.on_message(&again[0]).unwrap();
        let actions = other.on_message(&signed[0]).unwrap();
        let [Action::Broadcast(finished)] = actions.as_slice() else {
            panic!("{actions:?}")
        };

        let mut actions = VecDeque::new();
        let mut unsettled = Unsettled::new();
        assert_eq!(unsettled.look(&chain(), &mut ours, &mut actions), Ok(None));
        // The two coins are spent, and what it pays us is there.
        let script = address(&key(181)).script_pubkey();
        let mut outputs = finished.tx.output.iter();
        let vout = outputs.position(|o| o.script_pubkey == script);
        let paid = OutPoint::new(
            finished.tx.compute_txid(),
            u32::try_from(vout.expect("our output")).unwrap(),
        );
        let utxo = Utxo {
            value: finished.tx.output[0].value,
            script_pubkey: script,
            confirmations: 0,
            coinbase: false,
        };
        let node = Coins(Arc::new(HashMap::from([(paid, utxo)])));
        let found = unsettled.look(&node, &mut ours, &mut actions).unwrap();
        let found = found.expect("the transaction the other one has finished");
        assert_eq!(found.ours, paid);
        assert_eq!(found.coins, finished.coins);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_coin_of_the_ring_is_held_against_the_chain_once() {
        let ring = |left: Duration| Ring {
            until: Instant::now() + left,
            answers: HashMap::new(),
            unasked: false,
        };
        let ([mut peer, _], _) = both_registered(217, 2);
        // A node that does not answer in time leaves them as they are.
        let mut hasty = ring(Duration::from_millis(100));
        assert_eq!(hasty.settle(&mut peer, &Down).await, Ok(None));
        let mut late = ring(Duration::ZERO);
        assert_eq!(late.settle(&mut peer, &chain()).await, Ok(None));
        assert!(!hasty.unasked && !late.unasked && !lacks_a_coin(&peer));

        // One that has not all of them takes the others out, once.
        let behind = without_the_joiners();
        let mut first = ring(WAIT);
        assert_eq!(first.settle(&mut peer, &behind).await, Ok(Some(Vec::new())));
        assert!(lacks_a_coin(&peer));
        assert_eq!(first.settle(&mut peer, &chain()).await, Ok(None));
        assert!(lacks_a_coin(&peer));
        // Those refused before are asked about at first, and may finish the first round.
        let mut again = ring(WAIT);
        let actions = again.settle(&mut peer, &chain()).await.unwrap().unwrap();
        assert!(matches!(actions.as_slice(), [Action::Broadcast(_)]));

        // One that is registered meanwhile is asked about too. If the time is over by then it counts as before, and the
        // node has not answered about all of them.
        for in_time in [true, false] {
            let ([mut peer, _], _) = both_registered(217, 3);
            let mut third = peer_with(3, peer.pool(), coin(3));
            third.start().unwrap();
            let mut said = Vec::new();
            for known in [101, 102, 103] {
                let heard = output(known).to_plaintext();
                said.extend(texts(third.on_message(&heard).unwrap()));
            }
            let mut asked = ring(WAIT);
            for more in [Some(Vec::new()), None] {
                assert_eq!(asked.settle(&mut peer, &chain()).await, Ok(more));
            }
            if !in_time {
                asked.until = Instant::now();
            }
            let completed = peer.on_message(&said[0]).unwrap();
            assert!(matches!(completed.as_slice(), [Action::Broadcast(_)]));
            let more = asked.settle(&mut peer, &chain()).await.unwrap();
            assert_eq!(more, in_time.then_some(completed));
            assert_eq!(asked.unasked, !in_time);
            assert!(!lacks_a_coin(&peer));
        }
    }

    #[test]
    fn every_failure_says_what_the_round_was_short_of() {
        let pool = Pool::create(&key(218), "p", 0.001, 2, now() + 3600, "ws://relay", 2.5).unwrap();
        let peer = peer(1, &pool);
        for (why, what) in [
            (NodeError::Timeout, "deadline passed"),
            (NodeError::Pool("why".into()), "why"),
        ] {
            let told = format!("{what} (0 of 2 outputs were registered)");
            assert_eq!(explained(why, &peer), NodeError::Pool(told));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_round_that_ended_while_the_machine_slept_is_not_gone_on_with() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(219);
        let pool = Pool::create(&pool_key, "p", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
        let mut client = pool_client(&pool_key, &pool.relay, &Outbound::Direct)
            .await
            .unwrap();
        let mut times = times(INPUT_WAIT);
        times.ends = unix_now();
        let mut peer = peer(1, &pool);
        let round = run_peer((1, &mut peer), &mut client, None, &chain(), times).await;
        let why = "deadline passed (0 of 2 outputs were registered)";
        assert_eq!(round, Err(NodeError::Pool(why.into())));
        // Nor is what still waited to be said.
        let mut voice = Voice::new(client.poster(), client.public_key(), times);
        voice.say(Duration::ZERO, "too late".to_string());
        let silent = tokio::time::timeout(WAIT, voice._speaking.join_next()).await;
        silent.expect("it was said").unwrap().unwrap();
        assert!(!voice.is_heard());
    }

    /// A node that takes a while to answer about the joiner's coin, which it is asked for when the ring is made: until
    /// `go`.
    struct Stalls {
        asked: Arc<AtomicBool>,
        go: Arc<AtomicBool>,
    }

    impl ChainLookup for Stalls {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
            if *outpoint == coin(2).0 {
                self.asked.store(true, Ordering::SeqCst);
                while !self.go.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            chain().utxo(outpoint)
        }
        fn tip_height(&self) -> Result<u32, String> {
            chain().tip_height()
        }
        fn block_time(&self, height: u32) -> Result<u32, String> {
            chain().block_time(height)
        }
    }

    /// Lets that node answer. A test that fails does it too: its runtime waits for the node when it ends.
    struct Go(Arc<AtomicBool>);

    impl Go {
        fn now(&self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl Drop for Go {
        fn drop(&mut self) {
            self.now();
        }
    }

    /// Run `peer(1)` in a pool of three with a node that stalls when it is asked which coins the ring is to be made
    /// of. The others have registered their outputs, and `peer(2)` its input too. Returns the round, the others, the
    /// input of `peer(3)`, which was not sent, and what lets the node answer. When this returns the node was asked.
    async fn stalled(
        pool_key: SecretKey,
        url: &str,
    ) -> (
        tokio::task::JoinHandle<Result<Transaction, NodeError>>,
        Member,
        PoolMessage,
        Go,
    ) {
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let asked = Arc::<AtomicBool>::default();
        let go = Go(Arc::default());
        let node = Stalls {
            asked: Arc::clone(&asked),
            go: Arc::clone(&go.0),
        };
        let theirs = pool.clone();
        let round = tokio::spawn(async move {
            let mut client = pool_client(&pool_key, &theirs.relay, &Outbound::Direct).await?;
            let mut peer = peer(1, &theirs);
            let times = times(Duration::from_secs(3));
            run_peer((1, &mut peer), &mut client, None, &node, times).await
        });
        let [second, third] = others.fills(&pool, None).await;
        others.says(&second).await;
        let waiting = async {
            while !asked.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(WAIT, waiting).await.unwrap();
        (round, others, third, go)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_input_that_came_while_our_node_was_slow_still_counts() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let (round, mut third, input, go) = stalled(key(219), &url).await;
        // Ours and the second peer's are out. The third comes while the node is thinking about the ring.
        third.says(&input).await;
        for _ in 0..3 {
            third.hears_an_input().await;
        }
        // It has a connection of its own to the relay.
        tokio::time::sleep(Duration::from_secs(3)).await;
        go.now();
        let tx = round.await.unwrap().unwrap();
        assert_eq!(tx.input.len(), 3, "the first round, not the recovery round");
        third.hears_of_no_ring(Duration::from_secs(1)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_ring_is_made_when_the_relay_was_told_to_forget_the_pool() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let (round, others, _input, go) = stalled(key(229), &url).await;
        // It names no relay, so this one keeps the messages it has and goes on taking others. Only the round can tell.
        let early = Timestamp::from_secs(unix_now() - 86_400);
        let forget = EventBuilder::new(Kind::RequestToVanish, "").custom_created_at(early);
        post(&url, &key(229), forget).await;
        let told = async {
            while !others.client.own_messages().deleted {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(WAIT, told).await.unwrap();
        // The round has a connection of its own.
        tokio::time::sleep(Duration::from_secs(3)).await;
        go.now();
        let Err(NodeError::Pool(why)) = round.await.unwrap() else {
            panic!("the round was finished")
        };
        let told = "recovery round: somebody may be missing in its ring: messages of the pool were deleted";
        assert!(why.contains(told), "{why}");
    }

    /// The chain without the joiner's coin.
    fn without_the_joiners() -> Coins {
        let mut known = chain().0.as_ref().clone();
        known.remove(&coin(2).0);
        Coins(Arc::new(known))
    }

    /// Run a pool of two whose creator, `key(byte)`, sees the chain as `node` shows it, and whose joiner has everything
    /// from the start. Both must come to the same transaction, long before the round is given up.
    async fn both_finish(
        byte: u8,
        node: impl ChainLookup + Send + Sync + 'static,
        input_wait: Duration,
    ) {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(byte);
        let pool = Pool::create(&pool_key, "p", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
        let creator = tokio::spawn(host_on(node, pool, pool_key, input_wait));
        let joiner = tokio::spawn(join_and_run(2, url, WAIT));
        let tx = joiner.await.unwrap().unwrap();
        let creator = tokio::time::timeout(WAIT / 2, creator).await;
        assert_eq!(creator.expect("still waiting").unwrap(), Ok(tx));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_that_was_behind_does_not_cost_its_peer_the_round() {
        // A transaction is looked for by both of its outputs. This picks the second one of each look.
        let looked = || {
            let asked = AtomicUsize::new(0);
            move |outpoint: &OutPoint| {
                is_an_output(outpoint) && asked.fetch_add(1, Ordering::SeqCst) % 2 == 1
            }
        };
        // When the round is finished it lacks the joiner's coin, and the transaction when it is asked for that first.
        let broadcast = Changes::at(looked(), without_the_joiners(), AlreadyBroadcast);
        let nobody_did = Changes::at(looked(), without_the_joiners(), chain());
        // Our own coin was spent before, by a transaction it does not have when it is asked for that first.
        let spent = Changes::at(looked(), Coins::default(), AlreadyBroadcast);
        // The same, and it does not have it before we have given up on it.
        let (since, looked) = (Mutex::new(None), looked());
        let given_up = move |outpoint: &OutPoint| {
            let since = *since.lock().unwrap().get_or_insert_with(Instant::now);
            looked(outpoint) && since.elapsed() >= SPENT_PATIENCE
        };
        let just_now = Changes::at(given_up, Coins::default(), AlreadyBroadcast);
        tokio::join!(
            // The joiner broadcasts the transaction, and the node has that when it is looked for again.
            both_finish(208, broadcast, WAIT),
            // Nobody does, but the coins are there when they are judged again, after the time for the inputs.
            both_finish(209, nobody_did, INPUT_WAIT),
            // Our coin is looked for again, and with it the transaction.
            both_finish(221, spent, WAIT),
            // And once more before the round has failed.
            both_finish(224, just_now, WAIT),
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_that_does_not_answer_at_once_does_not_end_the_round() {
        let others = |outpoint: &OutPoint| *outpoint != coin(1).0;
        both_finish(210, Changes::at(others, OnlyOurs, chain()), WAIT).await;
    }

    /// Join `pool` as a peer that registers `coin(3)` as worth 1,000 sats more than the chain says. Returns what it
    /// makes of the round.
    async fn lie(pool: Pool) -> Result<Transaction, NodeError> {
        let key = join_pool(&pool, &Outbound::Direct, WAIT, None).await?;
        let mut client = pool_client(&key, &pool.relay, &Outbound::Direct).await?;
        let (outpoint, mut txout) = coin(3);
        txout.value += Amount::from_sat(1_000);
        let claimed = (1..=2u8)
            .map(coin)
            .chain([(outpoint, txout.clone())])
            .map(|(outpoint, txout)| {
                let utxo = Utxo {
                    value: txout.value,
                    script_pubkey: txout.script_pubkey,
                    confirmations: 6,
                    coinbase: false,
                };
                (outpoint, utxo)
            })
            .collect();
        let claimed = Coins(Arc::new(claimed));
        let mut liar = peer_with(3, &pool, (outpoint, txout));
        let times = times(WAIT);
        run_peer((3, &mut liar), &mut client, None, &claimed, times).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_with_a_false_coin_does_not_end_the_round_for_the_others() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(205);
        let pool = Pool::create(&pool_key, "pool6", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let creator = tokio::spawn(host(pool.clone(), pool_key, INPUT_WAIT));
        let joiner = tokio::spawn(join_and_run(2, url.clone(), INPUT_WAIT));
        let spoiled = lie(pool).await.unwrap();
        assert_eq!(spoiled.input.len(), 3, "the round it would have spoiled");

        let tx = creator.await.unwrap().unwrap();
        assert_eq!(joiner.await.unwrap().unwrap(), tx);
        assert_eq!(
            spent(&tx),
            [coin(1).0, coin(2).0],
            "the honest peers' coins"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_false_coin_is_found_out_before_the_recovery_round() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(211);
        let pool = Pool::create(&pool_key, "p", 0.001, 4, now() + 3600, &url, 2.5).unwrap();
        // The creator's node does not answer when it is asked about the others' coins first, which is then.
        let others = |outpoint: &OutPoint| *outpoint != coin(1).0;
        let node = Changes::at(others, OnlyOurs, chain());
        let mut fourth = Member::of(&pool, &pool_key).await;
        let creator = tokio::spawn(host_on(node, pool.clone(), pool_key, INPUT_WAIT));
        let joiner = tokio::spawn(join_and_run(2, url.clone(), INPUT_WAIT));
        // One of the others registers a false coin and one no coin, so the round is never finished.
        let liar = tokio::spawn(lie(pool));
        fourth.says(&output(150)).await;

        let tx = creator.await.unwrap().unwrap();
        assert_eq!(joiner.await.unwrap().unwrap(), tx);
        assert_eq!(
            spent(&tx),
            [coin(1).0, coin(2).0],
            "the honest peers' coins"
        );
        // They are paid at addresses the first round did not have.
        for i in [1, 2] {
            let script = address(&key(180 + i)).script_pubkey();
            assert!(tx.output.iter().any(|o| o.script_pubkey == script));
        }
        // The false one had been registered by then.
        let mut inputs = 0;
        loop {
            match fourth.hears(Duration::ZERO).await {
                Some(PoolMessage::Input { .. }) => inputs += 1,
                Some(PoolMessage::Reregister { .. }) => break,
                heard => assert!(heard.is_some(), "no recovery round"),
            }
        }
        assert_eq!(inputs, 3);
        assert!(!liar.is_finished());
        liar.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_does_not_end_a_join_request_that_is_answered() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(206);
        let pool = Pool::create(&pool_key, "pool7", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let refusal = PoolMessage::Reject {
            reason: "full\u{1b}[2J".into(),
        }
        .to_plaintext();
        let mut creator = pool_client(&pool_key, &url, &Outbound::Direct)
            .await
            .unwrap();
        creator.subscribe_direct().await.unwrap();
        // Whoever reads the relay sees who asked, and can write to it. Every peer can as the pool.
        let stranger = pool_client(&key(207), &url, &Outbound::Direct)
            .await
            .unwrap();
        for (by_the_pool, answered) in [(false, true), (true, true), (true, false)] {
            let asked = pool.clone();
            let wait = Duration::from_secs(10);
            let join =
                tokio::spawn(async move { join_pool(&asked, &Outbound::Direct, wait, None).await });
            let Some(PoolIncoming::Direct { sender: joiner, .. }) = creator.next(WAIT).await else {
                panic!("no join request")
            };
            let refuser = if by_the_pool { &creator } else { &stranger };
            refuser.send(&joiner, &refusal).await.unwrap();
            if answered {
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(!join.is_finished(), "a refusal ended it");
                let credentials = pool.credentials(&pool_key);
                creator.send(&joiner, &credentials).await.unwrap();
                assert_eq!(join.await.unwrap(), Ok(pool_key));
            } else {
                // The reason is a stranger's text, and nothing in it reaches a terminal as it is.
                let why = "join request refused: full\\u{1b}[2J";
                assert_eq!(join.await.unwrap(), Err(NodeError::Pool(why.into())));
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_creator_whose_clock_is_slow_is_heard() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(225);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut creator = pool_client(&pool_key, &url, &Outbound::Direct)
            .await
            .unwrap();
        creator.subscribe_direct().await.unwrap();
        let asked = pool.clone();
        let join =
            tokio::spawn(async move { join_pool(&asked, &Outbound::Direct, WAIT, None).await });
        let Some(PoolIncoming::Direct { sender: joiner, .. }) = creator.next(WAIT).await else {
            panic!("no join request")
        };
        let keys = keys_from_secret(&pool_key.secret_bytes()).unwrap();
        let joiner = PublicKey::from_hex(&joiner).unwrap();
        let credentials = pool.credentials(&pool_key);
        let credentials = nip04::encrypt(keys.secret_key(), &joiner, credentials).unwrap();
        let answer = EventBuilder::new(Kind::EncryptedDirectMessage, credentials)
            .tag(Tag::public_key(joiner))
            .custom_created_at(Timestamp::from_secs(unix_now() - 3600));
        let publisher = Client::builder().build();
        publisher.add_relay(&url).await.unwrap();
        publisher.connect().and_wait(CONNECT_TIMEOUT).await;
        let answer = answer.finalize(&keys).unwrap();
        publisher.send_event(&answer).await.unwrap();
        assert_eq!(join.await.unwrap(), Ok(pool_key));
    }

    /// A chain on which another peer has already broadcast the round: its coins are spent, and every other
    /// output it is asked about (the round's own) is there.
    #[derive(Clone)]
    struct AlreadyBroadcast;

    impl ChainLookup for AlreadyBroadcast {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
            if (1..=3u8).any(|i| coin(i).0 == *outpoint) {
                return Ok(None);
            }
            Ok(Some(Utxo {
                value: vortex_ng_core::bitcoin::Amount::from_sat(99_750),
                script_pubkey: address(&key(150)).script_pubkey(),
                confirmations: 0,
                coinbase: false,
            }))
        }
        fn tip_height(&self) -> Result<u32, String> {
            Ok(300)
        }
        fn block_time(&self, height: u32) -> Result<u32, String> {
            Ok(1_700_000_000 + height * 600)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_round_another_peer_broadcast_first_is_still_returned() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(204);
        let pool = Pool::create(&pool_key, "pool5", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
        let creator = tokio::spawn(host_on(AlreadyBroadcast, pool, pool_key, WAIT));
        let joiner = tokio::spawn(join_and_run(2, url, WAIT));
        let tx = creator.await.unwrap().unwrap();
        assert_eq!(joiner.await.unwrap().unwrap(), tx);
    }

    /// A chain on which another peer's broadcast of the round lands after `before` questions: until then the
    /// round's coins are unspent and its first output is absent, afterwards the coins are spent and the output
    /// is there.
    struct BroadcastAfter {
        asked: AtomicUsize,
        before: usize,
    }

    impl ChainLookup for BroadcastAfter {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
            let broadcast = self.asked.fetch_add(1, Ordering::SeqCst) >= self.before;
            let registered = (1..=3u8).map(coin).find(|(o, _)| o == outpoint);
            Ok((registered.is_some() != broadcast).then(|| {
                let confirmations = if registered.is_some() { 6 } else { 0 };
                let txout = registered.map_or_else(|| coin(4).1, |(_, txout)| txout);
                Utxo {
                    value: txout.value,
                    script_pubkey: txout.script_pubkey,
                    confirmations,
                    coinbase: false,
                }
            }))
        }
        fn tip_height(&self) -> Result<u32, String> {
            Ok(300)
        }
        fn block_time(&self, height: u32) -> Result<u32, String> {
            Ok(1_700_000_000 + height * 600)
        }
    }

    /// A round of the coins `coin(1)` to `coin(3)`.
    fn round_of_three() -> Finished {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: (1..=3u8)
                .map(|i| TxIn {
                    previous_output: coin(i).0,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![coin(4).1],
        };
        Finished {
            ours: OutPoint::new(tx.compute_txid(), 0),
            tx,
            coins: (1..=3u8).map(coin).collect(),
        }
    }

    #[test]
    fn a_broadcast_landing_between_the_questions_does_not_fail_the_round() {
        let round = round_of_three();
        // Three coins and then the transaction are asked at most: the other peer's broadcast may land before
        // any of those four, or after all of them.
        for before in 0..=4 {
            let chain = BroadcastAfter {
                asked: AtomicUsize::new(0),
                before,
            };
            assert_eq!(
                coins_in_the_way(&chain, &round),
                Ok(Vec::new()),
                "the broadcast landed after {before} questions"
            );
        }
    }

    #[test]
    fn a_coin_that_is_not_there_as_registered_stands_in_the_way() {
        let round = round_of_three();
        let coins = &round.coins;
        // `Coins::default()` holds nothing: the coins are spent and the round's own output was never there.
        assert_eq!(
            coins_in_the_way(&Coins::default(), &round),
            Ok(coins.clone())
        );
        assert_eq!(coins_in_the_way(&chain(), &round), Ok(Vec::new()));
        // One coin is not what its registration says, in each way there is.
        let with = |change: &dyn Fn(&mut Utxo)| {
            let mut utxos = chain().0.as_ref().clone();
            change(utxos.get_mut(&coins[1].0).unwrap());
            coins_in_the_way(&Coins(Arc::new(utxos)), &round)
        };
        let second = Ok(vec![coins[1].clone()]);
        assert_eq!(with(&|u| u.value -= Amount::from_sat(1)), second);
        assert_eq!(with(&|u| u.confirmations = 0), second);
        assert_eq!(with(&|u| u.confirmations = 1), Ok(Vec::new()));
        assert_eq!(
            with(&|u| u.script_pubkey = address(&key(9)).script_pubkey()),
            second
        );
        let mined = |confirmations: u32| {
            with(&move |u| {
                u.coinbase = true;
                u.confirmations = confirmations;
            })
        };
        assert_eq!(mined(COINBASE_MATURITY - 1), second);
        assert_eq!(mined(COINBASE_MATURITY), Ok(Vec::new()));
        // A node that does not answer is no evidence against a coin, nor one that answers only at first.
        assert_eq!(coins_in_the_way(&Down, &round), Err("down".into()));
        let stops = Changes::after(3, Coins::default(), Down);
        assert_eq!(coins_in_the_way(&stops, &round), Err("down".into()));
        // One with a number no output can have is not there, whatever a node makes of the question.
        let mut impossible = coin(2);
        impossible.0.vout = MOST_OUTPUTS;
        let impossible = vec![impossible];
        assert_eq!(false_coins(&Down, &impossible), Ok(impossible));
    }

    /// A stand-in aut-ct server speaking the real framing. A proof is the proving key itself, and its key
    /// image is derived from that key, so one key gives one image as in aut-ct.
    async fn fake_autct() -> AutctClient {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let Some(Ok(Message::Binary(header))) = socket.next().await else {
                        return;
                    };
                    let Some(Ok(Message::Binary(body))) = socket.next().await else {
                        return;
                    };
                    let header: serde_json::Value = serde_json::from_slice(&header).unwrap();
                    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let answer = match header["Request"]["service_method"].as_str().unwrap() {
                        "RPCProver.prove" => {
                            let file =
                                std::fs::read(body["privkey_file_loc"].as_str().unwrap()).unwrap();
                            let password = body["encryption_password"].as_str().unwrap();
                            let wif =
                                vortex_ng_autct::keyfile::open(&file, password.as_bytes()).unwrap();
                            let wif = String::from_utf8(wif).unwrap();
                            serde_json::json!({"accepted": 0, "proof": wif, "key_image": format!("image-of-{wif}")})
                        }
                        _ => match body["proof"].as_str().unwrap() {
                            "slow" => std::future::pending().await,
                            "forged" => serde_json::json!({"accepted": -2}),
                            wif => {
                                serde_json::json!({"accepted": 1, "key_image": format!("image-of-{wif}")})
                            }
                        },
                    };
                    let ack = br#"{"Response":{"id":0,"is_ok":true}}"#.to_vec();
                    socket.send(Message::Binary(ack.into())).await.unwrap();
                    socket
                        .send(Message::Binary(answer.to_string().into_bytes().into()))
                        .await
                        .unwrap();
                });
            }
        });
        AutctClient::new("127.0.0.1", port).unwrap()
    }

    /// Send a join request by hand and return the creator's plaintext answer.
    async fn raw_join(pool: &Pool, request: &PoolMessage) -> String {
        let answer = ask_to_join(pool, request, WAIT).await;
        answer.expect("an answer to the join request")
    }

    /// The same from a new key: what is answered within `wait`, if anything.
    async fn ask_to_join(pool: &Pool, request: &PoolMessage, wait: Duration) -> Option<String> {
        ask(&mut stranger(pool).await, pool, request, wait).await
    }

    /// Somebody with a key of their own, who reads what is sent to it.
    async fn stranger(pool: &Pool) -> PoolClient {
        let keys = vortex_ng_nostr::nostr::key::Keys::generate();
        let client = PoolClient::connect(keys, &pool.relay, &Outbound::Direct, CONNECT_TIMEOUT)
            .await
            .unwrap();
        client.subscribe_direct().await.unwrap();
        client
    }

    async fn ask(
        client: &mut PoolClient,
        pool: &Pool,
        request: &PoolMessage,
        wait: Duration,
    ) -> Option<String> {
        client
            .send(&pool.public_key, &request.to_plaintext())
            .await
            .unwrap();
        match client.next(wait).await {
            Some(PoolIncoming::Direct { plaintext, .. }) => Some(plaintext),
            _ => None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_proof_that_takes_long_to_verify_does_not_hold_up_the_round() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(212);
        let pool = Pool::create(&pool_key, "p", 0.001, 2, now() + 3600, &url, 2.5)
            .unwrap()
            .require_autct("autct-1-2-3-4-5.aks", 0, 1, "")
            .unwrap();
        let (hosted, server) = (pool.clone(), fake_autct().await);
        let creator = tokio::spawn(async move {
            let mut client = pool_client(&pool_key, &hosted.relay, &Outbound::Direct).await?;
            let mut peer = peer(1, &hosted);
            let hosting = Some(Hosting {
                pool: &hosted,
                key: &pool_key,
                autct: Some(AutctVerifier {
                    server: &server,
                    keysets: Path::new("/keysets"),
                }),
            });
            let peer = (1, &mut peer);
            run_peer(peer, &mut client, hosting, &chain(), times(WAIT)).await
        });
        // Its verification never ends.
        let slow = PoolMessage::JoinPool {
            autct_proof: Some("slow".into()),
            autct_token: Some("x".into()),
        };
        assert_eq!(
            ask_to_join(&pool, &slow, Duration::from_secs(2)).await,
            None
        );
        let mut client = pool_client(&pool_key, &url, &Outbound::Direct)
            .await
            .unwrap();
        let mut joiner = peer(2, &pool);
        let peer = (2, &mut joiner);
        let tx = run_peer(peer, &mut client, None, &chain(), times(WAIT)).await;
        assert_eq!(creator.await.unwrap(), Ok(tx.unwrap()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_full_pool_answers_no_join_request() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(206);
        let pool = Pool::create(&pool_key, "pool7", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
        let creator = tokio::spawn(host(pool.clone(), pool_key, WAIT));
        let join = PoolMessage::JoinPool {
            autct_proof: None,
            autct_token: None,
        };
        assert!(raw_join(&pool, &join).await.contains("private_key"));

        // The second output fills the pool: the creator registers its input.
        let mut member = Member::of(&pool, &pool_key).await;
        member.says(&output(150)).await;
        member.hears_an_input().await;
        let wait = Duration::from_secs(2);
        let late = join_pool(&pool, &Outbound::Direct, wait, None).await;
        assert_eq!(late, Err(NodeError::Pool(NO_ANSWER.into())));
        creator.abort();
    }

    /// A relay in memory that does not take what a pool's key sends to another key, the credentials, before it `takes`
    /// them. It counts how often they were offered.
    #[derive(Clone, Debug)]
    struct Withholds {
        pool_key: String,
        offered: Arc<AtomicUsize>,
        takes: Arc<AtomicBool>,
    }

    impl WritePolicy for Withholds {
        fn admit_event<'a>(
            &'a self,
            event: &'a Event,
            _: &'a SocketAddr,
        ) -> Pin<Box<dyn Future<Output = WritePolicyResult> + Send + 'a>> {
            Box::pin(async move {
                let mut others = event.tags.public_keys().map(|to| to.to_hex());
                if event.pubkey.to_hex() != self.pool_key || !others.any(|to| to != self.pool_key) {
                    return WritePolicyResult::Accept;
                }
                self.offered.fetch_add(1, Ordering::SeqCst);
                if self.takes.load(Ordering::SeqCst) {
                    WritePolicyResult::Accept
                } else {
                    WritePolicyResult::reject(MachineReadablePrefix::RateLimited, "later")
                }
            })
        }
    }

    /// What a joiner gets of credentials that the relay takes only once something has come of the pool: it is `full`,
    /// or it has closed. Without either they arrive. There are three seconds between two tries.
    async fn credentials_held_up(byte: u8, full: bool, closes: Option<i64>) -> Option<String> {
        let pool_key = key(byte);
        let policy = Withholds {
            pool_key: vortex_ng_joinstr::pool::public_key_hex(&pool_key),
            offered: Arc::default(),
            takes: Arc::default(),
        };
        let relay = local_relay(|| LocalRelayBuilder::default().write_policy(policy.clone())).await;
        let url = relay.url().await.to_string();
        let mut joiner = {
            let pool = Pool::create(&pool_key, "p", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
            stranger(&pool).await
        };
        let timeout = now() + closes.unwrap_or(3600);
        let pool = Pool::create(&pool_key, "p", 0.001, 2, timeout, &url, 2.5).unwrap();
        let mut member = Member::of(&pool, &pool_key).await;
        let creator = tokio::spawn(host(pool.clone(), pool_key, WAIT));
        let join = PoolMessage::JoinPool {
            autct_proof: None,
            autct_token: None,
        };
        let request = join.to_plaintext();
        joiner.send(&pool.public_key, &request).await.unwrap();
        let offered = async {
            while policy.offered.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let offered = tokio::time::timeout(WAIT, offered).await;
        offered.expect("the credentials were not offered");
        if full {
            member.says(&output(150)).await;
            member.hears_an_input().await;
        }
        while closes.is_some() && pool.open_at(now()) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        policy.takes.store(true, Ordering::SeqCst);
        let over = full || closes.is_some();
        let got = joiner.next(if over { Duration::from_secs(7) } else { WAIT });
        let got = got.await;
        creator.abort();
        match got {
            Some(PoolIncoming::Direct { plaintext, .. }) => Some(plaintext),
            _ => None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn credentials_on_their_way_stop_when_the_pool_is_full_or_has_closed() {
        let (open, full, closed) = tokio::join!(
            credentials_held_up(231, false, None),
            credentials_held_up(232, true, None),
            credentials_held_up(233, false, Some(15)),
        );
        assert!(open.is_some_and(|text| text.contains("private_key")));
        assert_eq!((full, closed), (None, None));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_creator_lets_in_no_more_than_there_are_places() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(226);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let creator = tokio::spawn(host(pool.clone(), pool_key, WAIT));
        let join = PoolMessage::JoinPool {
            autct_proof: None,
            autct_token: None,
        };
        // Whoever has one of the two places has come.
        assert!(raw_join(&pool, &join).await.contains("private_key"));
        let member = Member::of(&pool, &pool_key).await;
        member.says(&output(150)).await;
        let (mut second, mut third) = (stranger(&pool).await, stranger(&pool).await);
        let begun = Instant::now();
        assert!(raw_join(&pool, &join).await.contains("private_key"));

        // The other one is kept for the first who asks. Then the last one is let in, and after that the one before.
        for asker in [&second, &third] {
            let request = join.to_plaintext();
            asker.send(&pool.public_key, &request).await.unwrap();
        }
        let mut answered = Vec::new();
        for (kept, asker) in [(1, &mut third), (2, &mut second)] {
            let Some(PoolIncoming::Direct {
                plaintext,
                created_at,
                ..
            }) = asker.next(WAIT).await
            else {
                panic!("no answer")
            };
            assert!(plaintext.contains("private_key"), "{plaintext}");
            let after = begun.elapsed();
            assert!(after >= kept * PLACE_KEPT, "after {after:?}");
            answered.push(created_at);
        }
        assert!(answered[0] < answered[1], "{answered:?}");
        creator.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_creator_lets_nobody_in_while_the_relay_is_away() {
        // The third one has to be waiting still when the relay goes. A slow machine may take longer than that.
        for _ in 0..5 {
            if nobody_is_let_in_while_the_relay_is_away().await {
                return;
            }
        }
        panic!("the first two have taken too long each time");
    }

    /// Whether it came to that.
    async fn nobody_is_let_in_while_the_relay_is_away() -> bool {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let mut line = Line::to(&url).await;
        let pool_key = key(227);
        let pool = Pool::create(&pool_key, "p", 0.001, 3, now() + 3600, &url, 2.5).unwrap();
        let mut others = Member::of(&pool, &pool_key).await;
        let mut askers = Vec::new();
        for _ in 0..3 {
            askers.push(stranger(&pool).await);
        }
        let mut ours = pool.clone();
        ours.relay = line.url.clone();
        let creator = tokio::spawn(host(ours, pool_key, WAIT));
        let join = PoolMessage::JoinPool {
            autct_proof: None,
            autct_token: None,
        };
        // The first two have the places, and the third one waits for one of them.
        let begun = Instant::now();
        for asker in &mut askers[..2] {
            let answer = ask(asker, &pool, &join, WAIT).await;
            assert!(answer.unwrap().contains("private_key"));
        }
        let third = &mut askers[2];
        let brought = *line.events.borrow();
        let request = join.to_plaintext();
        third.send(&pool.public_key, &request).await.unwrap();
        let arrives = line.events.wait_for(|count| *count > brought);
        let arrived = tokio::time::timeout(WAIT, arrives).await;
        arrived.expect("the request did not come").unwrap();
        line.lets(Lets::Nothing);
        if begun.elapsed() >= PLACE_KEPT * 2 / 3 {
            creator.abort();
            return false;
        }
        // They come while the creator cannot see it, and their places would be free again by its clock.
        for i in [150, 151] {
            others.says(&output(i)).await;
        }
        assert!(third.next(3 * PLACE_KEPT).await.is_none());
        line.lets(Lets::All);
        others.hears_an_input().await;
        assert!(third.next(PLACE_KEPT).await.is_none(), "the pool is full");
        creator.abort();
        true
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_creator_lets_in_no_more_than_so_many_who_do_not_come() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_key = key(252);
        let pool = Pool::create(&pool_key, "p", 0.001, 2, now() + 3600, &url, 2.5).unwrap();
        let creator = tokio::spawn(host(pool.clone(), pool_key, WAIT));
        let join = PoolMessage::JoinPool {
            autct_proof: None,
            autct_token: None,
        };
        // The one place is free again after each of them.
        let most = u32::try_from(2 * JOINS_PER_SLOT).unwrap();
        let asking = (0..=most).map(|_| ask_to_join(&pool, &join, (most + 2) * PLACE_KEPT));
        let answers = futures::future::join_all(asking).await;
        let let_in = answers.iter().flatten().count();
        assert_eq!(let_in, 2 * JOINS_PER_SLOT);
        creator.abort();
    }

    #[test]
    fn a_place_is_free_when_nobody_came_or_is_expected() {
        let now = Instant::now();
        let before = now.checked_sub(PLACE_KEPT).unwrap();
        let is_free = |places, came, let_in: &[Instant]| {
            let wait = until_free(places, came, let_in.iter().copied());
            assert!(wait <= PLACE_KEPT);
            wait.is_zero()
        };
        assert!(is_free(1, 0, &[]));
        assert!(!is_free(1, 0, &[now]));
        assert!(is_free(2, 0, &[now]));
        // Whoever has not come in time is not expected any more.
        assert!(is_free(1, 0, &[before]));
        assert!(!is_free(1, 0, &[before, now]));
        // One of the two came: it has its place, and the other one's is kept.
        assert!(!is_free(2, 1, &[now, now]));
        assert!(is_free(3, 1, &[now, now]));
        assert!(is_free(2, 1, &[now, before]));
        // All came, in time or not.
        assert!(!is_free(2, 2, &[now, now]));
        assert!(!is_free(2, 2, &[before, before]));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pool_that_has_closed_answers_no_join_request() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let closed = |byte| {
            let pool = Pool::create(&key(byte), "p", 0.001, 2, now() - 1, &url, 2.5).unwrap();
            (key(byte), pool)
        };
        let (pool_key, pool) = closed(230);
        let proving = pool.require_autct("autct-1-2-3-4-5.aks", 0, 1, "");
        // The second one does not even refuse a request without a proof.
        for (pool_key, pool) in [closed(219), (pool_key, proving.unwrap())] {
            let creator = tokio::spawn(host(pool.clone(), pool_key, WAIT));
            // It is there: its output is out.
            let mut member = Member::of(&pool, &pool_key).await;
            let first = member.hears(WAIT).await;
            assert!(
                matches!(first, Some(PoolMessage::Output { .. })),
                "{first:?}"
            );
            let join = PoolMessage::JoinPool {
                autct_proof: None,
                autct_token: None,
            };
            let late = ask_to_join(&pool, &join, Duration::from_secs(2)).await;
            assert_eq!(late, None);
            creator.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_autct_pool_admits_each_proving_coin_once() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let since = unix_now() - 60;
        let pool_key = key(203);
        let pool = Pool::create(&pool_key, "pool4", 0.001, 3, now() + 3600, &url, 2.5)
            .unwrap()
            .require_autct("autct-1-2-3-4-5.aks", 0, 1, "")
            .unwrap();
        let server = fake_autct().await;
        let keysets = std::path::PathBuf::from("/keysets");
        let scratch = std::env::temp_dir();

        let (host_pool, host_server, host_keysets) =
            (pool.clone(), server.clone(), keysets.clone());
        let creator = tokio::spawn(async move {
            let mut client = pool_client(&pool_key, &host_pool.relay, &Outbound::Direct).await?;
            client.announce(&host_pool.announcement()).await?;
            let mut peer = peer(1, &host_pool);
            let autct = Some(AutctVerifier {
                server: &host_server,
                keysets: &host_keysets,
            });
            let hosting = Some(Hosting {
                pool: &host_pool,
                key: &pool_key,
                autct,
            });
            let peer = (1, &mut peer);
            run_peer(peer, &mut client, hosting, &chain(), times(WAIT)).await
        });

        // The pool is listed only for a client that can prove.
        assert!(
            list_pools(
                &url,
                &Outbound::Direct,
                since,
                Duration::from_secs(2),
                false,
                &Sought::All
            )
            .await
            .unwrap()
            .is_empty()
        );
        let wait = Duration::from_secs(2);
        let listed = list_pools(&url, &Outbound::Direct, since, wait, true, &Sought::All)
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);

        // Without a prover we do not even ask; asking without a proof is refused by the creator.
        assert!(matches!(
            join_pool(&pool, &Outbound::Direct, WAIT, None).await,
            Err(NodeError::Pool(_))
        ));
        let plain = PoolMessage::JoinPool {
            autct_proof: None,
            autct_token: None,
        };
        assert_eq!(
            raw_join(&pool, &plain).await,
            r#"{"type": "reject", "reason": "missing_proof"}"#
        );
        // A proof the verifier refuses, as often as the pool admits joiners: none of them takes a place.
        let forged = PoolMessage::JoinPool {
            autct_proof: Some("forged".into()),
            autct_token: Some("x".into()),
        };
        for _ in 0..JOINS_PER_SLOT * 3 {
            assert_eq!(
                raw_join(&pool, &forged).await,
                r#"{"type": "reject", "reason": "invalid_proof"}"#
            );
        }

        // Each key is answered once, refused or admitted, whatever it sends after that (R2.2).
        let proving = |coin: &str| PoolMessage::JoinPool {
            autct_proof: Some(coin.into()),
            autct_token: Some("x".into()),
        };
        for (first, answer) in [
            (forged, "invalid_proof"),
            (proving("coin-c"), "private_key"),
        ] {
            let mut asker = stranger(&pool).await;
            let told = ask(&mut asker, &pool, &first, WAIT).await;
            assert!(told.is_some_and(|told| told.contains(answer)));
            let wait = Duration::from_secs(2);
            let again = ask(&mut asker, &pool, &proving("coin-d"), wait).await;
            assert_eq!(again, None, "after {answer}");
        }

        // A real proof is admitted and yields the pool key.
        let prover = |wif: &'static str| AutctProver {
            server: &server,
            keysets: &keysets,
            scratch: &scratch,
            wif,
            network: "regtest",
        };
        assert_eq!(
            join_pool(&pool, &Outbound::Direct, WAIT, Some(prover("coin-a")))
                .await
                .unwrap(),
            pool_key
        );
        // The same coin again, from another key and claiming another token: one coin, one slot.
        let wait = Duration::from_secs(4);
        let again = join_pool(&pool, &Outbound::Direct, wait, Some(prover("coin-a"))).await;
        assert_eq!(
            again,
            Err(NodeError::Pool(
                "join request refused: duplicate_token".into()
            ))
        );
        let lying = PoolMessage::JoinPool {
            autct_proof: Some("coin-a".into()),
            autct_token: Some("fresh".into()),
        };
        assert_eq!(
            raw_join(&pool, &lying).await,
            r#"{"type": "reject", "reason": "duplicate_token"}"#
        );
        // Another coin is fine.
        assert_eq!(
            join_pool(&pool, &Outbound::Direct, WAIT, Some(prover("coin-b")))
                .await
                .unwrap(),
            pool_key
        );
        creator.abort();
    }
}
