//! What this daemon has been asked to do and how far each request has come, in `<wallet>.intents/`: one file for each,
//! written whole before the step it tells of. Whenever the daemon stops, the files say what may have happened, so that
//! a channel is let go only when its transaction can never confirm. What is told to whoever asked comes from here too,
//! and only once it is on the disk.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use vortex_ng_core::bitcoin::address::NetworkUnchecked;
use vortex_ng_core::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use vortex_ng_core::bitcoin::{Address, OutPoint, Transaction};
use vortex_ng_core::offer::Pit;
use vortex_ng_round::files;
use vortex_ng_wallet::MIXDEPTHS;

use crate::request::{Fields, Intent, IntentId, Limits, MixIntent, Origin, Request};
use crate::warn;

/// Requests of one kind that may wait or run at once: mixes, which can wait for days, take no channel's place.
pub(crate) const MAX_OPEN: usize = 16;
const DAY: u64 = 24 * 3600;
/// Addresses handed out in a day: fewer than the 25 unpaid ones that a wallet restored from its words alone looks past,
/// so that a program which asks for one after another by mistake does not push a coin out of its sight in a day.
const ADDRESSES_PER_DAY: usize = 20;
/// The last place an address can have.
const MAX_INDEX: u32 = i32::MAX as u32;

/// How far a request has come, in the contract's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// Waiting for its round, or in it.
    Accepted,
    /// The node holds the channel pending: its peer has signed.
    PendingChannel,
    /// The round's transaction may be out. What it pays, a channel say, stays until it confirms or can no longer.
    Broadcast,
    /// The funding transaction is in a block. Of a mix: a round is deep enough for the next one, which is to come.
    Confirmed,
    /// Another transaction took one of its inputs, deep enough; a pending channel is gone.
    Conflicted,
    /// Nothing went out, and the node holds no channel for it. Of a mix: no round of it is out, and none will be.
    Failed,
    /// Every round of a mix is confirmed.
    Done,
}

const STATES: [(State, &str); 7] = [
    (State::Accepted, "accepted"),
    (State::PendingChannel, "pending_channel"),
    (State::Broadcast, "broadcast"),
    (State::Confirmed, "confirmed"),
    (State::Conflicted, "conflicted"),
    (State::Failed, "failed"),
    (State::Done, "done"),
];

impl State {
    fn name(self) -> &'static str {
        STATES
            .iter()
            .find(|(state, _)| *state == self)
            .map_or("", |(_, name)| name)
    }

    fn named(name: &str) -> Result<State, String> {
        STATES
            .iter()
            .find(|(_, known)| *known == name)
            .map(|(state, _)| *state)
            .ok_or_else(|| "an unknown state".to_string())
    }
}

/// A round that was started for a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Round {
    /// No block below this one can hold the round's transaction, or one that conflicts with it.
    pub(crate) from_height: u32,
    /// The LND node that is to open the channel ([`Lnd::fingerprint`](vortex_ng_ln::lnd::Lnd::fingerprint)). Only that
    /// one can say what became of the channel.
    pub(crate) lnd: Option<String>,
    /// The channel's funding output and when its peer was about to be asked to sign for it. From then on the node may
    /// hold the channel pending.
    pub(crate) asked: Option<(OutPoint, u64)>,
    /// The signed transaction, written here before it was broadcast: from then on it may be out.
    pub(crate) tx: Option<Transaction>,
    /// In a mix, the output of `tx` that pays this wallet: what the next round spends.
    pub(crate) kept: Option<OutPoint>,
}

impl Round {
    /// A round that starts now, whose transaction no block below `from_height` can hold.
    pub(crate) fn new(from_height: u32) -> Round {
        Round {
            from_height,
            lnd: None,
            asked: None,
            tx: None,
            kept: None,
        }
    }
}

/// Where the coins of a mix are, as far as its rounds are confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) pit: Pit,
    pub(crate) mixdepth: u32,
    /// The coin the next round spends: what the last one paid, or the one the mix starts from. `None` before the first
    /// round of a mix that starts from all of a mixdepth.
    pub(crate) coin: Option<OutPoint>,
    /// How many rounds are confirmed.
    pub(crate) rounds: u32,
    /// The next one does not start before this Unix second.
    pub(crate) next_unix: u64,
}

impl Place {
    /// Whether that many rounds from `origin` can have led here.
    fn follows_from(&self, origin: &Origin) -> bool {
        self.mixdepth < MIXDEPTHS
            && match *origin {
                Origin::Mixdepth { pit, mixdepth, .. } => {
                    self.pit == pit
                        && mixdepth < MIXDEPTHS
                        && self.mixdepth == mixdepth.saturating_add(self.rounds) % MIXDEPTHS
                        && self.coin.is_some() == (self.rounds > 0)
                }
                Origin::Coin(coin) => match self.rounds {
                    0 => self.coin == Some(coin),
                    _ => self.coin.is_some(),
                },
            }
    }
}

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) intent: Intent,
    pub(crate) received_unix: u64,
    pub(crate) state: State,
    /// The round that was started last. A mix has none between two rounds.
    pub(crate) round: Option<Round>,
    /// Of a mix. `None` until the coin it starts from has been found in the wallet.
    pub(crate) place: Option<Place>,
    /// It was told at the end of its time that nothing had gone out. Whoever asked relies on it that nothing will, so
    /// nothing does, whatever the clock says later: it may be set back, or be behind after a restart.
    pub(crate) late: bool,
    /// Another transaction took the place of its own, as deep as the request asks for. That is written here before the
    /// channel is let go, and from then on its own is never sent again, whatever becomes of the other one.
    pub(crate) given_up: bool,
    /// Why it failed or was given up; before that, why its round stopped.
    pub(crate) reason: Option<String>,
}

impl Entry {
    pub(crate) fn new(intent: Intent, now: u64) -> Entry {
        let place = match &intent {
            Intent::Mix(MixIntent {
                origin: Origin::Mixdepth { pit, mixdepth, .. },
                ..
            }) => Some(Place {
                pit: *pit,
                mixdepth: *mixdepth,
                coin: None,
                rounds: 0,
                next_unix: 0,
            }),
            _ => None,
        };
        Entry {
            intent,
            received_unix: now,
            state: State::Accepted,
            round: None,
            place,
            late: false,
            given_up: false,
            reason: None,
        }
    }

    /// Nothing more happens to the request.
    pub(crate) fn is_over(&self) -> bool {
        match self.state {
            State::Conflicted | State::Failed | State::Done => true,
            State::Confirmed => matches!(self.intent, Intent::Open(_)),
            State::Accepted | State::PendingChannel | State::Broadcast => false,
        }
    }

    /// The transaction of its round, once it may be out.
    pub(crate) fn tx(&self) -> Option<&Transaction> {
        self.round.as_ref().and_then(|round| round.tx.as_ref())
    }

    /// The coins that nobody else may take while the request is open, as far as its file tells: what its transaction
    /// that may be out spends, with what that pays this wallet, or else the one its next round spends.
    pub(crate) fn coins(&self) -> Vec<OutPoint> {
        if let Some(tx) = self.tx() {
            let spent = tx.input.iter().map(|input| input.previous_output);
            let kept = self.round.as_ref().and_then(|round| round.kept);
            return spent.chain(kept).collect();
        }
        let named = match &self.intent {
            Intent::Mix(MixIntent {
                origin: Origin::Coin(coin),
                ..
            }) => Some(*coin),
            _ => None,
        };
        let coin = self.place.and_then(|place| place.coin).or(named);
        coin.into_iter().collect()
    }

    /// Its round has left nothing behind: no channel that may be pending, and no transaction that may be out.
    pub(crate) fn left_nothing(&self) -> bool {
        self.funding().is_none() && self.tx().is_none()
    }

    /// How much of a day's limit it takes: one channel, or the rounds of a mix. What came to nothing takes none.
    fn weight(&self) -> u32 {
        match &self.intent {
            Intent::Open(_) => {
                u32::from(!(self.state == State::Failed && self.funding().is_none()))
            }
            Intent::Mix(mix) if !self.is_over() => mix.rounds,
            Intent::Mix(_) => {
                self.place.map_or(0, |place| place.rounds) + u32::from(self.tx().is_some())
            }
        }
    }

    /// The funding output, once the peer was asked to sign for one.
    pub(crate) fn funding(&self) -> Option<OutPoint> {
        self.round
            .as_ref()
            .and_then(|round| round.asked)
            .map(|(funding, _)| funding)
    }

    /// The status line of the contract. It carries all that is known by now, so whoever missed the lines before it
    /// misses nothing.
    pub(crate) fn line(&self) -> String {
        let mut line = json!({"intent_id": self.intent.id().as_str(), "state": self.state.name()});
        match &self.intent {
            Intent::Open(_) => self.tell_of_channel(&mut line),
            Intent::Mix(_) => self.tell_of_mix(&mut line),
        }
        if matches!(self.state, State::Failed | State::Conflicted)
            && let Some(reason) = &self.reason
        {
            line["reason"] = reason.as_str().into();
        }
        line.to_string()
    }

    fn tell_of_channel(&self, line: &mut Value) {
        if !matches!(self.state, State::Accepted | State::Failed)
            && let Some(funding) = self.funding()
        {
            line["funding_outpoint"] = funding.to_string().into();
        }
        if !matches!(self.state, State::Failed)
            && let Some(tx) = self.tx()
        {
            line["funding_tx"] = serialize_hex(tx).into();
        }
    }

    /// Which round it tells of, that round's transaction, and once no round is out, the mixdepth the coins are in.
    fn tell_of_mix(&self, line: &mut Value) {
        let confirmed = self.place.map_or(0, |place| place.rounds);
        let (round, txid) = match self.state {
            State::Accepted | State::PendingChannel => return,
            State::Broadcast | State::Conflicted => {
                (confirmed + 1, self.tx().map(Transaction::compute_txid))
            }
            State::Confirmed | State::Done => {
                let coin = self.place.and_then(|place| place.coin);
                (confirmed, coin.map(|coin| coin.txid))
            }
            // The round it stopped at, begun or not: every one before it is confirmed.
            State::Failed => (confirmed + 1, None),
        };
        line["round"] = round.into();
        if let Some(txid) = txid {
            line["txid"] = txid.to_string().into();
        }
        if self.state != State::Broadcast
            && let Some(place) = self.place
        {
            line["mixdepth"] = place.mixdepth.into();
        }
    }

    fn to_json(&self) -> Value {
        let mut entry = json!({
            "version": 1,
            "request": self.intent.to_json(),
            "received_unix": self.received_unix,
            "state": self.state.name(),
            "late": self.late,
            "given_up": self.given_up,
            "reason": self.reason,
        });
        let tx = |round: &Round| round.tx.as_ref().map(serialize_hex);
        let coin = |coin: Option<OutPoint>| coin.map(|coin| coin.to_string());
        entry["round"] = match (&self.round, &self.intent) {
            (None, _) => Value::Null,
            (Some(round), Intent::Open(_)) => json!({
                "from_height": round.from_height,
                "lnd": round.lnd,
                "asked": round.asked.map(|(funding, at)| json!({
                    "funding": funding.to_string(),
                    "unix": at,
                })),
                "tx": tx(round),
            }),
            (Some(round), Intent::Mix(_)) => json!({
                "from_height": round.from_height,
                "tx": tx(round),
                "kept": coin(round.kept),
            }),
        };
        if matches!(self.intent, Intent::Mix(_)) {
            entry["place"] = self.place.map_or(Value::Null, |place| {
                json!({
                    "pit": place.pit.prefix(),
                    "mixdepth": place.mixdepth,
                    "coin": coin(place.coin),
                    "rounds": place.rounds,
                    "next_unix": place.next_unix,
                })
            });
        }
        entry
    }

    /// The entry for `intent` in the rest of its file.
    fn of(intent: Intent, mut fields: Fields) -> Result<Entry, String> {
        let mixes = matches!(intent, Intent::Mix(_));
        let round = match fields.given("round")? {
            None => None,
            Some(round) => Some(Round::of(Fields::of(round)?, mixes)?),
        };
        let place = match mixes.then(|| fields.given("place")).transpose()?.flatten() {
            None => None,
            Some(place) => {
                let mut place = Fields::of(place)?;
                let read = Place {
                    pit: place.pit("pit")?,
                    mixdepth: place.small("mixdepth")?,
                    coin: optional_coin(&mut place, "coin")?,
                    rounds: place.small("rounds")?,
                    next_unix: place.number("next_unix")?,
                };
                place.end()?;
                Some(read)
            }
        };
        let reason = match fields.given("reason")? {
            None => None,
            Some(Value::String(reason)) => Some(reason),
            Some(_) => return Err("a malformed reason".into()),
        };
        let entry = Entry {
            intent,
            received_unix: fields.number("received_unix")?,
            state: State::named(&fields.text("state")?)?,
            round,
            place,
            late: fields.truth("late")?,
            given_up: fields.truth("given_up")?,
            reason,
        };
        fields.end()?;
        if !entry.is_sound() {
            return Err("its state does not go with what it tells of its round".into());
        }
        Ok(entry)
    }

    /// What must have happened by its state has, or the request would be run again, or followed by nobody.
    fn is_sound(&self) -> bool {
        let has_tx = self.tx().is_some();
        let given_up = match self.state {
            State::Broadcast => true,
            State::Conflicted => self.given_up,
            _ => !self.given_up,
        };
        given_up
            && match &self.intent {
                Intent::Open(_) => match self.state {
                    State::Accepted | State::Failed => !has_tx,
                    State::PendingChannel => self.funding().is_some() && !has_tx,
                    State::Broadcast | State::Confirmed | State::Conflicted => has_tx,
                    State::Done => false,
                },
                Intent::Mix(mix) => {
                    let (rounds, coin) = self.place.map_or((0, None), |p| (p.rounds, p.coin));
                    let placed = match &self.place {
                        Some(place) => place.follows_from(&mix.origin),
                        // Only one that starts from a coin has to find out where that is, before its first round.
                        None => matches!(mix.origin, Origin::Coin(_)) && self.round.is_none(),
                    };
                    placed
                        && match self.state {
                            State::Accepted => !has_tx && rounds == 0,
                            State::Broadcast | State::Conflicted => has_tx && rounds < mix.rounds,
                            State::Confirmed => {
                                !has_tx && coin.is_some() && (1..mix.rounds).contains(&rounds)
                            }
                            State::Done => {
                                self.round.is_none() && coin.is_some() && rounds == mix.rounds
                            }
                            State::Failed => !has_tx && rounds < mix.rounds,
                            State::PendingChannel => false,
                        }
                }
            }
    }
}

impl Round {
    /// A round of a mix (`mixes`) or a channel, from its part of a file.
    fn of(mut fields: Fields, mixes: bool) -> Result<Round, String> {
        let from_height = fields.small("from_height")?;
        let tx: Option<Transaction> = match fields.given("tx")? {
            None => None,
            Some(Value::String(hex)) => {
                Some(deserialize_hex(&hex).map_err(|_| "a malformed transaction")?)
            }
            Some(_) => return Err("a malformed transaction".into()),
        };
        let (mut lnd, mut asked, mut kept) = (None, None, None);
        if mixes {
            kept = optional_coin(&mut fields, "kept")?;
        } else {
            if let Some(peer) = fields.given("asked")? {
                let mut peer = Fields::of(peer)?;
                asked = Some((peer.coin("funding")?, peer.number("unix")?));
                peer.end()?;
            }
            lnd = match fields.given("lnd")? {
                None if asked.is_some() => {
                    return Err("a channel, and not which LND node has it".into());
                }
                None => None,
                Some(Value::String(lnd)) => Some(lnd),
                Some(_) => return Err("a malformed LND node".into()),
            };
        }
        fields.end()?;
        // The output it is about is one of its transaction's, if there is one yet.
        let paid = if mixes {
            kept
        } else {
            asked.map(|(funding, _)| funding)
        };
        let goes_together = match (&tx, paid) {
            (Some(tx), Some(paid)) => {
                paid.txid == tx.compute_txid() && (paid.vout as usize) < tx.output.len()
            }
            (Some(_), None) => false,
            (None, paid) => !mixes || paid.is_none(),
        };
        if !goes_together {
            return Err("a transaction that is not the round's".into());
        }
        Ok(Round {
            from_height,
            lnd,
            asked,
            tx,
            kept,
        })
    }
}

/// A coin that may be null, but not missing.
fn optional_coin(fields: &mut Fields, name: &str) -> Result<Option<OutPoint>, String> {
    match fields.given(name)? {
        None => Ok(None),
        Some(Value::String(coin)) => coin
            .parse()
            .map(Some)
            .map_err(|_| format!("`{name}` is <txid>:<vout>")),
        Some(_) => Err(format!("`{name}` is <txid>:<vout>")),
    }
}

/// A receiving address of the wallet's mixdepth 0 in `pit`, and its place among those.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnAddress {
    pub(crate) pit: Pit,
    pub(crate) index: u32,
    pub(crate) address: String,
}

/// An address that was made for a request.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Issued {
    own: OwnAddress,
    at_unix: u64,
}

/// What a file holds.
enum Kept {
    Rounds(Box<Entry>),
    Address(IntentId, Issued),
}

impl Kept {
    fn read(text: &str) -> Result<Kept, String> {
        let value = serde_json::from_str(text).map_err(|_| "not JSON".to_string())?;
        let mut fields = Fields::of(value)?;
        if fields.number("version")? != 1 {
            return Err("written by another version of vortexd".into());
        }
        match Request::of(fields.take("request")?).map_err(|refused| refused.why)? {
            Request::Rounds(intent) => {
                Entry::of(intent, fields).map(|entry| Kept::Rounds(Box::new(entry)))
            }
            Request::Address(id, pit) => {
                let address = fields.text("address")?;
                let index = fields.small("index")?;
                if index > MAX_INDEX {
                    return Err("no address has that `index`".into());
                }
                let at_unix = fields.number("received_unix")?;
                fields.end()?;
                // Its checksum holds: coins will be sent there.
                Address::<NetworkUnchecked>::from_str(&address)
                    .map_err(|_| "a malformed address")?;
                let own = OwnAddress {
                    pit,
                    index,
                    address,
                };
                Ok(Kept::Address(id, Issued { own, at_unix }))
            }
        }
    }
}

struct Inner {
    entries: BTreeMap<IntentId, Entry>,
    addresses: BTreeMap<IntentId, Issued>,
    /// The addresses that were made and could not be written down for sure. Nobody was told one. The disk may have it
    /// for its request, so no other gets it. The wallet has moved past it, so it counts like those that were told.
    untold: BTreeMap<IntentId, Issued>,
    /// The requests whose address is being made ([`Journal::making`]).
    making: BTreeSet<IntentId>,
    /// The requests whose last change could not be written for sure. The disk has them as they are here or with that
    /// change, and the daemon's next start would go by the disk. Until that is settled ([`Journal::settle`]), nobody is
    /// told a state of theirs, and no round starts.
    unsure: BTreeSet<IntentId>,
    /// The requests whose round left a channel and no transaction, and of which it has not been seen yet that there was
    /// none, or something says that there was one ([`Journal::checked`]). The same goes for these.
    unchecked: BTreeSet<IntentId>,
    /// The requests that are over, and of which what goes with the last word could not be done.
    unfinished: BTreeSet<IntentId>,
    /// The request whose round runs now.
    running: Option<IntentId>,
    /// Counts what changes, for whoever waits for something to.
    changes: u64,
}

impl Inner {
    /// Whether `id` was given with a request for an address, wherever that has come.
    fn has_address(&self, id: &IntentId) -> bool {
        self.addresses.contains_key(id) || self.untold.contains_key(id) || self.making.contains(id)
    }
}

/// Why a request was not taken on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    /// This daemon does not want it, and does not remember it: nothing runs under its id.
    Refused(String),
    /// Something may run, or run later, under its id.
    Unsure(String),
}

/// Why an `intent_id` that is in use is not taken again.
const OTHER_FIELDS: &str = "this `intent_id` was given with other fields";

/// Every request, on disk and in memory.
pub(crate) struct Journal {
    dir: PathBuf,
    /// Held for as long as this daemon runs, so that no second one works on the same wallet's requests.
    _lock: File,
    inner: Mutex<Inner>,
    changed: Condvar,
}

/// See [`Journal::making`].
pub(crate) struct Making<'a> {
    journal: &'a Journal,
    id: IntentId,
}

impl Drop for Making<'_> {
    fn drop(&mut self) {
        self.journal.inner().making.remove(&self.id);
    }
}

/// Where the requests on the wallet file `wallet` are kept.
fn dir_of(wallet: &Path) -> PathBuf {
    let mut dir = wallet.as_os_str().to_owned();
    dir.push(".intents");
    PathBuf::from(dir)
}

impl Journal {
    /// The requests kept beside `wallet`. One that cannot be read is an error, and the daemon does not start: it may
    /// tell of a channel.
    pub(crate) fn open(wallet: &Path) -> Result<Journal, String> {
        let dir = dir_of(wallet);
        let shown = |e: &dyn std::fmt::Display| format!("{}: {e}", dir.display());
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(shown(&e)),
            _ => {}
        }
        owner_only(&dir)?;
        let lock = files::open_plain(
            &dir.join("lock"),
            OpenOptions::new().write(true).create(true),
        )
        .map_err(|e| shown(&e))?;
        lock.try_lock()
            .map_err(|_| shown(&"another vortexd runs on this wallet"))?;
        // What is read below is told, and acted on. The last daemon may have stopped before the names of these files
        // had reached the disk: a power cut must not bring back what they held before.
        let beside = match wallet.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        for dir in [&dir, beside] {
            File::open(dir)
                .and_then(|dir| dir.sync_all())
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let (mut entries, mut addresses) = (BTreeMap::new(), BTreeMap::new());
        for file in std::fs::read_dir(&dir).map_err(|e| shown(&e))? {
            let path = file.map_err(|e| shown(&e))?.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            // `.json.new` is what a stop in the middle of a write leaves: the file it was to replace still holds.
            let Some(name) = name.strip_suffix(".json") else {
                continue;
            };
            let bad = |why: &str| format!("{}: {why}", path.display());
            let id: IntentId = name.parse().map_err(|_| bad("not named by an intent_id"))?;
            let file = files::open_plain(&path, OpenOptions::new().read(true))
                .map_err(|e| bad(&e.to_string()))?;
            let text = std::io::read_to_string(file).map_err(|e| bad(&e.to_string()))?;
            let named = match Kept::read(&text).map_err(|why| bad(&why))? {
                Kept::Rounds(entry) => {
                    let named = entry.intent.id().clone();
                    entries.insert(named.clone(), *entry);
                    named
                }
                Kept::Address(named, issued) => {
                    addresses.insert(named.clone(), issued);
                    named
                }
            };
            if named != id {
                return Err(bad("it holds another intent_id"));
            }
        }
        // A file that was put back would be older than what happened.
        let unchecked = entries
            .values()
            .filter(|e| !e.is_over() && e.funding().is_some() && e.tx().is_none());
        let unchecked = unchecked.map(|e| e.intent.id().clone()).collect();
        Ok(Journal {
            dir,
            _lock: lock,
            inner: Mutex::new(Inner {
                entries,
                addresses,
                untold: BTreeMap::new(),
                making: BTreeSet::new(),
                unsure: BTreeSet::new(),
                unchecked,
                unfinished: BTreeSet::new(),
                running: None,
                changes: 0,
            }),
            changed: Condvar::new(),
        })
    }

    /// Nothing leaves the entries half changed ([`Journal::put`]), so a thread that panicked did no harm.
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, id: &IntentId) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// `kept` in the file of `id`.
    fn write(&self, id: &IntentId, kept: &Value) -> Result<(), String> {
        let path = self.path(id);
        files::replace(&path, &format!("{kept}\n"))
            .map_err(|e| format!("{} could not be written: {e}", path.display()))
    }

    /// Something in `inner` is new: tell whoever waits for that.
    fn tell(&self, inner: &mut Inner) {
        inner.changes = inner.changes.wrapping_add(1);
        self.changed.notify_all();
    }

    /// `entry` on disk, then in memory. In between, if the request is over by that, `over` runs: nobody has heard of it
    /// yet. With an error it is unsure whether the disk has it. Here the request stays as it was, or, if it is a new
    /// one, as it was to be.
    fn put(
        &self,
        inner: &mut Inner,
        entry: Entry,
        over: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let id = entry.intent.id().clone();
        let written = self.write(&id, &entry.to_json());
        if written.is_ok() {
            if entry.is_over() && over().is_err() {
                inner.unfinished.insert(id.clone());
            }
            inner.unsure.remove(&id);
            inner.entries.insert(id, entry);
        } else {
            inner.entries.entry(id.clone()).or_insert(entry);
            inner.unsure.insert(id);
        }
        self.tell(inner);
        written
    }

    /// Write `id` again as it is here, if the disk may have it otherwise.
    pub(crate) fn settle(&self, id: &IntentId) -> Result<(), String> {
        let mut inner = self.inner();
        if !inner.unsure.contains(id) {
            return Ok(());
        }
        let entry = inner.entries.get(id).cloned().ok_or("no such request")?;
        let state = entry.state;
        self.put(&mut inner, entry, || Ok(()))?;
        drop(inner);
        warn(format_args!("{id}: {}", state.name()));
        Ok(())
    }

    /// The requests that are still to be settled.
    pub(crate) fn unsure(&self) -> Vec<IntentId> {
        self.inner().unsure.iter().cloned().collect()
    }

    /// The round of `id` left a channel and no transaction. Whether that is all there was (`clear`), as far as anything
    /// outside this journal can tell: if not, the file of `id` is older than what happened.
    pub(crate) fn checked(&self, id: &IntentId, clear: bool) {
        let mut inner = self.inner();
        let new = match clear {
            true => inner.unchecked.remove(id),
            false => inner.unchecked.insert(id.clone()),
        };
        if new {
            self.tell(&mut inner);
        }
    }

    /// Take on `intent`, unless the day's limit is used up or too many are open. One that is known is taken up where it
    /// is, if it is the same request.
    pub(crate) fn admit(
        &self,
        intent: Intent,
        limits: &Limits,
        now: u64,
    ) -> Result<(), NotAdmitted> {
        let mut inner = self.inner();
        let id = intent.id();
        let known = inner.entries.get(id);
        if known.is_some_and(|known| known.intent == intent) {
            return Ok(());
        }
        if known.is_some() || inner.has_address(id) {
            return Err(NotAdmitted::Unsure(OTHER_FIELDS.into()));
        }
        let entry = Entry::new(intent, now);
        let mixes = matches!(entry.intent, Intent::Mix(_));
        let alike = inner.entries.values();
        let alike = alike.filter(|e| matches!(e.intent, Intent::Mix(_)) == mixes);
        if alike.clone().filter(|e| !e.is_over()).count() >= MAX_OPEN {
            return Err(NotAdmitted::Refused(format!(
                "{MAX_OPEN} requests of this kind are open already"
            )));
        }
        let today = alike.filter(|e| now.saturating_sub(e.received_unix) < DAY);
        let used: u32 = today.map(Entry::weight).sum();
        let (limit, what) = if mixes {
            (limits.mix_rounds_per_day, "mix round(s)")
        } else {
            (limits.opens_per_day, "channel(s)")
        };
        if used.saturating_add(entry.weight()) > limit {
            return Err(NotAdmitted::Refused(format!(
                "this would go over this daemon's limit of {limit} {what} a day"
            )));
        }
        let id = entry.intent.id().clone();
        let written = self.put(&mut inner, entry, || Ok(()));
        drop(inner);
        match &written {
            Ok(()) => warn(format_args!("{id}: {}", State::Accepted.name())),
            Err(e) => warn(format_args!("{id}: {e}")),
        }
        // Not written for sure, it is taken on all the same, and runs once it is settled.
        written.map_err(NotAdmitted::Unsure)
    }

    /// The address that was handed out for `id`, or `None` when it may have a new one.
    pub(crate) fn address(
        &self,
        id: &IntentId,
        pit: Pit,
        now: u64,
    ) -> Result<Option<String>, String> {
        let inner = self.inner();
        match inner.addresses.get(id) {
            Some(known) if known.own.pit == pit => return Ok(Some(known.own.address.clone())),
            Some(_) => return Err(OTHER_FIELDS.into()),
            None if inner.entries.contains_key(id) => return Err(OTHER_FIELDS.into()),
            None => {}
        }
        let recent = |issued: &&Issued| now.saturating_sub(issued.at_unix) < DAY;
        match inner.untold.get(id) {
            Some(made) if made.own.pit != pit => return Err(OTHER_FIELDS.into()),
            // It counts already. One that was made longer ago is new to whoever is told today.
            Some(made) if recent(&made) => return Ok(None),
            _ => {}
        }
        let today = inner.addresses.values().chain(inner.untold.values());
        if today.filter(recent).count() >= ADDRESSES_PER_DAY {
            return Err(format!(
                "this daemon hands out {ADDRESSES_PER_DAY} addresses a day at most"
            ));
        }
        Ok(None)
    }

    /// An address is to be made for `id`, which can take a while: until the end of what this returns, no round gets the
    /// id. The address would be told to nobody then, and not count.
    pub(crate) fn making(&self, id: &IntentId) -> Making<'_> {
        self.inner().making.insert(id.clone());
        Making {
            journal: self,
            id: id.clone(),
        }
    }

    /// The address that was made for `id` before, but not told.
    pub(crate) fn untold(&self, id: &IntentId) -> Option<OwnAddress> {
        self.inner().untold.get(id).map(|made| made.own.clone())
    }

    /// The last one, in each pit, of the addresses that were made for requests.
    pub(crate) fn last_addresses(&self) -> Vec<OwnAddress> {
        let inner = self.inner();
        let mut last: Vec<OwnAddress> = Vec::new();
        for Issued { own, .. } in inner.addresses.values().chain(inner.untold.values()) {
            match last.iter_mut().find(|other| other.pit == own.pit) {
                Some(other) if other.index < own.index => *other = own.clone(),
                Some(_) => {}
                None => last.push(own.clone()),
            }
        }
        last
    }

    /// Write down that `own` is the address for `id`, before anybody is told.
    pub(crate) fn issue(&self, id: &IntentId, own: OwnAddress, now: u64) -> Result<(), String> {
        let mut inner = self.inner();
        if inner.entries.contains_key(id) || inner.addresses.contains_key(id) {
            return Err(OTHER_FIELDS.into());
        }
        let written = self.write(
            id,
            &json!({
                "version": 1,
                "request": Request::Address(id.clone(), own.pit).to_json(),
                "received_unix": now,
                "address": own.address,
                "index": own.index,
            }),
        );
        let issued = Issued { own, at_unix: now };
        if let Err(e) = written {
            inner.untold.insert(id.clone(), issued);
            return Err(e);
        }
        inner.untold.remove(id);
        inner.addresses.insert(id.clone(), issued);
        self.tell(&mut inner);
        Ok(())
    }

    /// Whether `id` names a request, or an address, told or not.
    pub(crate) fn knows(&self, id: &IntentId) -> bool {
        let inner = self.inner();
        inner.entries.contains_key(id) || inner.has_address(id)
    }

    pub(crate) fn get(&self, id: &IntentId) -> Option<Entry> {
        self.inner().entries.get(id).cloned()
    }

    /// Change the request `id`, unless `change` refuses to. Nobody is told anything about it meanwhile. With an error
    /// it has not changed, but if it was the writing that failed, it is unsure from then on.
    pub(crate) fn step(
        &self,
        id: &IntentId,
        change: impl FnOnce(&mut Entry) -> Result<(), String>,
    ) -> Result<(), String> {
        self.change(id, change, || Ok(()))
    }

    fn change(
        &self,
        id: &IntentId,
        change: impl FnOnce(&mut Entry) -> Result<(), String>,
        over: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let mut inner = self.inner();
        let mut entry = inner.entries.get(id).cloned().ok_or("no such request")?;
        let before = entry.state;
        change(&mut entry)?;
        let after = entry.state;
        self.put(&mut inner, entry, over)?;
        drop(inner);
        if after != before {
            warn(format_args!("{id}: {}", after.name()));
        }
        Ok(())
    }

    /// [`Journal::step`] for a change that nothing speaks against.
    pub(crate) fn update(
        &self,
        id: &IntentId,
        change: impl FnOnce(&mut Entry),
    ) -> Result<(), String> {
        self.update_and(id, change, || Ok(()))
    }

    /// [`Journal::update`]. If the request is over by that, `over` runs once this is on disk, and before anybody hears
    /// of it. If that fails, the request is among [`Journal::unfinished`] from then on.
    pub(crate) fn update_and(
        &self,
        id: &IntentId,
        change: impl FnOnce(&mut Entry),
        over: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let change = |entry: &mut Entry| {
            change(entry);
            Ok(())
        };
        self.change(id, change, over)
    }

    /// Run `act` unless the request `id` is over. Nothing ends it meanwhile, so what `act` does for the request is
    /// never done after its last word.
    pub(crate) fn while_open<T>(&self, id: &IntentId, act: impl FnOnce() -> T) -> Option<T> {
        let inner = self.inner();
        let open = inner.entries.get(id).is_some_and(|entry| !entry.is_over());
        open.then(act)
    }

    /// The requests that are over, and of which what goes with the last word is still to be done.
    pub(crate) fn unfinished(&self) -> Vec<IntentId> {
        self.inner().unfinished.iter().cloned().collect()
    }

    /// Now it has been done for `id`.
    pub(crate) fn has_finished(&self, id: &IntentId) {
        self.inner().unfinished.remove(id);
    }

    /// The requests that are over.
    pub(crate) fn finished(&self) -> Vec<IntentId> {
        let inner = self.inner();
        let over = inner.entries.values().filter(|entry| entry.is_over());
        over.map(|entry| entry.intent.id().clone()).collect()
    }

    /// The requests that wait for a round: channels first, since somebody waits at the other end of each, and then the
    /// oldest. None does while anything is unsure: there may be a transaction that is not known here, whose coins the
    /// round could take.
    pub(crate) fn waiting(&self) -> Vec<Entry> {
        let inner = self.inner();
        let mut waiting: Vec<Entry> = inner
            .entries
            .values()
            .filter(|e| e.round.is_none() && !e.is_over())
            .filter(|_| inner.unsure.is_empty() && inner.unchecked.is_empty())
            .cloned()
            .collect();
        waiting.sort_by_key(|e| (matches!(e.intent, Intent::Mix(_)), e.received_unix));
        waiting
    }

    /// Whether a channel waits for a round.
    pub(crate) fn channel_waits(&self) -> bool {
        let first = self.waiting().into_iter().next();
        first.is_some_and(|entry| matches!(entry.intent, Intent::Open(_)))
    }

    /// The round of `id` runs from here on, and nobody else looks after its request.
    pub(crate) fn runs(&self, id: &IntentId) {
        self.inner().running = Some(id.clone());
    }

    /// The round that ran is over: what is left of its request is anyone's to look after.
    pub(crate) fn ran(&self) {
        let mut inner = self.inner();
        inner.running = None;
        self.tell(&mut inner);
    }

    /// The requests somebody has to look after now: their round has started and is over, and they are not.
    pub(crate) fn to_follow(&self) -> Vec<Entry> {
        let inner = self.inner();
        inner
            .entries
            .values()
            .filter(|e| {
                e.round.is_some() && !e.is_over() && inner.running.as_ref() != Some(e.intent.id())
            })
            .cloned()
            .collect()
    }

    /// Counts the changes so far, for [`Journal::wait`].
    pub(crate) fn changes(&self) -> u64 {
        self.inner().changes
    }

    /// The requests that are not over and have coins at stake ([`Entry::coins`]), also the one whose round runs. Those
    /// with a transaction that may be out come first, since what it spends is theirs before it is anybody's who only
    /// waits for it, and then the oldest.
    pub(crate) fn at_stake(&self) -> Vec<Entry> {
        let inner = self.inner();
        let open = inner.entries.values().filter(|e| !e.is_over());
        let mut open: Vec<Entry> = open.filter(|e| !e.coins().is_empty()).cloned().collect();
        open.sort_by_key(|e| (e.tx().is_none(), e.received_unix));
        open
    }

    /// Wait until something has changed since `seen` was counted, at most `wait`.
    pub(crate) fn wait(&self, seen: u64, wait: Duration) {
        let _ = self
            .changed
            .wait_timeout_while(self.inner(), wait, |inner| inner.changes == seen)
            .unwrap_or_else(PoisonError::into_inner);
    }

    /// The status line of `id` once it is not `last`, and whether it is the last one; `None` when it still is `last`
    /// after `wait`. For a request that is unsure it is a line without a state, and the last one for now. `clock` is
    /// asked when a line is about to be told: see [`Entry::late`].
    pub(crate) fn line_after(
        &self,
        id: &IntentId,
        last: Option<&str>,
        wait: Duration,
        clock: impl Fn() -> u64,
    ) -> Option<(String, bool)> {
        let of = |inner: &mut Inner| {
            let mut entry = inner.entries.get(id)?.clone();
            let (line, ends) = (entry.line(), entry.is_over());
            let mut sure = !inner.unsure.contains(id) && !inner.unchecked.contains(id);
            if sure && Some(line.as_str()) == last {
                return None;
            }
            let open = !ends && !entry.late && entry.tx().is_none();
            if sure && open && clock() >= entry.intent.broadcast_by() {
                entry.late = true;
                sure = self.put(inner, entry, || Ok(())).is_ok();
            }
            if sure {
                return Some((line, ends));
            }
            let why = "it is not certain now how far this request has come: ask again";
            let line = json!({"intent_id": id.as_str(), "error": why});
            Some((line.to_string(), true))
        };
        let mut inner = self.inner();
        if let Some(line) = of(&mut inner) {
            return Some(line);
        }
        let (mut inner, _) = self
            .changed
            .wait_timeout(inner, wait)
            .unwrap_or_else(PoisonError::into_inner);
        of(&mut inner)
    }
}

/// `dir` is a directory of ours that nobody else can enter.
pub(crate) fn owner_only(dir: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(format!(
            "{} must be a directory of yours that nobody else can enter (mode 700)",
            dir.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Instant;

    use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
    use vortex_ng_core::bitcoin::{CompressedPublicKey, Network};

    use super::*;
    use crate::request::tests::{ID, MIX_ID, intent, limits, mix_example, remix_example, rounds};
    use crate::scan::tests::tx;

    /// A wallet file's path in a new directory.
    pub(crate) fn wallet(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vortexd-{name}-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir.join("wallet.json")
    }

    pub(crate) fn done(wallet: &Path) {
        let dir = wallet.parent().unwrap();
        // A thread of the test may still write a file there.
        let by = Instant::now() + Duration::from_secs(10);
        while let Err(e) = std::fs::remove_dir_all(dir)
            && dir.exists()
        {
            assert!(Instant::now() < by, "{}: {e}", dir.display());
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// While this is there, the file of `id` in the journal of `wallet` cannot be written.
    pub(crate) struct Stuck(PathBuf);

    impl Stuck {
        pub(crate) fn new(wallet: &Path, id: &IntentId) -> Stuck {
            let there = dir_of(wallet).join(format!("{id}.json.new"));
            std::fs::create_dir(&there).unwrap();
            Stuck(there)
        }
    }

    impl Drop for Stuck {
        fn drop(&mut self) {
            std::fs::remove_dir(&self.0).unwrap();
        }
    }

    /// The first line that whoever asks for `id` long before its deadline is told, and whether another one follows.
    pub(crate) fn told(journal: &Journal, id: &IntentId) -> (Value, bool) {
        told_at(journal, id, 0)
    }

    pub(crate) fn told_at(journal: &Journal, id: &IntentId, now: u64) -> (Value, bool) {
        let told = journal.line_after(id, None, Duration::ZERO, || now);
        let (line, ends) = told.unwrap();
        (serde_json::from_str(&line).unwrap(), !ends)
    }

    fn open() -> Intent {
        Intent::Open(intent())
    }

    /// [`open`] again, with an id that ends in `last`.
    pub(crate) fn other(last: char) -> Intent {
        named(open().to_json(), last)
    }

    /// `request` under an id that ends in `last`.
    fn named(mut request: Value, last: char) -> Intent {
        let mut id = request["intent_id"].as_str().unwrap().to_string();
        id.pop();
        id.push(last);
        request["intent_id"] = id.into();
        rounds(request)
    }

    fn output(tx: &Transaction) -> OutPoint {
        OutPoint {
            txid: tx.compute_txid(),
            vout: 0,
        }
    }

    type Step = Box<dyn FnOnce(&mut Entry)>;

    /// Take `steps` with `intent`, the daemon starting again after each, and find everything as it was. The file of its
    /// last step is then damaged by each of `damages`, and none of them may read as anything.
    fn step_by_step(name: &str, intent: Intent, steps: Vec<Step>, damages: &[fn(&mut Value)]) {
        let wallet = wallet(name);
        let id = intent.id().clone();
        Journal::open(&wallet)
            .unwrap()
            .admit(intent, &limits(1, 3), 1_000)
            .unwrap();
        for step in steps {
            let journal = Journal::open(&wallet).unwrap();
            journal.update(&id, step).unwrap();
            let held = journal.get(&id).unwrap();
            // Two daemons on one wallet would run its requests twice.
            assert!(Journal::open(&wallet).is_err());
            drop(journal);
            assert_eq!(Journal::open(&wallet).unwrap().get(&id), Some(held));
        }
        // What a stop in the middle of a write leaves changes nothing.
        let dir = dir_of(&wallet);
        std::fs::write(dir.join(format!("{id}.json.new")), "{\"ver").unwrap();
        assert!(Journal::open(&wallet).unwrap().get(&id).is_some());
        // A file that cannot be read, or that lost something, may tell of a channel or a round: the daemon does not
        // start.
        let path = dir.join(format!("{id}.json"));
        let whole: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for damage in damages {
            does_not_start(&wallet, &id, &whole, *damage);
        }
        std::fs::write(&path, whole.to_string()).unwrap();
        assert!(Journal::open(&wallet).is_ok());
        done(&wallet);
    }

    /// With `whole` in the file of `id` the daemon starts, and with that damaged by `damage` it does not.
    fn does_not_start(wallet: &Path, id: &IntentId, whole: &Value, damage: fn(&mut Value)) {
        let path = dir_of(wallet).join(format!("{id}.json"));
        std::fs::write(&path, whole.to_string()).unwrap();
        assert!(Journal::open(wallet).is_ok(), "{whole}");
        let mut damaged = whole.clone();
        damage(&mut damaged);
        assert_ne!(&damaged, whole);
        std::fs::write(&path, damaged.to_string()).unwrap();
        assert!(Journal::open(wallet).is_err(), "{damaged}");
    }

    fn lose(value: &mut Value, name: &str) {
        value.as_object_mut().unwrap().remove(name);
    }

    #[test]
    fn a_file_that_lost_something_stops_the_daemon_from_starting() {
        let wallet = wallet("damage");
        let id = open().id().clone();
        Journal::open(&wallet)
            .unwrap()
            .admit(open(), &limits(1, 0), 1_000)
            .unwrap();
        let mut entry = Entry::new(open(), 1_000);
        entry.round = Some(Round {
            lnd: Some("A".into()),
            asked: Some((output(&tx(&[1], 7)), 1_000)),
            ..Round::new(90)
        });
        let asked = entry.to_json();
        entry.state = State::PendingChannel;
        let pending = entry.to_json();
        entry.state = State::Broadcast;
        entry.round.as_mut().unwrap().tx = Some(tx(&[1], 7));
        let sent = entry.to_json();

        // Each may tell of a channel, or of a transaction that is out: what is missing must not read as "that did not
        // happen", nor may a request be followed by nobody.
        type Damage = fn(&mut Value);
        let always: [Damage; 10] = [
            |v| lose(v, "late"),
            |v| lose(v, "given_up"),
            |v| lose(&mut v["round"], "asked"),
            |v| lose(&mut v["round"], "lnd"),
            |v| v["round"]["lnd"] = Value::Null,
            |v| lose(&mut v["round"], "tx"),
            |v| lose(v, "round"),
            |v| v["version"] = 2.into(),
            |v| v["state"] = "sent".into(),
            |v| *v = json!({}),
        ];
        for whole in [&asked, &pending, &sent] {
            for damage in always {
                does_not_start(&wallet, &id, whole, damage);
            }
        }
        does_not_start(&wallet, &id, &pending, |v| {
            v["round"]["asked"] = Value::Null;
        });
        for whole in [&asked, &pending] {
            does_not_start(&wallet, &id, whole, |v| v["given_up"] = true.into());
        }
        let once_sent: [Damage; 7] = [
            // Its channel may still be there.
            |v| v["state"] = "conflicted".into(),
            |v| v["round"] = Value::Null,
            |v| v["round"]["tx"] = Value::Null,
            |v| v["round"]["tx"] = serialize_hex(&tx(&[2], 7)).into(),
            |v| v["state"] = "accepted".into(),
            |v| v["state"] = "pending_channel".into(),
            |v| v["state"] = "failed".into(),
        ];
        for damage in once_sent {
            does_not_start(&wallet, &id, &sent, damage);
        }
        // The README has a person write this if the channel of a transaction that was given up is lost: the request is
        // over then.
        let mut lost = sent.clone();
        lost["given_up"] = true.into();
        lost["state"] = "conflicted".into();
        lost["reason"] = "the channel is lost".into();
        let path = dir_of(&wallet).join(format!("{id}.json"));
        std::fs::write(&path, lost.to_string()).unwrap();
        let journal = Journal::open(&wallet).unwrap();
        let (line, more) = told(&journal, &id);
        assert_eq!(line["state"], "conflicted");
        assert_eq!(line["reason"], "the channel is lost");
        assert!(!more && journal.at_stake().is_empty() && journal.to_follow().is_empty());
        drop(journal);
        // A file under another request's name.
        let dir = dir_of(&wallet);
        std::fs::write(dir.join(format!("{id}.json")), sent.to_string()).unwrap();
        std::fs::rename(
            dir.join(format!("{id}.json")),
            dir.join(format!("{}.json", other('2').id())),
        )
        .unwrap();
        assert!(Journal::open(&wallet).is_err());
        done(&wallet);
    }

    #[test]
    fn what_could_not_be_written_is_not_told_until_it_is_settled() {
        let wallet = wallet("unsure");
        let journal = Journal::open(&wallet).unwrap();
        let (id, second) = (open().id().clone(), other('2').id().clone());
        journal.admit(open(), &limits(9, 0), 1_000).unwrap();
        let before = journal.get(&id);
        assert_eq!(told(&journal, &id).0["state"], "accepted");
        let stuck = Stuck::new(&wallet, &id);
        let fail = |e: &mut Entry| e.state = State::Failed;
        assert!(journal.update(&id, fail).is_err());
        assert_eq!(journal.get(&id), before);
        // The disk may have either: whoever asks is told no state, and is to ask again.
        let (line, more) = told(&journal, &id);
        assert!(line["error"].is_string() && line.get("state").is_none());
        assert!(!more);
        assert_eq!(journal.unsure(), std::slice::from_ref(&id));
        // A new request that could not be written is taken on all the same, since it may run after a restart.
        let stuck_too = Stuck::new(&wallet, &second);
        assert!(matches!(
            journal.admit(other('2'), &limits(9, 0), 1_001),
            Err(NotAdmitted::Unsure(_))
        ));
        assert_eq!(journal.get(&second).unwrap().state, State::Accepted);
        assert!(told(&journal, &second).0.get("state").is_none());
        assert!(journal.settle(&second).is_err());
        drop(stuck_too);

        // No round starts before all of it is settled.
        assert!(journal.waiting().is_empty());
        journal.settle(&second).unwrap();
        assert_eq!(told(&journal, &second).0["state"], "accepted");
        assert!(journal.waiting().is_empty());
        // The disk has the change that failed: it goes from there.
        let mut changed = before.clone().unwrap();
        fail(&mut changed);
        std::fs::write(journal.path(&id), changed.to_json().to_string()).unwrap();
        drop(stuck);
        let seen = journal.changes();
        journal.settle(&id).unwrap();
        assert_ne!(
            journal.changes(),
            seen,
            "whoever waits for a request to run"
        );
        assert_eq!(ids(&journal.waiting()), [&id, &second]);
        assert_eq!(told(&journal, &id).0["state"], "accepted");
        assert!(journal.unsure().is_empty());
        drop(journal);
        let journal = Journal::open(&wallet).unwrap();
        assert_eq!(journal.get(&id), before);
        assert_eq!(journal.get(&second).unwrap().state, State::Accepted);

        // A later change that is written settles it too, and one that is refused changes nothing.
        let stuck = Stuck::new(&wallet, &id);
        assert!(journal.update(&id, fail).is_err());
        drop(stuck);
        let refused = journal.step(&id, |e| {
            fail(e);
            Err("no".into())
        });
        assert_eq!((refused, journal.get(&id)), (Err("no".into()), before));
        assert_eq!(journal.unsure(), std::slice::from_ref(&id));
        journal.update(&id, fail).unwrap();
        assert!(journal.unsure().is_empty());
        assert_eq!(told(&journal, &id).0["state"], "failed");
        done(&wallet);
    }

    fn ids(entries: &[Entry]) -> Vec<&IntentId> {
        entries.iter().map(|entry| entry.intent.id()).collect()
    }

    #[test]
    fn what_a_stop_left_behind_is_checked_before_a_state_is_told_or_a_round_starts() {
        let wallet = wallet("unchecked");
        let journal = Journal::open(&wallet).unwrap();
        let (id, second) = (open().id().clone(), other('2').id().clone());
        journal.admit(open(), &limits(9, 0), 1_000).unwrap();
        let asked = Round {
            lnd: Some("A".into()),
            asked: Some((OutPoint::null(), 1_000)),
            ..Round::new(1)
        };
        journal.update(&id, |e| e.round = Some(asked)).unwrap();
        // This daemon ran the round: the journal has all there was.
        assert_eq!(told(&journal, &id).0["state"], "accepted");
        drop(journal);
        let journal = Journal::open(&wallet).unwrap();
        let untold = |id| {
            let (line, more) = told(&journal, id);
            line["error"].is_string() && line.get("state").is_none() && !more
        };
        assert!(untold(&id));
        journal.admit(other('2'), &limits(9, 0), 1_001).unwrap();
        assert_eq!(told(&journal, &second).0["state"], "accepted");
        assert!(journal.waiting().is_empty());
        // Something says that there was a transaction.
        journal.checked(&id, false);
        assert!(untold(&id) && journal.waiting().is_empty());
        let seen = journal.changes();
        journal.checked(&id, true);
        assert_ne!(
            journal.changes(),
            seen,
            "whoever waits for a request to run"
        );
        assert_eq!(ids(&journal.waiting()), [&second]);
        assert_eq!(told(&journal, &id).0["state"], "accepted");
        journal.checked(&id, false);
        assert!(untold(&id) && journal.waiting().is_empty());
        done(&wallet);
    }

    #[test]
    fn what_is_told_after_the_deadline_is_written_down_first() {
        let wallet = wallet("late");
        let journal = Journal::open(&wallet).unwrap();
        let (id, by) = (open().id().clone(), open().broadcast_by());
        journal.admit(open(), &limits(1, 3), 1_000).unwrap();
        let late = |journal: &Journal| journal.get(&id).unwrap().late;
        let (first, _) = told_at(&journal, &id, by - 1);
        assert!(!late(&journal));
        // Who has been told so already, and stays, is told nothing now.
        let again = journal.line_after(&id, Some(&first.to_string()), Duration::ZERO, || by);
        assert!(again.is_none() && !late(&journal));
        // It cannot be written down: then it is not told either.
        let stuck = Stuck::new(&wallet, &id);
        let (line, more) = told_at(&journal, &id, by);
        assert!(line["error"].is_string() && line.get("state").is_none());
        assert!(!more && !late(&journal));
        drop(stuck);
        journal.settle(&id).unwrap();
        assert_eq!(told_at(&journal, &id, by), (first, true));
        assert!(late(&journal));
        // Not even a restart with a clock that is behind makes it run.
        drop(journal);
        let journal = Journal::open(&wallet).unwrap();
        assert!(late(&journal));
        // What may be out, or is over, needs no such mark.
        for (state, has_one) in [(State::Broadcast, true), (State::Failed, false)] {
            journal
                .update(&id, |e| {
                    let funding = tx(&[1], 7);
                    e.late = false;
                    e.state = state;
                    e.round = Some(Round {
                        lnd: Some("A".into()),
                        asked: Some((output(&funding), 1_000)),
                        tx: has_one.then_some(funding),
                        ..Round::new(1)
                    });
                })
                .unwrap();
            assert_eq!(told_at(&journal, &id, u64::MAX).0["state"], state.name());
            assert!(!late(&journal));
        }
        // A mix that waits for its next round has no transaction that may be out either.
        let mix = rounds(mix_example());
        journal.admit(mix.clone(), &limits(1, 3), 1_000).unwrap();
        journal
            .update(mix.id(), |e| {
                placed(e, 1, &tx(&[1], 7));
                e.state = State::Confirmed;
            })
            .unwrap();
        let line = told_at(&journal, mix.id(), mix.broadcast_by()).0;
        assert_eq!(line["state"], "confirmed");
        assert!(journal.get(mix.id()).unwrap().late);
        done(&wallet);
    }

    #[test]
    fn the_oldest_request_runs_first_and_is_nobody_elses_while_it_does() {
        let wallet = wallet("order");
        let journal = Journal::open(&wallet).unwrap();
        for (intent, now) in [(other('2'), 1_001), (open(), 1_000), (other('3'), 1_002)] {
            journal.admit(intent, &limits(9, 0), now).unwrap();
        }
        let [first, second, third] = [open(), other('2'), other('3')].map(|i| i.id().clone());
        assert_eq!(ids(&journal.waiting()), [&first, &second, &third]);
        journal.runs(&first);
        journal
            .update(&first, |e| e.round = Some(Round::new(1)))
            .unwrap();
        assert!(journal.to_follow().is_empty());
        journal.ran();
        // Its round is over, but it is not: one that has started never runs again.
        assert_eq!(ids(&journal.to_follow()), [&first]);
        assert_eq!(ids(&journal.waiting()), [&second, &third]);
        let fail = |e: &mut Entry| e.state = State::Failed;
        journal.update(&first, fail).unwrap();
        assert!(journal.to_follow().is_empty());
        // One that is over before its round started has none.
        journal.update(&second, fail).unwrap();
        assert_eq!(ids(&journal.waiting()), [&third]);
        done(&wallet);
    }

    #[test]
    fn a_request_is_found_again_as_it_was_after_every_step() {
        let funding = output(&tx(&[1], 7));
        let steps: Vec<Step> = vec![
            Box::new(|e| e.round = Some(Round::new(90))),
            Box::new(|e| e.round.as_mut().unwrap().lnd = Some("A".into())),
            Box::new(move |e| e.round.as_mut().unwrap().asked = Some((funding, 1_000))),
            Box::new(|e| e.state = State::PendingChannel),
            Box::new(|e| {
                e.round.as_mut().unwrap().tx = Some(tx(&[1], 7));
                e.state = State::Broadcast;
            }),
            Box::new(|e| e.given_up = true),
            Box::new(|e| {
                e.state = State::Conflicted;
                e.reason = Some("a \"reason\"\nof two lines".into());
            }),
        ];
        step_by_step(
            "journal",
            open(),
            steps,
            &[
                |v| lose(v, "round"),
                |v| v["round"] = Value::Null,
                |v| v["round"]["tx"] = Value::Null,
                |v| v["round"]["asked"] = Value::Null,
                |v| v["state"] = "accepted".into(),
                |v| v["state"] = "failed".into(),
                |v| v["state"] = "pending_channel".into(),
                |v| v["state"] = "done".into(),
                |v| v["state"] = "confirmed".into(),
                |v| v["given_up"] = false.into(),
                |v| v["version"] = 2.into(),
                |v| *v = json!({}),
            ],
        );
    }

    /// The coin a mix starts from lies in mixdepth 2.
    fn found(e: &mut Entry, coin: OutPoint) {
        e.place = Some(Place {
            pit: Pit::Tr0,
            mixdepth: 2,
            coin: Some(coin),
            rounds: 0,
            next_unix: 0,
        });
    }

    /// `rounds` rounds of a mix are confirmed, the last one paid by `tx`.
    fn placed(e: &mut Entry, rounds: u32, tx: &Transaction) {
        e.place = Some(Place {
            pit: Pit::Tr0,
            mixdepth: rounds,
            coin: Some(output(tx)),
            rounds,
            next_unix: 2_000,
        });
        e.round = None;
    }

    #[test]
    fn a_mix_is_found_again_as_it_was_after_every_step() {
        let sent = |inputs: &'static [u8]| {
            move |e: &mut Entry| {
                let round = e.round.as_mut().unwrap();
                round.kept = Some(output(&tx(inputs, 7)));
                round.tx = Some(tx(inputs, 7));
                e.state = State::Broadcast;
            }
        };
        let steps: Vec<Step> = vec![
            Box::new(|e| e.round = Some(Round::new(90))),
            Box::new(sent(&[1])),
            Box::new(|e| {
                placed(e, 1, &tx(&[1], 7));
                e.state = State::Confirmed;
            }),
            Box::new(|e| e.round = Some(Round::new(96))),
            Box::new(sent(&[2])),
        ];
        step_by_step(
            "mix",
            rounds(mix_example()),
            steps,
            &[
                |v| lose(v, "place"),
                |v| v["place"] = Value::Null,
                |v| lose(&mut v["place"], "coin"),
                |v| v["place"]["rounds"] = 3.into(),
                // Not where one round from its mixdepth leads.
                |v| v["place"]["rounds"] = 2.into(),
                |v| v["place"]["mixdepth"] = 6.into(),
                |v| v["place"]["pit"] = "sw0".into(),
                |v| lose(&mut v["round"], "kept"),
                |v| v["round"]["kept"] = Value::Null,
                // Another transaction's output.
                |v| v["round"]["kept"] = v["place"]["coin"].clone(),
                |v| v["round"] = Value::Null,
                |v| v["state"] = "confirmed".into(),
                |v| v["state"] = "accepted".into(),
                |v| v["state"] = "failed".into(),
                |v| v["state"] = "pending_channel".into(),
            ],
        );
        // One that starts from a coin has to find it first.
        let coin = tx(&[1], 7).input[0].previous_output;
        let steps: Vec<Step> = vec![
            Box::new(|e| e.reason = None),
            Box::new(move |e| found(e, coin)),
            Box::new(|e| e.round = Some(Round::new(90))),
            Box::new(sent(&[1])),
            Box::new(|e| {
                placed(e, 1, &tx(&[1], 7));
                e.state = State::Done;
            }),
        ];
        step_by_step(
            "remix",
            rounds(remix_example()),
            steps,
            &[
                |v| v["place"] = Value::Null,
                |v| v["place"]["coin"] = Value::Null,
                |v| v["place"]["rounds"] = 0.into(),
                |v| v["state"] = "confirmed".into(),
            ],
        );
        // It starts from the coin that was named, and from no other.
        step_by_step(
            "found",
            rounds(remix_example()),
            vec![Box::new(move |e| found(e, coin))],
            &[|v| v["place"]["coin"] = output(&tx(&[1], 7)).to_string().into()],
        );
    }

    #[test]
    fn a_request_is_taken_on_once_and_within_the_days_limit() {
        let wallet = wallet("admit");
        let journal = Journal::open(&wallet).unwrap();
        let now = 1_000_000;
        journal.admit(open(), &limits(2, 0), now).unwrap();
        // The same again takes it up, even with the limit reached; with other fields it is another request.
        journal.admit(open(), &limits(1, 0), now).unwrap();
        let mut changed = open().to_json();
        changed["capacity_sat"] = 1.into();
        assert!(matches!(
            journal.admit(rounds(changed), &limits(9, 0), now),
            Err(NotAdmitted::Unsure(_))
        ));
        journal.admit(other('2'), &limits(2, 0), now).unwrap();
        let refused = |last, now| {
            matches!(
                journal.admit(other(last), &limits(2, 0), now),
                Err(NotAdmitted::Refused(_))
            )
        };
        assert!(refused('3', now));
        // One that failed before its peer was asked does not count, nor does yesterday's.
        journal
            .update(other('2').id(), |e| e.state = State::Failed)
            .unwrap();
        journal.admit(other('3'), &limits(2, 0), now).unwrap();
        assert!(refused('4', now));
        // One that failed once its peer had been asked may have cost that peer a channel: it counts.
        journal
            .update(other('3').id(), |e| {
                e.state = State::Failed;
                e.round = Some(Round {
                    lnd: Some("A".into()),
                    asked: Some((OutPoint::null(), now)),
                    ..Round::new(1)
                });
            })
            .unwrap();
        assert!(refused('4', now + DAY - 1));
        journal.admit(other('4'), &limits(2, 0), now + DAY).unwrap();
        done(&wallet);
    }

    #[test]
    fn only_so_many_channels_are_open_at_once() {
        let wallet = wallet("open");
        let journal = Journal::open(&wallet).unwrap();
        let most = limits(1_000, 0);
        for last in "0123456789abcdef".chars().take(MAX_OPEN) {
            journal.admit(other(last), &most, 1_000).unwrap();
        }
        let mut more = open().to_json();
        more["intent_id"] = "6f1c1a52-6a3e-4c0f-9d1e-2b7a90c4e8ff".into();
        let more = rounds(more);
        assert!(matches!(
            journal.admit(more.clone(), &most, 1_000),
            Err(NotAdmitted::Refused(why)) if why.contains("open already")
        ));
        journal
            .update(other('7').id(), |e| e.state = State::Failed)
            .unwrap();
        journal.admit(more, &most, 1_000).unwrap();
        done(&wallet);
    }

    #[test]
    fn mixes_have_a_limit_of_their_own_and_wait_behind_channels() {
        let wallet = wallet("mixes");
        let journal = Journal::open(&wallet).unwrap();
        let now = 1_000_000;
        let other = |last| named(mix_example(), last);
        let refused = |last, now| {
            matches!(
                journal.admit(other(last), &limits(1, 5), now),
                Err(NotAdmitted::Refused(_))
            )
        };
        journal.admit(other('1'), &limits(1, 5), now).unwrap();
        // Three rounds are asked for; three more would be six.
        assert!(refused('2', now));
        // It fails in its second round: the one that was out counts, those that never were do not.
        let id = other('1').id().clone();
        journal
            .update(&id, |e| {
                placed(e, 1, &tx(&[1], 7));
                e.round = Some(Round::new(90));
                e.state = State::Failed;
            })
            .unwrap();
        journal.admit(other('2'), &limits(1, 5), now).unwrap();
        assert!(refused('3', now));
        assert!(!refused('3', now + DAY));
        // A channel is none of theirs, and goes first however late it was asked for.
        journal.admit(open(), &limits(1, 0), now + DAY + 1).unwrap();
        let waiting: Vec<Intent> = journal.waiting().into_iter().map(|e| e.intent).collect();
        assert_eq!(waiting, [open(), other('2'), other('3')]);
        // Nothing is at stake for a mix that has no coin yet.
        assert!(journal.at_stake().is_empty());
        let id = other('2').id().clone();
        journal
            .update(&id, |e| {
                placed(e, 1, &tx(&[1], 7));
                e.state = State::Confirmed;
            })
            .unwrap();
        // Between two rounds its coin is, and while the next one runs. There is nothing to follow.
        assert_eq!(ids(&journal.at_stake()), [&id]);
        assert!(journal.to_follow().is_empty());
        journal.runs(&id);
        assert_eq!(ids(&journal.at_stake()), [&id]);
        journal.ran();
        // The coin that a request names is at stake from the start, but after what a transaction spends that may be
        // out.
        let named = named(remix_example(), '0');
        journal.admit(named.clone(), &limits(1, 9), now).unwrap();
        journal
            .update(open().id(), |e| {
                e.round = Some(Round {
                    lnd: Some("A".into()),
                    asked: Some((output(&tx(&[1], 7)), now)),
                    tx: Some(tx(&[1], 7)),
                    ..Round::new(90)
                });
                e.state = State::Broadcast;
            })
            .unwrap();
        let order: Vec<Intent> = journal.at_stake().into_iter().map(|e| e.intent).collect();
        assert_eq!(order, [open(), named, other('2')]);
        done(&wallet);
    }

    #[test]
    fn mixes_that_wait_take_no_channels_place() {
        let wallet = wallet("places");
        let journal = Journal::open(&wallet).unwrap();
        let mix = |n: usize| {
            let mut request = mix_example();
            request["intent_id"] = format!("0b9d7c1e-52f4-4a6b-8c3d-{n:012x}").into();
            journal.admit(rounds(request), &limits(1, 1_000), 1_000)
        };
        for n in 0..MAX_OPEN {
            mix(n).unwrap();
        }
        let full = mix(MAX_OPEN).unwrap_err();
        assert!(matches!(full, NotAdmitted::Refused(why) if why.contains("16 requests")));
        journal.admit(open(), &limits(1, 0), 1_000).unwrap();
        // One that is over makes room.
        let first = journal.waiting()[1].intent.id().clone();
        journal.update(&first, |e| e.state = State::Failed).unwrap();
        mix(MAX_OPEN).unwrap();
        done(&wallet);
    }

    #[test]
    fn the_last_word_is_on_disk_before_what_goes_with_it_and_told_after() {
        let wallet = wallet("last");
        let journal = Journal::open(&wallet).unwrap();
        journal.admit(open(), &limits(1, 0), 1_000).unwrap();
        let (id, before) = (open().id().clone(), journal.changes());
        let path = journal.path(&id);
        let state = || {
            let text = std::fs::read_to_string(&path).unwrap();
            serde_json::from_str::<Value>(&text).unwrap()["state"].clone()
        };
        let mut let_go = false;
        journal
            .update_and(&id, |_| {}, || panic!("it is not over"))
            .unwrap();
        let end = |e: &mut Entry| e.state = State::Failed;
        let stuck = Stuck::new(&wallet, &id);
        let unwritten = journal.update_and(&id, end, || panic!("it is not on the disk"));
        assert!(unwritten.is_err() && journal.finished().is_empty());
        assert_eq!(journal.while_open(&id, || ()), Some(()));
        drop(stuck);
        journal
            .update_and(&id, end, || {
                assert_eq!(state(), "failed");
                let_go = true;
                Err("the disk is full".into())
            })
            .unwrap();
        assert!(let_go && journal.changes() == before + 3);
        assert_eq!(journal.finished(), std::slice::from_ref(&id));
        // What went with it is still to be done.
        assert_eq!(journal.unfinished(), std::slice::from_ref(&id));
        journal.has_finished(&id);
        assert!(journal.unfinished().is_empty());
        assert_eq!(journal.while_open(&id, || ()), None);
        done(&wallet);
    }

    #[test]
    fn a_status_line_holds_what_is_known_by_then() {
        let transaction = tx(&[1], 7);
        let funding = output(&transaction);
        let mut entry = Entry::new(open(), 5);
        let line = |entry: &Entry| -> Value { serde_json::from_str(&entry.line()).unwrap() };
        assert_eq!(line(&entry), json!({"intent_id": ID, "state": "accepted"}));
        entry.round = Some(Round {
            lnd: Some("A".into()),
            asked: Some((funding, 5)),
            ..Round::new(1)
        });
        entry.state = State::PendingChannel;
        assert_eq!(
            line(&entry),
            json!({"intent_id": ID, "state": "pending_channel", "funding_outpoint": funding.to_string()})
        );
        // A reason is kept while it is open, and told once it is over.
        entry.reason = Some("the call failed".into());
        entry.round.as_mut().unwrap().tx = Some(transaction.clone());
        for state in [State::Broadcast, State::Confirmed] {
            entry.state = state;
            assert_eq!(
                line(&entry),
                json!({"intent_id": ID, "state": state.name(), "funding_outpoint": funding.to_string(),
                       "funding_tx": serialize_hex(&transaction)})
            );
        }
        entry.state = State::Conflicted;
        assert_eq!(line(&entry)["reason"], "the call failed");
        entry.state = State::Failed;
        assert_eq!(
            line(&entry),
            json!({"intent_id": ID, "state": "failed", "reason": "the call failed"})
        );
        // One line, whatever a reason holds.
        entry.reason = Some("two\nlines".into());
        assert!(!entry.line().contains('\n'));
    }

    #[test]
    fn a_mixs_line_says_which_round_and_where_the_coins_are() {
        let line = |entry: &Entry| -> Value { serde_json::from_str(&entry.line()).unwrap() };
        let mut entry = Entry::new(rounds(mix_example()), 5);
        let accepted = json!({"intent_id": MIX_ID, "state": "accepted"});
        assert_eq!(line(&entry), accepted);
        entry.round = Some(Round::new(1));
        assert_eq!(line(&entry), accepted, "a round that starts is no news");
        let (first, second) = (tx(&[1], 7), tx(&[2], 7));
        entry.round.as_mut().unwrap().tx = Some(first.clone());
        entry.state = State::Broadcast;
        let txid = first.compute_txid().to_string();
        assert_eq!(
            line(&entry),
            json!({"intent_id": MIX_ID, "state": "broadcast", "round": 1, "txid": txid})
        );
        placed(&mut entry, 1, &first);
        entry.state = State::Confirmed;
        let confirmed = json!({"intent_id": MIX_ID, "state": "confirmed", "round": 1, "txid": txid,
                               "mixdepth": 1});
        assert_eq!(line(&entry), confirmed);
        entry.round = Some(Round::new(9));
        assert_eq!(line(&entry), confirmed, "a round that starts is no news");
        // That round fails: the coins are where the one before it left them.
        entry.reason = Some("no makers".into());
        entry.state = State::Failed;
        let failed = json!({"intent_id": MIX_ID, "state": "failed", "round": 2, "mixdepth": 1,
                            "reason": "no makers"});
        assert_eq!(line(&entry), failed);
        let begun = entry.round.take();
        assert_eq!(line(&entry), failed, "nor could it start");
        entry.round = begun;
        entry.round.as_mut().unwrap().tx = Some(second.clone());
        entry.state = State::Conflicted;
        assert_eq!(
            line(&entry),
            json!({"intent_id": MIX_ID, "state": "conflicted", "round": 2,
                   "txid": second.compute_txid().to_string(), "mixdepth": 1, "reason": "no makers"})
        );
        placed(&mut entry, 3, &second);
        entry.state = State::Done;
        assert_eq!(
            line(&entry),
            json!({"intent_id": MIX_ID, "state": "done", "round": 3,
                   "txid": second.compute_txid().to_string(), "mixdepth": 3})
        );
        // Where a mix starts from is known once its coin is found, and told when it fails.
        let mut entry = Entry::new(rounds(remix_example()), 5);
        entry.state = State::Failed;
        assert_eq!(
            line(&entry),
            json!({"intent_id": MIX_ID, "state": "failed", "round": 1})
        );
        placed(&mut entry, 0, &first);
        assert_eq!(
            line(&entry),
            json!({"intent_id": MIX_ID, "state": "failed", "round": 1, "mixdepth": 0})
        );
    }

    /// The address in `pit` for the secret key `[7; 32]`, on a chain that is worth nothing.
    pub(crate) fn address_of(pit: Pit) -> String {
        let secp = Secp256k1::new();
        let key = SecretKey::from_slice(&[7; 32]).unwrap().public_key(&secp);
        let address = match pit {
            Pit::Sw0 => Address::p2wpkh(&CompressedPublicKey(key), Network::Regtest),
            _ => Address::p2tr(&secp, key.x_only_public_key().0, None, Network::Regtest),
        };
        address.to_string()
    }

    /// The same, as if it were the wallet's at `index`.
    pub(crate) fn own(pit: Pit, index: u32) -> OwnAddress {
        OwnAddress {
            pit,
            index,
            address: address_of(pit),
        }
    }

    #[test]
    fn an_address_told_a_day_after_it_was_made_is_one_of_that_days() {
        let wallet = wallet("next-day");
        let now = 1_000_000;
        let id =
            |n: usize| -> IntentId { format!("0b9d7c1e-52f4-4a6b-8c3d-{n:012x}").parse().unwrap() };
        let journal = Journal::open(&wallet).unwrap();
        let stuck = Stuck::new(&wallet, &id(0));
        assert!(journal.issue(&id(0), own(Pit::Tr0, 0), now).is_err());
        drop(stuck);
        for n in 1..=ADDRESSES_PER_DAY {
            let later = now + DAY;
            assert_eq!(journal.address(&id(n), Pit::Tr0, later), Ok(None));
            journal.issue(&id(n), own(Pit::Tr0, 1), later).unwrap();
        }
        assert!(journal.address(&id(0), Pit::Tr0, now + DAY).is_err());
        assert_eq!(journal.address(&id(0), Pit::Tr0, now + 2 * DAY), Ok(None));
        assert_eq!(journal.untold(&id(0)), Some(own(Pit::Tr0, 0)));
        done(&wallet);
    }

    #[test]
    fn an_address_is_written_down_and_stays_the_one_for_its_id() {
        let wallet = wallet("address");
        let now = 1_000_000;
        let id =
            |n: usize| -> IntentId { format!("0b9d7c1e-52f4-4a6b-8c3d-{n:012x}").parse().unwrap() };
        let journal = Journal::open(&wallet).unwrap();
        assert_eq!(journal.address(&id(1), Pit::Tr0, now), Ok(None));
        let address = address_of(Pit::Tr0);
        journal.issue(&id(1), own(Pit::Tr0, 7), now).unwrap();
        // Neither another address nor a round goes under the same id.
        assert!(journal.issue(&id(1), own(Pit::Tr0, 7), now).is_err());
        assert!(journal.address(&id(1), Pit::Sw0, now).is_err());
        let mut taken = mix_example();
        taken["intent_id"] = id(1).as_str().into();
        assert!(matches!(
            journal.admit(rounds(taken), &limits(1, 3), now),
            Err(NotAdmitted::Unsure(_))
        ));
        journal.admit(open(), &limits(1, 0), now).unwrap();
        assert!(journal.address(open().id(), Pit::Tr0, now).is_err());
        assert!(journal.issue(open().id(), own(Pit::Tr0, 7), now).is_err());
        assert!(journal.knows(&id(1)) && !journal.knows(&id(2)));
        // The daemon starts again.
        drop(journal);
        let journal = Journal::open(&wallet).unwrap();
        assert_eq!(
            journal.address(&id(1), Pit::Tr0, now),
            Ok(Some(address.clone()))
        );
        assert_eq!(journal.last_addresses(), [own(Pit::Tr0, 7)]);
        // One that cannot be written down counts like the others, and stays for its id.
        let stuck = Stuck::new(&wallet, &id(2));
        for _ in 0..2 {
            assert_eq!(journal.address(&id(2), Pit::Tr0, now), Ok(None));
            assert!(journal.issue(&id(2), own(Pit::Tr0, 9), now).is_err());
        }
        assert_eq!(journal.untold(&id(2)), Some(own(Pit::Tr0, 9)));
        assert!(journal.address(&id(2), Pit::Sw0, now).is_err());
        assert!(journal.knows(&id(2)));
        let round_under = |id: IntentId| {
            let mut taken = mix_example();
            taken["intent_id"] = id.as_str().into();
            journal.admit(rounds(taken), &limits(1, 9), now)
        };
        assert!(matches!(round_under(id(2)), Err(NotAdmitted::Unsure(_))));
        for n in 3..=ADDRESSES_PER_DAY {
            assert_eq!(journal.address(&id(n), Pit::Tr0, now), Ok(None));
            journal.issue(&id(n), own(Pit::Tr0, 8), now).unwrap();
        }
        assert_eq!(journal.last_addresses(), [own(Pit::Tr0, 9)]);
        assert!(journal.address(&id(99), Pit::Tr0, now).is_err());
        drop(stuck);
        assert_eq!(journal.address(&id(2), Pit::Tr0, now), Ok(None));
        journal.issue(&id(2), own(Pit::Tr0, 9), now).unwrap();
        assert_eq!(journal.untold(&id(2)), None);
        assert!(journal.address(&id(99), Pit::Tr0, now).is_err());
        assert!(journal.address(&id(1), Pit::Tr0, now).is_ok());
        assert_eq!(journal.address(&id(99), Pit::Tr0, now + DAY), Ok(None));
        // An id is taken from when its address is being made. If none comes of it, it is free again.
        let making = journal.making(&id(98));
        assert!(journal.knows(&id(98)));
        assert!(matches!(round_under(id(98)), Err(NotAdmitted::Unsure(_))));
        drop(making);
        round_under(id(98)).unwrap();
        // Coins would be sent to a damaged one: the daemon does not start.
        drop(journal);
        let path = dir_of(&wallet).join(format!("{}.json", id(1)));
        let whole = std::fs::read_to_string(&path).unwrap();
        let (rest, last) = address.split_at(address.len() - 1);
        let damaged = format!("{rest}{}", if last == "q" { "p" } else { "q" });
        for (whole_one, damaged) in [
            (address.as_str(), damaged.as_str()),
            (":7,", ":2147483648,"),
        ] {
            assert_eq!(whole.matches(whole_one).count(), 1, "{whole}");
            std::fs::write(&path, whole.replace(whole_one, damaged)).unwrap();
            assert!(Journal::open(&wallet).is_err());
        }
        done(&wallet);
    }
}
