//! What this daemon has been asked to do and how far each request has come, in `<wallet>.intents/`: one file for each,
//! written whole before the step it tells of. Whenever the daemon stops, the files say what may have happened, so that
//! a channel is let go only when its transaction can never confirm. What is told to whoever asked comes from here too,
//! and only once it is on the disk.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use vortex_ng_core::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use vortex_ng_core::bitcoin::{OutPoint, Transaction};
use vortex_ng_round::files;

use crate::request::{Fields, IntentId, OpenIntent};
use crate::warn;

/// Requests that may wait or run at once.
const MAX_OPEN: usize = 16;
const DAY: u64 = 24 * 3600;

/// How far a request has come, in the contract's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// Waiting for its round, or in it.
    Accepted,
    /// The node holds the channel pending: its peer has signed.
    PendingChannel,
    /// The funding transaction may be out. The channel stays until it confirms or can no longer.
    Broadcast,
    /// The funding transaction is in a block.
    Confirmed,
    /// Another transaction took one of its inputs, deep enough; the pending channel is gone.
    Conflicted,
    /// Nothing went out, and the node holds no channel for it.
    Failed,
}

const STATES: [(State, &str); 6] = [
    (State::Accepted, "accepted"),
    (State::PendingChannel, "pending_channel"),
    (State::Broadcast, "broadcast"),
    (State::Confirmed, "confirmed"),
    (State::Conflicted, "conflicted"),
    (State::Failed, "failed"),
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

    /// Nothing more happens to the request.
    pub(crate) fn is_final(self) -> bool {
        matches!(self, State::Confirmed | State::Conflicted | State::Failed)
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
}

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) intent: OpenIntent,
    pub(crate) received_unix: u64,
    pub(crate) state: State,
    pub(crate) round: Option<Round>,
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
    fn new(intent: OpenIntent, now: u64) -> Entry {
        Entry {
            intent,
            received_unix: now,
            state: State::Accepted,
            round: None,
            late: false,
            given_up: false,
            reason: None,
        }
    }

    /// Its signed transaction, once that may be out.
    fn tx(&self) -> Option<&Transaction> {
        self.round.as_ref().and_then(|round| round.tx.as_ref())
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
        let mut line = json!({"intent_id": self.intent.id.as_str(), "state": self.state.name()});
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
        if matches!(self.state, State::Failed | State::Conflicted)
            && let Some(reason) = &self.reason
        {
            line["reason"] = reason.as_str().into();
        }
        line.to_string()
    }

    fn to_json(&self) -> Value {
        json!({
            "version": 1,
            "request": self.intent.to_json(),
            "received_unix": self.received_unix,
            "state": self.state.name(),
            "late": self.late,
            "given_up": self.given_up,
            "reason": self.reason,
            "round": self.round.as_ref().map(|round| json!({
                "from_height": round.from_height,
                "lnd": round.lnd,
                "asked": round.asked.map(|(funding, at)| json!({
                    "funding": funding.to_string(),
                    "unix": at,
                })),
                "tx": round.tx.as_ref().map(serialize_hex),
            })),
        })
    }

    fn from_json(text: &str) -> Result<Entry, String> {
        let value = serde_json::from_str(text).map_err(|_| "not JSON".to_string())?;
        let mut fields = Fields::of(value)?;
        if fields.number("version")? != 1 {
            return Err("written by another version of vortexd".into());
        }
        let request = given(&mut fields, "request")?.ok_or("no request")?;
        let intent =
            OpenIntent::read(request.to_string().as_bytes()).map_err(|refused| refused.why)?;
        let round = match given(&mut fields, "round")? {
            None => None,
            Some(round) => {
                let mut round = Fields::of(round)?;
                let asked = match given(&mut round, "asked")? {
                    None => None,
                    Some(asked) => {
                        let mut asked = Fields::of(asked)?;
                        let funding = asked
                            .text("funding")?
                            .parse()
                            .map_err(|_| "a malformed outpoint")?;
                        let at = asked.number("unix")?;
                        asked.end()?;
                        Some((funding, at))
                    }
                };
                let tx: Option<Transaction> = match given(&mut round, "tx")? {
                    None => None,
                    Some(Value::String(hex)) => {
                        Some(deserialize_hex(&hex).map_err(|_| "a malformed transaction")?)
                    }
                    Some(_) => return Err("a malformed transaction".into()),
                };
                let from_height = round.small("from_height")?;
                let lnd = match given(&mut round, "lnd")? {
                    None if asked.is_some() => {
                        return Err("a channel, and not which LND node has it".into());
                    }
                    None => None,
                    Some(Value::String(lnd)) => Some(lnd),
                    Some(_) => return Err("a malformed LND node".into()),
                };
                round.end()?;
                if let Some(tx) = &tx
                    && asked.map(|(funding, _): (OutPoint, u64)| funding.txid)
                        != Some(tx.compute_txid())
                {
                    return Err("a transaction that is not the channel's".into());
                }
                Some(Round {
                    from_height,
                    lnd,
                    asked,
                    tx,
                })
            }
        };
        let reason = match given(&mut fields, "reason")? {
            None => None,
            Some(Value::String(reason)) => Some(reason),
            Some(_) => return Err("a malformed reason".into()),
        };
        let entry = Entry {
            intent,
            received_unix: fields.number("received_unix")?,
            state: State::named(&fields.text("state")?)?,
            round,
            late: fields.truth("late")?,
            given_up: fields.truth("given_up")?,
            reason,
        };
        fields.end()?;
        // What must have happened by then, or the request would be run again, or followed by nobody.
        let has_tx = entry.tx().is_some();
        let sound = match entry.state {
            State::Accepted | State::Failed => !has_tx && !entry.given_up,
            State::PendingChannel => entry.funding().is_some() && !has_tx && !entry.given_up,
            State::Broadcast => has_tx,
            State::Confirmed => has_tx && !entry.given_up,
            State::Conflicted => has_tx && entry.given_up,
        };
        if !sound {
            return Err("its state does not go with what it tells of its round".into());
        }
        Ok(entry)
    }
}

/// A field that may be null. It has to be there: one that is lost must not read as "this did not happen".
fn given(fields: &mut Fields, name: &str) -> Result<Option<Value>, String> {
    fields
        .take(name)
        .map(|value| Some(value).filter(|value| !value.is_null()))
}

struct Inner {
    entries: BTreeMap<IntentId, Entry>,
    /// The requests whose last change could not be written for sure. The disk has them as they are here or with that
    /// change, and the daemon's next start would go by the disk. Until that is settled ([`Journal::settle`]), nobody is
    /// told a state of theirs, and no round starts.
    unsure: BTreeSet<IntentId>,
    /// The requests whose round left a channel and no transaction, and of which it has not been seen yet that there was
    /// none, or something says that there was one ([`Journal::checked`]). The same goes for these.
    unchecked: BTreeSet<IntentId>,
    /// The request whose round runs now.
    running: Option<IntentId>,
}

/// Why a request was not taken on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    /// This daemon does not want it, and does not remember it: nothing runs under its id.
    Refused(String),
    /// Something may run, or run later, under its id.
    Unsure(String),
}

/// Every request, on disk and in memory.
pub(crate) struct Journal {
    dir: PathBuf,
    /// Held for as long as this daemon runs, so that no second one works on the same wallet's requests.
    _lock: File,
    inner: Mutex<Inner>,
    changed: Condvar,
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
        let mut entries = BTreeMap::new();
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
            let entry = Entry::from_json(&text).map_err(|why| bad(&why))?;
            if entry.intent.id != id {
                return Err(bad("it holds another intent_id"));
            }
            entries.insert(id, entry);
        }
        // A file that was put back would be older than what happened.
        let unchecked = entries
            .values()
            .filter(|e| !e.state.is_final() && e.funding().is_some() && e.tx().is_none());
        let unchecked = unchecked.map(|e| e.intent.id.clone()).collect();
        Ok(Journal {
            dir,
            _lock: lock,
            inner: Mutex::new(Inner {
                entries,
                unsure: BTreeSet::new(),
                unchecked,
                running: None,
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

    /// `entry` on disk, then in memory. In between, if the request is over by that, `over` runs: nobody has heard of it
    /// yet. With an error it is unsure whether the disk has it. Here the request stays as it was, or, if it is a new
    /// one, as it was to be.
    fn put(&self, inner: &mut Inner, entry: Entry, over: impl FnOnce()) -> Result<(), String> {
        let id = entry.intent.id.clone();
        let path = self.path(&id);
        let written = files::replace(&path, &format!("{}\n", entry.to_json()))
            .map_err(|e| format!("{} could not be written: {e}", path.display()));
        if written.is_ok() {
            if entry.state.is_final() {
                over();
            }
            inner.unsure.remove(&id);
            inner.entries.insert(id, entry);
        } else {
            inner.entries.entry(id.clone()).or_insert(entry);
            inner.unsure.insert(id);
        }
        self.changed.notify_all();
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
        self.put(&mut inner, entry, || {})?;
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
        if clear {
            inner.unchecked.remove(id);
        } else {
            inner.unchecked.insert(id.clone());
        }
        self.changed.notify_all();
    }

    /// Take on `intent`, unless `opens_per_day` have been taken on already or too many are open. One that is known is
    /// taken up where it is, if it is the same request.
    pub(crate) fn admit(
        &self,
        intent: OpenIntent,
        opens_per_day: u32,
        now: u64,
    ) -> Result<(), NotAdmitted> {
        let mut inner = self.inner();
        if let Some(known) = inner.entries.get(&intent.id) {
            if known.intent == intent {
                return Ok(());
            }
            return Err(NotAdmitted::Unsure(
                "this `intent_id` was given with other fields".into(),
            ));
        }
        let open = inner.entries.values().filter(|e| !e.state.is_final());
        if open.count() >= MAX_OPEN {
            return Err(NotAdmitted::Refused(format!(
                "{MAX_OPEN} requests are open already"
            )));
        }
        // One that failed before its peer was asked cost nobody a channel.
        let today = inner.entries.values().filter(|e| {
            now.saturating_sub(e.received_unix) < DAY
                && !(e.state == State::Failed && e.funding().is_none())
        });
        if today.count() >= opens_per_day as usize {
            return Err(NotAdmitted::Refused(format!(
                "this daemon's limit of {opens_per_day} channel(s) a day is reached"
            )));
        }
        let id = intent.id.clone();
        let written = self.put(&mut inner, Entry::new(intent, now), || {});
        drop(inner);
        match &written {
            Ok(()) => warn(format_args!("{id}: {}", State::Accepted.name())),
            Err(e) => warn(format_args!("{id}: {e}")),
        }
        // Not written for sure, it is taken on all the same, and runs once it is settled.
        written.map_err(NotAdmitted::Unsure)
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
        self.change(id, change, || {})
    }

    fn change(
        &self,
        id: &IntentId,
        change: impl FnOnce(&mut Entry) -> Result<(), String>,
        over: impl FnOnce(),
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
        self.update_and(id, change, || {})
    }

    /// [`Journal::update`]. If the request is over by that, `over` runs once this is on disk, and before anybody hears
    /// of it.
    pub(crate) fn update_and(
        &self,
        id: &IntentId,
        change: impl FnOnce(&mut Entry),
        over: impl FnOnce(),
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
        let open = inner
            .entries
            .get(id)
            .is_some_and(|entry| !entry.state.is_final());
        open.then(act)
    }

    /// Wait for a request whose round has not started, oldest first, and mark it as the one that runs. None runs while
    /// anything is unsure: there may be a transaction that is not known here, whose coins the round could take.
    pub(crate) fn next_to_run(&self) -> Entry {
        let mut inner = self.inner();
        loop {
            let next = inner
                .entries
                .values()
                .filter(|e| e.state == State::Accepted && e.round.is_none())
                .filter(|_| inner.unsure.is_empty() && inner.unchecked.is_empty())
                .min_by_key(|e| e.received_unix)
                .cloned();
            if let Some(entry) = next {
                inner.running = Some(entry.intent.id.clone());
                return entry;
            }
            inner = self
                .changed
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The round that ran is over: what is left of its request is anyone's to look after.
    pub(crate) fn ran(&self) {
        self.inner().running = None;
        self.changed.notify_all();
    }

    /// The requests whose round has started and is over, and that are not.
    pub(crate) fn to_follow(&self) -> Vec<Entry> {
        let inner = self.inner();
        inner
            .entries
            .values()
            .filter(|e| {
                e.round.is_some()
                    && !e.state.is_final()
                    && inner.running.as_ref() != Some(&e.intent.id)
            })
            .cloned()
            .collect()
    }

    /// The requests that are not over and have a transaction that may be out. The round of one may still run.
    pub(crate) fn sent(&self) -> Vec<Entry> {
        let inner = self.inner();
        let open = inner.entries.values().filter(|e| !e.state.is_final());
        open.filter(|e| e.tx().is_some()).cloned().collect()
    }

    /// Wait until something changes, at most `wait`.
    pub(crate) fn wait(&self, wait: Duration) {
        let _ = self
            .changed
            .wait_timeout(self.inner(), wait)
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
            let (line, ends) = (entry.line(), entry.state.is_final());
            let mut sure = !inner.unsure.contains(id) && !inner.unchecked.contains(id);
            if sure && Some(line.as_str()) == last {
                return None;
            }
            let open = !ends && !entry.late && entry.tx().is_none();
            if sure && open && clock() >= entry.intent.broadcast_by() {
                entry.late = true;
                sure = self.put(inner, entry, || {}).is_ok();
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
    use std::sync::Arc;

    use super::*;
    use crate::request::tests::{ID, intent};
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
        std::fs::remove_dir_all(wallet.parent().unwrap()).unwrap();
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

    /// [`intent`] again, with an id that ends in `last`.
    pub(crate) fn other(last: char) -> OpenIntent {
        let mut id = ID.to_string();
        id.pop();
        id.push(last);
        OpenIntent {
            id: id.parse().unwrap(),
            ..intent()
        }
    }

    #[test]
    fn a_request_is_found_again_as_it_was_after_every_step() {
        let wallet = wallet("journal");
        let id = intent().id;
        let funding = OutPoint {
            txid: tx(&[1], 7).compute_txid(),
            vout: 0,
        };
        type Step = Box<dyn FnOnce(&mut Entry)>;
        let steps: Vec<Step> = vec![
            Box::new(|e| {
                e.round = Some(Round {
                    from_height: 90,
                    lnd: None,
                    asked: None,
                    tx: None,
                });
            }),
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
        Journal::open(&wallet)
            .unwrap()
            .admit(intent(), 1, 1_000)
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
        std::fs::write(dir.join(format!("{ID}.json.new")), "{\"ver").unwrap();
        assert!(Journal::open(&wallet).unwrap().get(&id).is_some());
        done(&wallet);
    }

    #[test]
    fn a_file_that_lost_something_stops_the_daemon_from_starting() {
        let wallet = wallet("damage");
        let transaction = tx(&[1], 7);
        let funding = OutPoint {
            txid: transaction.compute_txid(),
            vout: 0,
        };
        let journal = Journal::open(&wallet).unwrap();
        journal.admit(intent(), 1, 1_000).unwrap();
        drop(journal);
        let path = dir_of(&wallet).join(format!("{ID}.json"));
        let mut entry = Entry::new(intent(), 1_000);
        entry.round = Some(Round {
            from_height: 90,
            lnd: Some("A".into()),
            asked: Some((funding, 1_000)),
            tx: None,
        });
        let asked = entry.to_json();
        entry.state = State::PendingChannel;
        let pending = entry.to_json();
        entry.state = State::Broadcast;
        entry.round.as_mut().unwrap().tx = Some(transaction);
        let sent = entry.to_json();

        // Each may tell of a channel, or of a transaction that is out: what is missing must not read as "that did not
        // happen", nor may a request be followed by nobody.
        type Damage = fn(&mut Value);
        let lose = |whole: &Value, change: Damage| {
            std::fs::write(&path, whole.to_string()).unwrap();
            assert!(Journal::open(&wallet).is_ok(), "{whole}");
            let mut damaged = whole.clone();
            change(&mut damaged);
            assert_ne!(&damaged, whole);
            std::fs::write(&path, damaged.to_string()).unwrap();
            assert!(Journal::open(&wallet).is_err(), "{damaged}");
        };
        let loses: [Damage; 6] = [
            |v| drop(v.as_object_mut().unwrap().remove("late")),
            |v| drop(v.as_object_mut().unwrap().remove("given_up")),
            |v| drop(v["round"].as_object_mut().unwrap().remove("asked")),
            |v| drop(v["round"].as_object_mut().unwrap().remove("lnd")),
            |v| drop(v["round"].as_object_mut().unwrap().remove("tx")),
            |v| drop(v.as_object_mut().unwrap().remove("round")),
        ];
        for whole in [&asked, &pending, &sent] {
            for change in loses {
                lose(whole, change);
            }
            lose(whole, |v| v["round"]["lnd"] = Value::Null);
            lose(whole, |v| v["version"] = 2.into());
            lose(whole, |v| v["state"] = "sent".into());
            lose(whole, |v| *v = json!({}));
        }
        lose(&pending, |v| v["round"]["asked"] = Value::Null);
        for whole in [&asked, &pending] {
            lose(whole, |v| v["given_up"] = true.into());
        }
        lose(&sent, |v| v["state"] = "conflicted".into());
        let mut given_up = sent.clone();
        given_up["given_up"] = true.into();
        lose(&given_up, |v| v["state"] = "confirmed".into());
        // The README has a person write this if the channel of such a transaction is lost: the request is over then.
        given_up["state"] = "conflicted".into();
        given_up["reason"] = "the channel is lost".into();
        std::fs::write(&path, given_up.to_string()).unwrap();
        let journal = Journal::open(&wallet).unwrap();
        let (line, more) = told(&journal, &intent().id);
        assert_eq!(line["state"], "conflicted");
        assert_eq!(line["reason"], "the channel is lost");
        assert!(!more && journal.sent().is_empty() && journal.to_follow().is_empty());
        drop(journal);
        for change in [
            |v: &mut Value| v["round"] = Value::Null,
            |v: &mut Value| v["round"]["tx"] = Value::Null,
            |v: &mut Value| v["round"]["tx"] = serialize_hex(&tx(&[2], 7)).into(),
            |v: &mut Value| v["state"] = "accepted".into(),
            |v: &mut Value| v["state"] = "pending_channel".into(),
            |v: &mut Value| v["state"] = "failed".into(),
        ] {
            lose(&sent, change);
        }
        // A file under another request's name.
        std::fs::write(&path, sent.to_string()).unwrap();
        std::fs::rename(
            &path,
            dir_of(&wallet).join(format!("{}.json", other('2').id)),
        )
        .unwrap();
        assert!(Journal::open(&wallet).is_err());
        done(&wallet);
    }

    #[test]
    fn what_could_not_be_written_is_not_told_until_it_is_settled() {
        let wallet = wallet("unsure");
        let journal = Journal::open(&wallet).unwrap();
        let (id, second) = (intent().id, other('2').id);
        journal.admit(intent(), 9, 1_000).unwrap();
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
            journal.admit(other('2'), 9, 1_001),
            Err(NotAdmitted::Unsure(_))
        ));
        assert_eq!(journal.get(&second).unwrap().state, State::Accepted);
        assert!(told(&journal, &second).0.get("state").is_none());
        assert!(journal.settle(&second).is_err());
        drop(stuck_too);

        // No round starts before all of it is settled: that of the first would be next.
        let journal = Arc::new(journal);
        let (tell, next) = std::sync::mpsc::channel();
        let runs = Arc::clone(&journal);
        let round = std::thread::spawn(move || tell.send(runs.next_to_run().intent.id).unwrap());
        let quiet = Duration::from_millis(200);
        assert!(next.recv_timeout(quiet).is_err());
        journal.settle(&second).unwrap();
        assert_eq!(told(&journal, &second).0["state"], "accepted");
        assert!(next.recv_timeout(quiet).is_err());
        // The disk has the change that failed: it goes from there.
        let mut changed = before.clone().unwrap();
        fail(&mut changed);
        std::fs::write(journal.path(&id), changed.to_json().to_string()).unwrap();
        drop(stuck);
        journal.settle(&id).unwrap();
        assert_eq!(next.recv_timeout(Duration::from_secs(20)).unwrap(), id);
        round.join().unwrap();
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

    #[test]
    fn what_a_stop_left_behind_is_checked_before_a_state_is_told_or_a_round_starts() {
        let wallet = wallet("unchecked");
        let journal = Journal::open(&wallet).unwrap();
        let (id, second) = (intent().id, other('2').id);
        journal.admit(intent(), 9, 1_000).unwrap();
        let asked = Round {
            from_height: 1,
            lnd: Some("A".into()),
            asked: Some((OutPoint::null(), 1_000)),
            tx: None,
        };
        journal.update(&id, |e| e.round = Some(asked)).unwrap();
        // This daemon ran the round: the journal has all there was.
        assert_eq!(told(&journal, &id).0["state"], "accepted");
        drop(journal);
        let journal = Arc::new(Journal::open(&wallet).unwrap());
        let untold = |id| {
            let (line, more) = told(&journal, id);
            line["error"].is_string() && line.get("state").is_none() && !more
        };
        assert!(untold(&id));
        journal.admit(other('2'), 9, 1_001).unwrap();
        assert_eq!(told(&journal, &second).0["state"], "accepted");
        let (tell, next) = std::sync::mpsc::channel();
        let rounds = Arc::clone(&journal);
        std::thread::spawn(move || tell.send(rounds.next_to_run().intent.id));
        let quiet = Duration::from_millis(200);
        assert!(next.recv_timeout(quiet).is_err());
        // Something says that there was a transaction.
        journal.checked(&id, false);
        assert!(untold(&id));
        assert!(next.recv_timeout(quiet).is_err());
        journal.checked(&id, true);
        assert_eq!(next.recv_timeout(Duration::from_secs(20)), Ok(second));
        assert_eq!(told(&journal, &id).0["state"], "accepted");
        journal.checked(&id, false);
        assert!(untold(&id));
        done(&wallet);
    }

    #[test]
    fn what_is_told_after_the_deadline_is_written_down_first() {
        let wallet = wallet("late");
        let journal = Journal::open(&wallet).unwrap();
        let (id, by) = (intent().id, intent().broadcast_by());
        journal.admit(intent(), 1, 1_000).unwrap();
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
                        from_height: 1,
                        lnd: Some("A".into()),
                        asked: Some((OutPoint::new(funding.compute_txid(), 0), 1_000)),
                        tx: has_one.then_some(funding),
                    });
                })
                .unwrap();
            assert_eq!(told_at(&journal, &id, u64::MAX).0["state"], state.name());
            assert!(!late(&journal));
        }
        done(&wallet);
    }

    #[test]
    fn the_oldest_request_runs_first_and_is_nobody_elses_while_it_does() {
        let wallet = wallet("order");
        let journal = Journal::open(&wallet).unwrap();
        let round = |e: &mut Entry| {
            e.round = Some(Round {
                from_height: 1,
                lnd: Some("A".into()),
                asked: None,
                tx: None,
            });
        };
        journal.admit(other('2'), 9, 1_001).unwrap();
        journal.admit(intent(), 9, 1_000).unwrap();
        journal.admit(other('3'), 9, 1_002).unwrap();
        for (last, id) in [
            (false, intent().id),
            (false, other('2').id),
            (true, other('3').id),
        ] {
            assert_eq!(journal.next_to_run().intent.id, id);
            journal.update(&id, round).unwrap();
            let open = |journal: &Journal| journal.to_follow().iter().any(|e| e.intent.id == id);
            assert!(!open(&journal));
            journal.ran();
            // Its round is over, but it is not: one that has started never runs again.
            assert!(open(&journal));
            if last {
                journal.update(&id, |e| e.state = State::Failed).unwrap();
                assert!(!open(&journal));
            }
        }
        // One that is over before its round started has none.
        journal.admit(other('4'), 9, 1_003).unwrap();
        journal.admit(other('5'), 9, 1_004).unwrap();
        journal
            .update(&other('4').id, |e| e.state = State::Failed)
            .unwrap();
        assert_eq!(journal.next_to_run().intent.id, other('5').id);
        done(&wallet);
    }

    #[test]
    fn a_request_is_taken_on_once_and_within_the_days_limit() {
        let wallet = wallet("admit");
        let journal = Journal::open(&wallet).unwrap();
        let now = 1_000_000;
        journal.admit(intent(), 2, now).unwrap();
        // The same again takes it up, even with the limit reached; with other fields it is another request.
        journal.admit(intent(), 1, now).unwrap();
        let changed = OpenIntent {
            capacity_sat: 1,
            ..intent()
        };
        assert!(matches!(
            journal.admit(changed, 9, now),
            Err(NotAdmitted::Unsure(_))
        ));
        journal.admit(other('2'), 2, now).unwrap();
        let refused = |last, now| {
            matches!(
                journal.admit(other(last), 2, now),
                Err(NotAdmitted::Refused(_))
            )
        };
        assert!(refused('3', now));
        // One that failed before its peer was asked does not count, nor does yesterday's.
        journal
            .update(&other('2').id, |e| e.state = State::Failed)
            .unwrap();
        journal.admit(other('3'), 2, now).unwrap();
        assert!(refused('4', now));
        // One that failed once its peer had been asked may have cost that peer a channel: it counts.
        journal
            .update(&other('3').id, |e| {
                e.state = State::Failed;
                e.round = Some(Round {
                    from_height: 1,
                    lnd: Some("A".into()),
                    asked: Some((OutPoint::null(), now)),
                    tx: None,
                });
            })
            .unwrap();
        assert!(refused('4', now + DAY - 1));
        journal.admit(other('4'), 2, now + DAY).unwrap();
        done(&wallet);
    }

    #[test]
    fn only_so_many_requests_are_open_at_once() {
        let wallet = wallet("open");
        let journal = Journal::open(&wallet).unwrap();
        let mut ids = "0123456789abcdef".chars().map(other);
        for intent in ids.by_ref().take(MAX_OPEN) {
            journal.admit(intent, 1000, 1_000).unwrap();
        }
        let mut more = intent();
        more.id = "6f1c1a52-6a3e-4c0f-9d1e-2b7a90c4e8ff".parse().unwrap();
        assert!(matches!(
            journal.admit(more.clone(), 1000, 1_000),
            Err(NotAdmitted::Refused(why)) if why.contains("open already")
        ));
        journal
            .update(&other('7').id, |e| e.state = State::Failed)
            .unwrap();
        journal.admit(more, 1000, 1_000).unwrap();
        done(&wallet);
    }

    #[test]
    fn the_last_word_is_on_disk_before_what_goes_with_it_and_told_after() {
        let wallet = wallet("last");
        let journal = Journal::open(&wallet).unwrap();
        journal.admit(intent(), 1, 1_000).unwrap();
        let id = intent().id;
        let path = journal.path(&id);
        let state = || {
            let text = std::fs::read_to_string(&path).unwrap();
            serde_json::from_str::<Value>(&text).unwrap()["state"].clone()
        };
        journal
            .update_and(&id, |_| {}, || panic!("it is not over"))
            .unwrap();
        let end = |e: &mut Entry| e.state = State::Failed;
        let stuck = Stuck::new(&wallet, &id);
        let unwritten = journal.update_and(&id, end, || panic!("it is not on the disk"));
        assert!(unwritten.is_err());
        assert_eq!(journal.while_open(&id, || ()), Some(()));
        drop(stuck);
        let mut let_go = false;
        journal
            .update_and(&id, end, || {
                assert_eq!(state(), "failed");
                let_go = true;
            })
            .unwrap();
        assert!(let_go);
        assert_eq!(journal.while_open(&id, || ()), None);
        done(&wallet);
    }

    #[test]
    fn a_status_line_holds_what_is_known_by_then() {
        let transaction = tx(&[1], 7);
        let funding = OutPoint {
            txid: transaction.compute_txid(),
            vout: 0,
        };
        let mut entry = Entry::new(intent(), 5);
        let line = |entry: &Entry| -> Value { serde_json::from_str(&entry.line()).unwrap() };
        assert_eq!(line(&entry), json!({"intent_id": ID, "state": "accepted"}));
        entry.round = Some(Round {
            from_height: 1,
            lnd: Some("A".into()),
            asked: Some((funding, 5)),
            tx: None,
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
}
