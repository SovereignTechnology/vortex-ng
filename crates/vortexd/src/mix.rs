//! When the next round of a mix starts, and what it spends: only what the round before it paid, as deep as makers want
//! it, and only while there is time for a whole round. A mix that waits takes nothing from other requests: it is looked
//! at now and then, and its rounds run between theirs.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use vortex_ng_chain::{CoreRpc, Utxo};
use vortex_ng_core::bitcoin::constants::COINBASE_MATURITY;
use vortex_ng_core::bitcoin::{OutPoint, Script};
use vortex_ng_core::offer::Pit;
use vortex_ng_round::coins::{mixdepth_of, open_pit_wallet, to_sweep};
use vortex_ng_round::mix::DEPTH;
use vortex_ng_round::round::last_start;
use vortex_ng_wallet::file::WalletFile;

use crate::journal::{Entry, Place};
use crate::request::{IntentId, MixIntent, Origin};
use crate::text;
use crate::work::claims_of;

/// Why a mix failed whose time ran out before its last round could start: the contract's own word for it.
pub(crate) const DEADLINE: &str = "deadline";
/// How long a mix goes on looking for what it is to start from when its Bitcoin node does not have it. What a channel's
/// close pays may not have reached the node yet, and what a block held is gone for a while when that block is replaced.
const LOOKS_FOR: Duration = Duration::from_secs(3600);
/// How often the coins of a mixdepth are listed again while none of those listed before can be swept. The whole wallet
/// is read from the chain for that.
const LISTS_AGAIN: Duration = Duration::from_secs(600);
/// Why neither a mix goes on nor an address is given out for now.
pub(crate) const BEHIND: &str = "the Bitcoin node is still reading blocks";

/// What a mix asks before a round.
pub(crate) trait Coins {
    /// `coin` as the Bitcoin node has it; `None` when it is spent there (its mempool counts), or unknown.
    fn utxo(&self, coin: &OutPoint) -> Result<Option<Utxo>, String>;
    /// Whether that node has all of the chain it knows of: before that, it may not know a coin yet, a maker's included.
    fn caught_up(&self) -> Result<bool, String>;
    /// The coins that other commands on the wallet hold, or other requests than `id` here.
    fn held_by_others(&self, id: &IntentId) -> Result<HashSet<OutPoint>, String>;
    /// The coins of `mixdepth` that a sweep could take, however deep they are, and whoever holds them.
    fn to_sweep(&self, pit: Pit, mixdepth: u32) -> Result<Vec<OutPoint>, String>;
    /// The pit and the mixdepth `coin`, which pays `script`, lies in; `None` when it is not the wallet's.
    fn find(&self, coin: &OutPoint, script: &Script) -> Result<Option<(Pit, u32)>, String>;
    /// How long the daemon has run: what counts while something is looked for, since the clock may be put right
    /// meanwhile.
    fn up(&self) -> Duration;
}

/// The wallet file itself and the Bitcoin node, if that answers.
pub(crate) struct Live<'a> {
    pub(crate) wallet: &'a Path,
    pub(crate) file: &'a WalletFile,
    pub(crate) chain: &'a Result<CoreRpc, String>,
    /// When the daemon started.
    pub(crate) started: Instant,
}

impl Live<'_> {
    fn chain(&self) -> Result<&CoreRpc, String> {
        self.chain.as_ref().map_err(Clone::clone)
    }
}

fn node(why: impl std::fmt::Display) -> String {
    format!("the Bitcoin node: {why}")
}

impl Coins for Live<'_> {
    fn utxo(&self, coin: &OutPoint) -> Result<Option<Utxo>, String> {
        self.chain()?.utxo(coin).map_err(node)
    }

    fn caught_up(&self) -> Result<bool, String> {
        self.chain()?.caught_up().map_err(node)
    }

    fn held_by_others(&self, id: &IntentId) -> Result<HashSet<OutPoint>, String> {
        claims_of(self.wallet, id)?.held_by_others()
    }

    fn to_sweep(&self, pit: Pit, mixdepth: u32) -> Result<Vec<OutPoint>, String> {
        let (mut wallet, _) = open_pit_wallet(self.wallet, self.file, pit).map_err(text)?;
        let height = wallet
            .sync(self.chain()?, self.file.birthday())
            .map_err(node)?;
        to_sweep(&wallet, &HashSet::new(), mixdepth, height).map_err(text)
    }

    fn find(&self, coin: &OutPoint, script: &Script) -> Result<Option<(Pit, u32)>, String> {
        let Some(pit) = pit_of(script) else {
            return Ok(None);
        };
        let (mut wallet, _) = open_pit_wallet(self.wallet, self.file, pit).map_err(text)?;
        wallet
            .sync(self.chain()?, self.file.birthday())
            .map_err(node)?;
        let mixdepth = mixdepth_of(&wallet, coin).map_err(text)?;
        Ok(mixdepth.map(|mixdepth| (pit, mixdepth)))
    }

    fn up(&self) -> Duration {
        self.started.elapsed()
    }
}

/// The pit whose coins pay a script like `script`.
fn pit_of(script: &Script) -> Option<Pit> {
    if script.is_p2wpkh() {
        Some(Pit::Sw0)
    } else if script.is_p2tr() {
        Some(Pit::Tr0)
    } else if script.is_p2wsh() {
        Some(Pit::Wsh0)
    } else {
        None
    }
}

/// What is to happen with a mix that waits for a round.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// The round starts.
    Go,
    /// Not yet, for this reason.
    Later(String),
    /// It never does: the mix has failed.
    Over(String),
    /// Here lies the coin it starts from.
    Found(Place),
}

/// The Unix second at which the next round of `entry` may start.
fn soonest(entry: &Entry, now: u64) -> u64 {
    entry.place.map_or(now, |place| place.next_unix.max(now))
}

/// Whether no round of `mix`, which is as far as `entry` says and gathers offers for `wait` seconds, can be out in time
/// any more.
pub(crate) fn too_late(entry: &Entry, wait: u32, now: u64) -> bool {
    soonest(entry, now) > last_start(entry.intent.broadcast_by(), wait)
}

/// What is left of the coins that were listed to be swept.
enum Left {
    /// At least one that a round can take, and none that is worth waiting for.
    Ready,
    /// One that is not deep enough yet, as this says.
    Shallow(String),
    /// Only what others hold.
    Held,
    Nothing,
}

impl Left {
    fn of(
        list: &[OutPoint],
        others: &HashSet<OutPoint>,
        coins: &impl Coins,
    ) -> Result<Left, String> {
        let mut left = Left::Nothing;
        for coin in list {
            // The round takes what is left: one that was spent meanwhile, or that somebody else holds, is not waited
            // for.
            let Some(utxo) = coins.utxo(coin)? else {
                continue;
            };
            if others.contains(coin) {
                if matches!(left, Left::Nothing) {
                    left = Left::Held;
                }
                continue;
            }
            if let Some(lacks) = shallow(&utxo) {
                return Ok(Left::Shallow(format!("a coin it has to sweep {lacks}")));
            }
            left = Left::Ready;
        }
        Ok(left)
    }
}

/// What is remembered of the mixes that wait for a round, from one look to the next.
#[derive(Default)]
pub(crate) struct Waits {
    /// The coins that each mix that starts from a mixdepth is to sweep first, and when they had been listed.
    sweeps: HashMap<IntentId, (Duration, Vec<OutPoint>)>,
    /// What each lacks before it can start, and since when. It is not waited for for ever.
    missing: HashMap<IntentId, (String, Duration)>,
}

impl Waits {
    /// What happens next at the Unix second `now` with `entry`, which asks for `mix` and has no round under way. Its
    /// rounds gather offers for `wait` seconds.
    pub(crate) fn next(
        &mut self,
        entry: &Entry,
        mix: &MixIntent,
        wait: u32,
        coins: &impl Coins,
        now: u64,
    ) -> Next {
        let next = self.look(entry, mix, wait, coins, now);
        if !matches!(next, Next::Later(_)) {
            self.sweeps.remove(&mix.id);
            self.missing.remove(&mix.id);
        }
        next
    }

    fn look(
        &mut self,
        entry: &Entry,
        mix: &MixIntent,
        wait: u32,
        coins: &impl Coins,
        now: u64,
    ) -> Next {
        // As soon as no round can be out in time any more, nothing is left to wait for.
        if too_late(entry, wait, now) {
            return Next::Over(DEADLINE.into());
        }
        let soonest = soonest(entry, now);
        if soonest > now {
            return Next::Later(format!("its next round starts after Unix second {soonest}"));
        }
        // It was not when it was taken on. So the clock has been set back, or is behind after a start, until it is put
        // right.
        if mix.is_too_long(now) {
            let why = "its deadline is more than a week away by this computer's clock";
            return self.lacking(&mix.id, why.into(), coins.up());
        }
        self.look_at_coins(entry, mix, coins).unwrap_or_else(|why| {
            // Whatever could not be asked now is asked again.
            self.missing.remove(&mix.id);
            Next::Later(why)
        })
    }

    fn look_at_coins(
        &mut self,
        entry: &Entry,
        mix: &MixIntent,
        coins: &impl Coins,
    ) -> Result<Next, String> {
        // A coin that such a node does not know may still turn up. And a round would leave out the makers whose coins
        // it does not know yet.
        if !coins.caught_up()? {
            return Err(BEHIND.into());
        }
        let from = match (entry.place, mix.origin) {
            (Some(place), _) => place.coin,
            (None, Origin::Coin(coin)) => Some(coin),
            (None, Origin::Mixdepth { .. }) => None,
        };
        match (from, entry.place) {
            (Some(coin), place) => self.one_coin(&mix.id, &coin, place, coins),
            (None, Some(place)) => self.all_of(&mix.id, place, coins),
            (None, None) => Ok(Next::Over("it is not known where its coins are".into())),
        }
    }

    /// `id` cannot start at `now` because of `why`: its end once that was so for long enough.
    fn lacking(&mut self, id: &IntentId, why: String, now: Duration) -> Next {
        let new = (why, now);
        let known = self.missing.entry(id.clone()).or_insert(new.clone());
        if known.0 != new.0 {
            *known = new;
        }
        let (why, since) = known.clone();
        if now.saturating_sub(since) < LOOKS_FOR {
            Next::Later(why)
        } else {
            Next::Over(why)
        }
    }

    /// The first round of a mix that starts from all of a mixdepth: once every coin there is deep enough.
    fn all_of(&mut self, id: &IntentId, place: Place, coins: &impl Coins) -> Result<Next, String> {
        let Place { pit, mixdepth, .. } = place;
        let (now, others) = (coins.up(), coins.held_by_others(id)?);
        let (mut left, mut old) = (Left::Nothing, true);
        if let Some((listed, list)) = self.sweeps.get(id) {
            left = Left::of(list, &others, coins)?;
            old = now.saturating_sub(*listed) >= LISTS_AGAIN;
        }
        if matches!(left, Left::Held | Left::Nothing) {
            // Others may have come since. And nothing ends for want of coins on the word of an old list.
            let ends = |(_, since): &(String, Duration)| now.saturating_sub(*since) >= LOOKS_FOR;
            if old || self.missing.get(id).is_some_and(ends) {
                let list = coins.to_sweep(pit, mixdepth)?;
                left = Left::of(&list, &others, coins)?;
                // From when it is there: reading the whole wallet can take longer than the time between two lists.
                self.sweeps.insert(id.clone(), (coins.up(), list));
            }
        }
        if !matches!(left, Left::Nothing) {
            self.missing.remove(id);
        }
        Ok(match left {
            Left::Ready => Next::Go,
            Left::Shallow(why) => Next::Later(why),
            Left::Held => Next::Later(format!(
                "other commands on this wallet hold what mixdepth {mixdepth} has to sweep"
            )),
            Left::Nothing => {
                let pit = pit.prefix();
                let why = format!(
                    "mixdepth {mixdepth} holds no confirmed coin of the {pit} pit to sweep"
                );
                self.lacking(id, why, now)
            }
        })
    }

    /// A round that spends `coin` alone; without a `place` it is not known yet where that lies.
    fn one_coin(
        &mut self,
        id: &IntentId,
        coin: &OutPoint,
        place: Option<Place>,
        coins: &impl Coins,
    ) -> Result<Next, String> {
        let Some(utxo) = coins.utxo(coin)? else {
            let why = "its coin is not there to spend: it was spent, or the Bitcoin node does not know it";
            return Ok(self.lacking(id, why.into(), coins.up()));
        };
        self.missing.remove(id);
        if let Some(lacks) = shallow(&utxo) {
            return Ok(Next::Later(format!("its coin {lacks}")));
        }
        if coins.held_by_others(id)?.contains(coin) {
            let why = "another command on this wallet, or another request, holds its coin";
            return Ok(Next::Later(why.into()));
        }
        if place.is_some() {
            return Ok(Next::Go);
        }
        Ok(match coins.find(coin, &utxo.script_pubkey)? {
            Some((pit, mixdepth)) => Next::Found(Place {
                pit,
                mixdepth,
                coin: Some(*coin),
                rounds: 0,
                next_unix: 0,
            }),
            None => Next::Over("its coin is not one of this wallet's".into()),
        })
    }
}

/// What a coin still lacks before a round spends it. A mining reward can be spent by nobody before it is 100 deep.
fn shallow(utxo: &Utxo) -> Option<String> {
    let needs = if utxo.coinbase {
        COINBASE_MATURITY
    } else {
        DEPTH
    };
    (utxo.confirmations < needs).then(|| {
        format!(
            "has {} of the {needs} confirmations it needs",
            utxo.confirmations
        )
    })
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_core::bitcoin::{Amount, Network, ScriptBuf, Txid};
    use vortex_ng_round::avoid::AVOID_FOR_SECS;
    use vortex_ng_wallet::PitWallet;

    use super::*;
    use crate::request::tests::{mix, mix_example, remix_example, rounds};

    /// Offers are gathered for this long.
    const WAIT: u32 = 60;
    const NONE: &str = "mixdepth 0 holds no confirmed coin of the tr0 pit";
    /// What the clock says when the daemon starts, some days before the deadline of the examples.
    const BEGAN: u64 = 1_762_400_000;

    fn coin(byte: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout: 0,
        }
    }

    /// The wallet and the Bitcoin node.
    #[derive(Default)]
    struct Fake {
        /// How deep each unspent coin is.
        deep: RefCell<HashMap<OutPoint, u32>>,
        held: RefCell<HashSet<OutPoint>>,
        away: Cell<bool>,
        /// The node is still reading blocks.
        behind: Cell<bool>,
        /// Every coin is a mining reward.
        mined: Cell<bool>,
        /// The coins of the mixdepth, how often they were listed, and how long that takes.
        sweep: Vec<OutPoint>,
        listed: Cell<u32>,
        takes: Cell<Duration>,
        ours: Option<(Pit, u32)>,
        up: Cell<Duration>,
    }

    impl Fake {
        fn set(&self, coin: OutPoint, deep: u32) {
            self.deep.borrow_mut().insert(coin, deep);
        }
        /// The daemon has run for so many seconds: what the clock says then.
        fn at(&self, seconds: u64) -> u64 {
            self.up.set(Duration::from_secs(seconds));
            BEGAN + seconds
        }
        fn there(&self) -> Result<(), String> {
            match self.away.get() {
                true => Err("the Bitcoin node: connection refused".into()),
                false => Ok(()),
            }
        }
    }

    impl Coins for Fake {
        fn utxo(&self, coin: &OutPoint) -> Result<Option<Utxo>, String> {
            self.there()?;
            Ok(self.deep.borrow().get(coin).map(|deep| Utxo {
                value: Amount::from_sat(1_000_000),
                script_pubkey: ScriptBuf::new(),
                confirmations: *deep,
                coinbase: self.mined.get(),
            }))
        }
        fn caught_up(&self) -> Result<bool, String> {
            self.there()?;
            Ok(!self.behind.get())
        }
        fn held_by_others(&self, _: &IntentId) -> Result<HashSet<OutPoint>, String> {
            Ok(self.held.borrow().clone())
        }
        fn to_sweep(&self, pit: Pit, mixdepth: u32) -> Result<Vec<OutPoint>, String> {
            self.there()?;
            assert_eq!((pit, mixdepth), (Pit::Tr0, 0));
            self.listed.set(self.listed.get() + 1);
            self.up.set(self.up.get() + self.takes.get());
            Ok(self.sweep.clone())
        }
        fn find(&self, _: &OutPoint, _: &Script) -> Result<Option<(Pit, u32)>, String> {
            self.there()?;
            Ok(self.ours)
        }
        fn up(&self) -> Duration {
            self.up.get()
        }
    }

    /// What is said goes into the log, which is to name none of the coins.
    fn says(said: &str, why: &str) -> bool {
        let mut coins = (1..=3).map(|n| coin(n).to_string());
        said.contains(why) && !coins.any(|coin| said.contains(&coin))
    }

    fn later(next: Next, why: &str) {
        match next {
            Next::Later(said) if says(&said, why) => {}
            other => panic!("{other:?}, not later because of {why}"),
        }
    }

    fn over(next: Next, why: &str) {
        match next {
            Next::Over(said) if says(&said, why) => {}
            other => panic!("{other:?}, not over because of {why}"),
        }
    }

    #[test]
    fn a_mixdepth_is_swept_once_its_youngest_coin_is_deep_enough() {
        let mix = mix(mix_example());
        let entry = Entry::new(rounds(mix_example()), 0);
        let coins = Fake {
            sweep: vec![coin(1), coin(2)],
            ..Fake::default()
        };
        let mut waits = Waits::default();
        let mut next = |coins: &Fake| waits.next(&entry, &mix, WAIT, coins, coins.at(1_000));
        coins.set(coin(1), 200);
        coins.set(coin(2), 4);
        coins.away.set(true);
        later(next(&coins), "connection refused");
        coins.away.set(false);
        // The blocks that hold its coins may be among those it has not read.
        coins.behind.set(true);
        later(next(&coins), "still reading blocks");
        assert_eq!(coins.listed.get(), 0);
        coins.behind.set(false);
        later(next(&coins), "has 4 of the 5 confirmations");
        coins.away.set(true);
        later(next(&coins), "connection refused");
        coins.away.set(false);
        coins.set(coin(2), 5);
        // All is there, but the makers' coins may not be.
        coins.behind.set(true);
        later(next(&coins), "still reading blocks");
        coins.behind.set(false);
        assert_eq!(next(&coins), Next::Go);
        // The whole chain is read for the list, so not at every look.
        assert_eq!(coins.listed.get(), 1);
        // A channel took the young one meanwhile: the round takes what is left.
        coins.set(coin(2), 1);
        later(next(&coins), "has 1 of the 5 confirmations");
        coins.deep.borrow_mut().remove(&coin(2));
        assert_eq!(next(&coins), Next::Go);
        // Nor is one waited for that somebody else holds, unless that is all there is.
        coins.set(coin(2), 1);
        coins.held.borrow_mut().insert(coin(2));
        assert_eq!(next(&coins), Next::Go);
        coins.held.borrow_mut().insert(coin(1));
        later(next(&coins), "other commands on this wallet hold");
        coins.deep.borrow_mut().clear();
        coins.behind.set(true);
        later(next(&coins), "still reading blocks");
        coins.behind.set(false);
        later(next(&coins), NONE);
    }

    #[test]
    fn a_sweep_takes_what_came_while_nothing_was_left_of_the_first_list() {
        let mix = mix(mix_example());
        let entry = Entry::new(rounds(mix_example()), 0);
        let mut coins = Fake {
            sweep: vec![coin(1)],
            ..Fake::default()
        };
        let mut waits = Waits::default();
        let mut next = |coins: &Fake, now| waits.next(&entry, &mix, WAIT, coins, coins.at(now));
        // Another request holds the only coin, and a second one arrives.
        coins.set(coin(1), 200);
        coins.held.borrow_mut().insert(coin(1));
        later(next(&coins, 1_000), "other commands on this wallet hold");
        coins.sweep.push(coin(2));
        coins.set(coin(2), 5);
        later(next(&coins, 1_599), "other commands on this wallet hold");
        assert_eq!(coins.listed.get(), 1);
        assert_eq!(next(&coins, 1_600), Next::Go);
        assert_eq!(coins.listed.get(), 2);

        // Nothing is there at all: that is said at once, and the end of it only after an hour, in which it is listed
        // every ten minutes.
        coins.deep.borrow_mut().clear();
        coins.listed.set(0);
        later(next(&coins, 2_000), NONE);
        for now in (2_070..5_600).step_by(70) {
            later(next(&coins, now), NONE);
        }
        later(next(&coins, 5_599), NONE);
        assert_eq!(coins.listed.get(), 6);
        // It is listed once more for the last word, although it was not ten minutes ago: a third coin has come.
        coins.sweep.push(coin(3));
        coins.set(coin(3), 1);
        later(next(&coins, 5_600), "has 1 of the 5 confirmations");
        assert_eq!(coins.listed.get(), 7);
        coins.deep.borrow_mut().clear();
        later(next(&coins, 5_700), NONE);
        over(next(&coins, 9_300), NONE);
    }

    #[test]
    fn a_list_is_as_old_as_the_end_of_reading_it() {
        let mix = mix(mix_example());
        let entry = Entry::new(rounds(mix_example()), 0);
        let coins = Fake {
            sweep: vec![coin(1)],
            takes: Cell::new(Duration::from_secs(900)),
            ..Fake::default()
        };
        coins.set(coin(1), 5);
        coins.held.borrow_mut().insert(coin(1));
        let mut waits = Waits::default();
        for (now, listed) in [(1_000, 1), (1_910, 1), (2_499, 1), (2_500, 2), (3_410, 2)] {
            let next = waits.next(&entry, &mix, WAIT, &coins, coins.at(now));
            later(next, "other commands on this wallet hold");
            assert_eq!(coins.listed.get(), listed, "{now}");
        }
    }

    #[test]
    fn a_later_round_waits_for_its_gap_and_for_the_one_coin_it_spends() {
        let mix = mix(mix_example());
        let mut entry = Entry::new(rounds(mix_example()), 0);
        entry.place = Some(Place {
            pit: Pit::Tr0,
            mixdepth: 1,
            coin: Some(coin(3)),
            rounds: 1,
            next_unix: BEGAN + 5_000,
        });
        let coins = Fake::default();
        let mut waits = Waits::default();
        let mut next = |now| waits.next(&entry, &mix, WAIT, &coins, coins.at(now));
        coins.set(coin(3), 5);
        later(next(4_999), "starts after Unix second 1762405000");
        assert_eq!(next(5_000), Next::Go);
        // Its block was replaced, and it is in a younger one now.
        coins.set(coin(3), 1);
        later(next(5_000), "has 1 of the 5");
        coins.set(coin(3), 5);
        coins.held.borrow_mut().insert(coin(3));
        later(next(5_000), "another command");
        coins.held.borrow_mut().clear();
        coins.away.set(true);
        later(next(5_000), "connection refused");
        coins.away.set(false);
        assert_eq!(next(5_000), Next::Go);
        assert_eq!(coins.listed.get(), 0, "never the other coins beside it");
    }

    #[test]
    fn a_coin_that_is_not_there_is_looked_for_for_an_hour() {
        let mix = mix(remix_example());
        let entry = Entry::new(rounds(remix_example()), 0);
        let coins = Fake {
            ours: Some((Pit::Tr0, 0)),
            ..Fake::default()
        };
        let mut waits = Waits::default();
        let mut next = |now| waits.next(&entry, &mix, WAIT, &coins, coins.at(now));
        let gone = "not there to spend";
        later(next(1_000), gone);
        later(next(4_599), gone);
        // It turned up, and went again with its block: the hour starts again.
        coins.set(coin(1), 1);
        later(next(4_600), "has 1 of the 5");
        coins.deep.borrow_mut().clear();
        later(next(4_610), gone);
        // So it does after every look at which the node could not tell.
        coins.behind.set(true);
        later(next(8_000), "still reading blocks");
        coins.behind.set(false);
        later(next(8_010), gone);
        coins.away.set(true);
        later(next(8_020), "connection refused");
        coins.away.set(false);
        later(next(11_620), gone);
        later(next(15_219), gone);
        over(next(15_220), gone);
        // Asked for once more, it is looked for once more.
        later(next(15_230), gone);
        // The clock of a computer that has just started is put right: no hour has gone by.
        coins.at(15_240);
        let put_right = mix.deadline_unix - 1_000;
        later(waits.next(&entry, &mix, WAIT, &coins, put_right), gone);
    }

    #[test]
    fn a_clock_that_is_behind_is_waited_for_for_an_hour() {
        let mix = mix(remix_example());
        let entry = Entry::new(rounds(remix_example()), 0);
        let coins = Fake {
            ours: Some((Pit::Tr0, 0)),
            ..Fake::default()
        };
        coins.set(coin(1), 5);
        let mut waits = Waits::default();
        let mut next = |up, clock| {
            coins.at(up);
            waits.next(&entry, &mix, WAIT, &coins, clock)
        };
        // As far away as a deadline may be.
        let week = mix.deadline_unix - AVOID_FOR_SECS;
        assert!(matches!(next(0, week), Next::Found(_)));
        // Set back by a second, or behind by years after a start without a network.
        let behind = "more than a week away by this computer's clock";
        later(next(10, week - 1), behind);
        later(next(3_609, 0), behind);
        assert!(matches!(next(3_610, week), Next::Found(_)));
        later(next(3_620, 0), behind);
        over(next(7_220, 0), behind);
        // An hour of this is none of looking for a coin.
        coins.deep.borrow_mut().clear();
        let gone = "not there to spend";
        later(next(7_230, 0), behind);
        later(next(10_829, week), gone);
        later(next(14_428, week), gone);
        over(next(14_429, week), gone);
    }

    #[test]
    fn a_coin_is_looked_for_in_the_pit_whose_addresses_are_like_the_one_it_pays() {
        let file = WalletFile::generate(Network::Regtest, 12, 0).unwrap();
        for pit in Pit::ALL {
            let wallet = PitWallet::new(&file.seed().unwrap(), pit).unwrap();
            let address = wallet.peek_address(0, false, 0).unwrap();
            assert_eq!(pit_of(&address.script_pubkey()), Some(pit));
        }
        assert_eq!(pit_of(&ScriptBuf::new()), None);
    }

    #[test]
    fn a_mix_that_starts_from_a_coin_finds_out_where_that_is() {
        let mix = mix(remix_example());
        let entry = Entry::new(rounds(remix_example()), 0);
        let mut coins = Fake {
            ours: Some((Pit::Sw0, 3)),
            ..Fake::default()
        };
        let mut waits = Waits::default();
        let mut next = |coins: &Fake| waits.next(&entry, &mix, WAIT, coins, coins.at(1_000));
        later(next(&coins), "not there to spend");
        // What a channel's close pays is in the mempool first.
        coins.set(coin(1), 0);
        later(next(&coins), "has 0 of the 5 confirmations");
        coins.set(coin(1), 5);
        coins.held.borrow_mut().insert(coin(1));
        later(next(&coins), "another command");
        coins.held.borrow_mut().clear();
        let found = Place {
            pit: Pit::Sw0,
            mixdepth: 3,
            coin: Some(coin(1)),
            rounds: 0,
            next_unix: 0,
        };
        assert_eq!(next(&coins), Next::Found(found));
        coins.mined.set(true);
        coins.set(coin(1), 99);
        later(next(&coins), "has 99 of the 100 confirmations");
        coins.set(coin(1), 100);
        assert_eq!(next(&coins), Next::Found(found));
        coins.ours = None;
        over(next(&coins), "not one of this wallet's");
    }

    #[test]
    fn no_round_starts_that_could_not_be_out_in_time() {
        let mix = mix(mix_example());
        let mut entry = Entry::new(rounds(mix_example()), 0);
        let coins = Fake {
            sweep: vec![coin(1)],
            ..Fake::default()
        };
        coins.set(coin(1), 5);
        // A minute for the broadcast before the deadline, five for the round, and the time offers are gathered.
        let last = mix.deadline_unix - 60 - 300 - u64::from(WAIT);
        let mut waits = Waits::default();
        assert_eq!(waits.next(&entry, &mix, WAIT, &coins, last), Next::Go);
        // Nobody has to be asked for that.
        coins.away.set(true);
        let late = Next::Over("deadline".into());
        assert_eq!(waits.next(&entry, &mix, WAIT, &coins, last + 1), late);
        // The gap ends too late: that is known, and said, long before.
        let mut place = Place {
            pit: Pit::Tr0,
            mixdepth: 1,
            coin: Some(coin(2)),
            rounds: 1,
            next_unix: last + 1,
        };
        entry.place = Some(place);
        assert_eq!(waits.next(&entry, &mix, WAIT, &coins, BEGAN), late);
        place.next_unix = last;
        entry.place = Some(place);
        later(
            waits.next(&entry, &mix, WAIT, &coins, BEGAN),
            "starts after",
        );
    }
}
