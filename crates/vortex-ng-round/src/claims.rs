//! What the commands using one wallet share, kept beside the wallet file as `<wallet>.claims` (issue #51): the
//! coins each holds, so that `maker`, `coinjoin` and a joinstr `pool` round never put one coin into two
//! transactions, and the addresses handed out, so that no two rounds pay one address.
//!
//! One claim per line:
//!
//! - `coin <txid>:<vout> <holder> <until>`: held by the process whose random token is `holder` until the unix
//!   time `until`;
//! - `address <pit> <mixdepth> receive|change <index>`: the highest address index handed out on that chain,
//!   for good. The wallet lives in memory and learns which addresses are used from the chain, so an address
//!   given to a round that failed, or whose transaction is not confirmed yet, looks unused, and the next round
//!   would get it again: two transactions paying one script, which links them for good, and makers that saw a
//!   failed round could pick out the taker's outputs in the retry. Every wallet opened from the file starts
//!   past what is recorded here, whichever command handed it out. An address that was only shown counts too: whoever
//!   runs the wallet may have given it to somebody who will pay it. And so does one that was found paid: a wallet that
//!   is restored from its words has no such file, and its next address to show would be a used one;
//! - `ring <pit> <mixdepth> receive|change <index>`: the key at that index has signed in the recovery round of a
//!   joinstr pool, for good. It signs in no other.
//!
//! Every write happens under an exclusive lock on the file, and every read under one that readers share, so commands
//! in different processes see each other's claims at once. The file is replaced whole, never cut and written again: a
//! write that fails (a full disk, say) or a crash leaves every claim that was there. Expired coin claims are dropped
//! whenever it is rewritten. A line that is not a claim is an error: read as empty, the file would let a coin into
//! two rounds and an address into two transactions. Indices and outpoints only: nothing here could spend.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use vortex_ng_core::bitcoin::hex::DisplayHex;
use vortex_ng_core::bitcoin::{Address, OutPoint};
use vortex_ng_core::offer::Pit;
use vortex_ng_core::tx::random_bytes;
use vortex_ng_maker::WalletClaims;
use vortex_ng_nostr::client::unix_now;
use vortex_ng_wallet::{MIXDEPTHS, PitWallet};

use crate::files::beside;

/// A claims file this large is not one this program wrote.
const MAX_BYTES: u64 = 16 * 1024 * 1024;
/// The most addresses of a chain that one listing hands out. Those that nobody pays count towards the ones a wallet
/// looks past for its coins when it is restored from its words.
const MOST_SHOWN: u32 = 100;
/// BIP32's first hardened index: the chains here are unhardened.
const MAX_INDEX: u32 = (1 << 31) - 1;

/// One process's view of the claims file of a wallet.
pub struct Claims {
    path: PathBuf,
    /// The wallet file it lies beside.
    wallet: PathBuf,
    /// This process's token: which coin claims are its own.
    holder: String,
}

/// A pit, a mixdepth and a chain (`true`: change).
type Chain = (String, u32, bool);

#[derive(Default)]
struct State {
    coins: Vec<(OutPoint, String, u64)>,
    /// The highest address index handed out, per chain.
    issued: HashMap<Chain, u32>,
    /// The keys that have signed in a ring.
    ring: BTreeSet<(Chain, u32)>,
}

/// The four fields that name an address or a key of the wallet.
fn place(fields: &[&str]) -> Option<(Chain, u32)> {
    let [pit @ ("sw0" | "tr0" | "wsh0"), mixdepth, chain, index] = fields else {
        return None;
    };
    let mixdepth = digits(mixdepth).filter(|m| *m < MIXDEPTHS)?;
    let internal = match *chain {
        "receive" => false,
        "change" => true,
        _ => return None,
    };
    let index = digits(index).filter(|i| *i <= MAX_INDEX)?;
    Some(((pit.to_string(), mixdepth, internal), index))
}

/// [`place`] the other way round.
fn named(((pit, mixdepth, internal), index): (&Chain, &u32)) -> String {
    let chain = if *internal { "change" } else { "receive" };
    format!("{pit} {mixdepth} {chain} {index}")
}

fn digits(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

impl State {
    fn parse(text: &str, path: &Path) -> Result<State, String> {
        let mut state = State::default();
        for (number, line) in text.lines().enumerate() {
            let fields: Vec<&str> = line.split(' ').collect();
            let parsed = match fields.as_slice() {
                ["coin", coin, holder, until] => OutPoint::from_str(coin)
                    .ok()
                    .zip(until.parse::<u64>().ok())
                    .filter(|_| !holder.is_empty() && holder.bytes().all(|b| b.is_ascii_hexdigit()))
                    .map(|(coin, until)| state.coins.push((coin, holder.to_string(), until))),
                ["address", at @ ..] if at.len() == 4 => place(at).map(|(chain, index)| {
                    let entry = state.issued.entry(chain).or_insert(index);
                    *entry = (*entry).max(index);
                }),
                ["ring", at @ ..] => place(at).map(|key| {
                    state.ring.insert(key);
                }),
                // An earlier version of this file named the addresses themselves: they only ever stood for
                // addresses the wallet could be handed again, which the indices now do better.
                ["address", address]
                    if !address.is_empty()
                        && address.bytes().all(|b| b.is_ascii_alphanumeric()) =>
                {
                    Some(())
                }
                _ => None,
            };
            if parsed.is_none() {
                return Err(format!(
                    "{}: line {} is not a claim",
                    path.display(),
                    number + 1
                ));
            }
        }
        Ok(state)
    }

    fn text(&self, now: u64) -> String {
        let mut text = String::new();
        for (coin, holder, until) in &self.coins {
            if *until > now {
                text.push_str(&format!("coin {coin} {holder} {until}\n"));
            }
        }
        let mut chains: Vec<_> = self.issued.iter().collect();
        chains.sort();
        for at in chains {
            text.push_str(&format!("address {}\n", named(at)));
        }
        for (chain, index) in &self.ring {
            text.push_str(&format!("ring {}\n", named((chain, index))));
        }
        text
    }

    fn held_elsewhere(&self, holder: &str, now: u64) -> HashSet<OutPoint> {
        self.coins
            .iter()
            .filter(|(_, who, until)| who != holder && *until > now)
            .map(|(coin, _, _)| *coin)
            .collect()
    }
}

impl Claims {
    /// The claims file of the wallet file `wallet`. Nothing is created until there is something to write down.
    pub fn open(wallet: &Path) -> Result<Claims, String> {
        let claims = Claims {
            path: beside(wallet, ".claims")?,
            wallet: wallet.to_owned(),
            holder: random_bytes::<8>().to_lower_hex_string(),
        };
        // A file that is not a claims file is an error now, not at the first claim.
        claims.with_lock(false, |_, _| ((), false))?;
        Ok(claims)
    }

    /// The same file under the name `holder` (hexadecimal digits), in place of one of this process's own: what is held
    /// under it is its own again for whoever opens the file under it later, in another round or after a restart.
    pub fn held_as(self, holder: &str) -> Result<Claims, String> {
        // Any other name would make the line it is written to no claim, and the file unreadable for every command.
        if holder.is_empty() || !holder.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("coins are held under a name of hexadecimal digits".into());
        }
        Ok(Claims {
            holder: holder.to_string(),
            ..self
        })
    }

    /// Run `change` on the claims as they stand, under the file's lock. It returns its result and whether the
    /// file is to be rewritten (expired claims go then too). With `create`, a missing file is made; without,
    /// it is taken as empty and never written.
    fn with_lock<T>(
        &self,
        create: bool,
        change: impl FnOnce(&mut State, u64) -> (T, bool),
    ) -> Result<T, String> {
        let shown = |e: &dyn std::fmt::Display| format!("{}: {e}", self.path.display());
        match std::fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(change(&mut State::default(), unix_now()).0);
                }
                crate::files::make_beside(&self.wallet, &self.path).map_err(|e| shown(&e))?;
            }
            Err(e) => return Err(shown(&e)),
            // A symbolic link is not followed: it is not a file this program wrote.
            Ok(meta) if !meta.is_file() => return Err(shown(&"not a file")),
            Ok(_) => {}
        }
        // Held until this returns: the lock goes with the file, also when another has taken its name.
        let mut file = crate::files::lock_plain(&self.path, create).map_err(|e| shown(&e))?;
        if file.metadata().map_err(|e| shown(&e))?.len() > MAX_BYTES {
            return Err(shown(&"too large to be a claims file"));
        }
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(|e| shown(&e))?;
        let mut state = State::parse(&text, &self.path)?;
        let now = unix_now();
        let (result, rewrite) = change(&mut state, now);
        if rewrite {
            if !create {
                return Err(shown(&"a write on a file opened to read"));
            }
            crate::files::replace(&self.path, &state.text(now)).map_err(|e| shown(&e))?;
        }
        Ok(result)
    }

    /// Hold `coins` until `until` (unix time) for this process, unless another holds one of them now. A hold this
    /// process has already is never cut short: [`Claims::release`] ends one early.
    pub fn hold_until(&self, coins: &[OutPoint], until: u64) -> Result<bool, String> {
        Ok(self.hold_to(coins, |_| until)?.is_some())
    }

    /// [`Claims::hold_until`] the time that `end` makes of the time the file is ours: another process can have it
    /// for a while first. Returns when the hold ends, which is later where this process had one of `coins` for longer
    /// already, or `None` when nothing is held.
    pub fn hold_to(
        &self,
        coins: &[OutPoint],
        end: impl FnOnce(u64) -> u64,
    ) -> Result<Option<u64>, String> {
        let holder = self.holder.clone();
        self.with_lock(true, |state, now| {
            let elsewhere = state.held_elsewhere(&holder, now);
            if coins.iter().any(|coin| elsewhere.contains(coin)) {
                return (None, false);
            }
            let until = end(now);
            let mut kept = until;
            for coin in coins {
                let own = state
                    .coins
                    .iter_mut()
                    .find(|(held, who, _)| held == coin && *who == holder);
                match own {
                    Some((_, _, end)) => {
                        *end = until.max(*end);
                        kept = kept.max(*end);
                    }
                    None => state.coins.push((*coin, holder.clone(), until)),
                }
            }
            (Some(kept), true)
        })
    }

    /// Hold `coins` for `seconds`, for whoever asks again and again: a hold stays as it is until a twenty-fourth of that is
    /// over, so the file is written only now and then. A coin that another process holds is held beside it, so that nobody
    /// can take it when that hold ends.
    pub fn keep_holding(&self, coins: &[OutPoint], seconds: u64) -> Result<(), String> {
        self.keep(coins, seconds, true)
    }

    /// The same for those of `coins` that no other process holds. The others are left to whoever came first.
    pub fn keep_free(&self, coins: &[OutPoint], seconds: u64) -> Result<(), String> {
        self.keep(coins, seconds, false)
    }

    fn keep(&self, coins: &[OutPoint], seconds: u64, beside: bool) -> Result<(), String> {
        let holder = self.holder.clone();
        self.with_lock(true, |state, now| {
            let elsewhere = match beside {
                true => HashSet::new(),
                false => state.held_elsewhere(&holder, now),
            };
            let enough = now.saturating_add(seconds - seconds / 24);
            let until = now.saturating_add(seconds);
            let mut changed = false;
            for coin in coins.iter().filter(|coin| !elsewhere.contains(coin)) {
                let ours = state
                    .coins
                    .iter_mut()
                    .find(|(held, who, _)| held == coin && *who == holder);
                match ours {
                    Some((_, _, ends)) if *ends >= enough => continue,
                    Some((_, _, ends)) => *ends = until,
                    None => state.coins.push((*coin, holder.clone(), until)),
                }
                changed = true;
            }
            ((), changed)
        })
    }

    /// Make sure that claims can be written. A maker asks before it offers anything: it would find out in the middle
    /// of its first round otherwise, and refuse that taker and every one after it.
    pub fn check_writable(&self) -> Result<(), String> {
        self.with_lock(true, |_, _| ((), true))
    }

    /// Let go of this process's hold on `coins`.
    pub fn release(&self, coins: &[OutPoint]) -> Result<(), String> {
        let holder = self.holder.clone();
        self.with_lock(true, |state, _| {
            state
                .coins
                .retain(|(coin, who, _)| !(who == &holder && coins.contains(coin)));
            ((), true)
        })
    }

    /// Let go of every coin held under this name.
    pub fn release_all(&self) -> Result<(), String> {
        let holder = self.holder.clone();
        self.with_lock(true, |state, _| {
            let before = state.coins.len();
            state.coins.retain(|(_, who, _)| who != &holder);
            ((), state.coins.len() != before)
        })
    }

    /// The coins other processes hold now.
    pub fn held_by_others(&self) -> Result<HashSet<OutPoint>, String> {
        let holder = self.holder.clone();
        self.with_lock(false, |state, now| {
            (state.held_elsewhere(&holder, now), false)
        })
    }

    /// Write down that the key at `index` of that chain of `pit` signs in the recovery round of a pool. It has to be
    /// on disk before the signature leaves. Returns whether it is the first time: a key that has signed in one must
    /// not do so in another. A place that no key of the wallet has is refused: with such a line the file could not be
    /// read again.
    pub fn signs_in_ring(
        &self,
        pit: Pit,
        mixdepth: u32,
        internal: bool,
        index: u32,
    ) -> Result<bool, String> {
        if mixdepth >= MIXDEPTHS || index > MAX_INDEX {
            return Err(format!(
                "the wallet has no key {index} in mixdepth {mixdepth}"
            ));
        }
        let key = ((pit.prefix().to_string(), mixdepth, internal), index);
        self.with_lock(true, |state, _| {
            let first = state.ring.insert(key);
            (first, first)
        })
    }

    /// The keys of `mixdepth` in `pit` that have signed in the recovery round of a pool, each as whether it is a change
    /// key, and its index.
    pub fn signed_in_ring(&self, pit: Pit, mixdepth: u32) -> Result<HashSet<(bool, u32)>, String> {
        self.with_lock(false, |state, _| {
            let here = |((of, m, _), _): &&(Chain, u32)| of == pit.prefix() && *m == mixdepth;
            let keys = state.ring.iter().filter(here);
            (
                keys.map(|((_, _, internal), i)| (*internal, *i)).collect(),
                false,
            )
        })
    }

    /// Move `wallet` past every address any command has handed out, before it syncs, so that the scan watches
    /// them too.
    pub fn apply(&self, wallet: &mut PitWallet) -> Result<(), String> {
        let pit = wallet.pit().prefix();
        self.with_lock(false, |state, _| {
            let done = state
                .issued
                .iter()
                .filter(|((logged, _, _), _)| logged == pit)
                .try_for_each(|((_, mixdepth, internal), index)| {
                    wallet
                        .reveal_through(*mixdepth, *internal, *index)
                        .map_err(|e| e.to_string())
                });
            (done, false)
        })?
    }

    /// Count every address of `mixdepth`'s receiving or change chain up to the one at `index` as handed out. For a
    /// program that has a record of its own of some: this file may have been lost, or an older one put back.
    pub fn count_through(
        &self,
        pit: Pit,
        mixdepth: u32,
        internal: bool,
        index: u32,
    ) -> Result<(), String> {
        let key: Chain = (pit.prefix().to_string(), mixdepth, internal);
        self.with_lock(true, |state, _| {
            let behind = state.issued.get(&key).is_none_or(|known| *known < index);
            if behind {
                state.issued.insert(key, index);
            }
            ((), behind)
        })
    }

    /// Take down as handed out what a sync of `wallet` has found paid. When all of it is known already the file is only
    /// read, so whoever may not write to it is told of nothing.
    pub fn learn(&self, wallet: &PitWallet) -> Result<(), String> {
        let mut paid = Vec::new();
        for (mixdepth, internal) in (0..MIXDEPTHS).flat_map(|m| [(m, false), (m, true)]) {
            let last = wallet.last_index(mixdepth, internal);
            if let Some(index) = last.map_err(|e| e.to_string())? {
                let chain: Chain = (wallet.pit().prefix().to_string(), mixdepth, internal);
                paid.push((chain, index));
            }
        }
        let known = self.with_lock(false, |state, _| {
            let knows = |(chain, index): &(Chain, u32)| state.issued.get(chain) >= Some(index);
            (paid.iter().all(knows), false)
        })?;
        if known {
            return Ok(());
        }
        self.with_lock(true, |state, _| {
            for (chain, index) in paid {
                let highest = state.issued.entry(chain).or_insert(index);
                *highest = (*highest).max(index);
            }
            ((), true)
        })
    }

    /// Take down `count` addresses of a chain (its mixdepth, and whether it is the change chain) as handed out,
    /// before they are shown: the first ones there are, or with `new` the first that nobody has. No more than
    /// [`MOST_SHOWN`] of them may be new. Returns the index of the first of them, and the lowest that was not handed
    /// out before.
    pub fn show(
        &self,
        pit: Pit,
        (mixdepth, internal): (u32, bool),
        count: u32,
        new: bool,
    ) -> Result<(u32, u32), String> {
        let key: Chain = (pit.prefix().to_string(), mixdepth, internal);
        // What to return, and the index to take down, if any of them is new.
        let wanted = |state: &State| {
            let unused = state.issued.get(&key).map_or(0, |highest| highest + 1);
            let first = if new { unused } else { 0 };
            let end = first.saturating_add(count);
            if end > MAX_INDEX + 1 {
                return Err("this chain has no more addresses".to_string());
            }
            let fresh = end.saturating_sub(unused);
            if fresh > MOST_SHOWN {
                return Err(format!(
                    "{fresh} of them would be new, and {MOST_SHOWN} is the most at a time"
                ));
            }
            Ok(((first, unused), (fresh > 0).then(|| end - 1)))
        };
        // Whoever may not write to the file can still see those that are in it.
        let (mut shown, last) = self.with_lock(false, |state, _| (wanted(state), false))??;
        if last.is_some() {
            let (now, written) = self.with_lock(true, |state, _| match wanted(state) {
                Ok((shown, last)) => {
                    if let Some(last) = last {
                        state.issued.insert(key.clone(), last);
                    }
                    (Ok((shown, last.is_some())), last.is_some())
                }
                Err(why) => (Err(why), false),
            })??;
            if written {
                return Ok(now);
            }
            shown = now;
        }
        // Another command took them all down. Its last step may have failed: the disk may not have the file for good.
        crate::files::settle(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        Ok(shown)
    }

    /// The next address of `mixdepth`'s receiving or change chain that no command has handed out, written
    /// down on disk before it is returned.
    pub fn fresh_address(
        &self,
        wallet: &mut PitWallet,
        mixdepth: u32,
        internal: bool,
    ) -> Result<Address, String> {
        self.fresh_address_indexed(wallet, mixdepth, internal)
            .map(|(_, address)| address)
    }

    /// [`Claims::fresh_address`] with its index, for [`Claims::count_through`].
    pub fn fresh_address_indexed(
        &self,
        wallet: &mut PitWallet,
        mixdepth: u32,
        internal: bool,
    ) -> Result<(u32, Address), String> {
        let key: Chain = (wallet.pit().prefix().to_string(), mixdepth, internal);
        self.with_lock(true, |state, _| {
            // Another process may have handed out more since this wallet was opened.
            if let Some(highest) = state.issued.get(&key)
                && let Err(e) = wallet.reveal_through(mixdepth, internal, *highest)
            {
                return (Err(e.to_string()), false);
            }
            match wallet.next_address_indexed(mixdepth, internal) {
                Ok((index, address)) => {
                    let entry = state.issued.entry(key).or_insert(index);
                    *entry = (*entry).max(index);
                    (Ok((index, address)), true)
                }
                Err(e) => (Err(e.to_string()), false),
            }
        })?
    }
}

impl WalletClaims for Claims {
    fn held_elsewhere(&self) -> Result<HashSet<OutPoint>, String> {
        self.held_by_others()
    }

    fn hold(&self, coins: &[OutPoint], seconds: u64) -> Result<Option<u64>, String> {
        self.hold_to(coins, |now| now.saturating_add(seconds))
    }

    fn fresh_address(
        &self,
        wallet: &mut PitWallet,
        mixdepth: u32,
        change: bool,
    ) -> Result<Address, String> {
        Claims::fresh_address(self, wallet, mixdepth, change)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use vortex_ng_core::bitcoin::Network;
    use vortex_ng_core::bitcoin::Txid;
    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_wallet::Seed;

    use super::*;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn wallet_in_new_dir(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-claims-{name}-{}-{:016x}",
            std::process::id(),
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let wallet = dir.join("wallet.json");
        (dir, wallet)
    }

    fn coin(byte: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout: u32::from(byte),
        }
    }

    /// The wallet as a process derives it anew: from the seed, knowing nothing of what others handed out.
    fn fresh_wallet() -> PitWallet {
        let seed = Seed::from_mnemonic(WORDS, "", Network::Regtest).unwrap();
        PitWallet::new(&seed, Pit::Sw0).unwrap()
    }

    #[test]
    fn a_coin_one_command_holds_is_refused_to_another_until_released_or_expired() {
        let (dir, wallet) = wallet_in_new_dir("coins");
        // Two commands on one wallet, as two processes would open it.
        let (maker, pool) = (
            Claims::open(&wallet).unwrap(),
            Claims::open(&wallet).unwrap(),
        );
        let now = unix_now();
        assert!(pool.hold_until(&[coin(1)], now + 600).unwrap());
        assert_eq!(maker.held_by_others().unwrap(), HashSet::from([coin(1)]));
        assert!(
            pool.held_by_others().unwrap().is_empty(),
            "its own hold is not another's"
        );
        // The maker cannot hold it, nor a set with it in, and holds nothing of that set.
        assert!(!maker.hold_until(&[coin(2), coin(1)], now + 300).unwrap());
        assert!(pool.held_by_others().unwrap().is_empty());
        assert!(maker.hold_until(&[coin(2)], now + 300).unwrap());
        assert_eq!(pool.held_by_others().unwrap(), HashSet::from([coin(2)]));
        // Released, it is free again.
        pool.release(&[coin(1)]).unwrap();
        assert!(maker.hold_until(&[coin(1)], now + 300).unwrap());
        // An expired hold counts for nothing, and goes when the file is next written.
        assert!(pool.hold_until(&[coin(3)], now.saturating_sub(1)).unwrap());
        assert!(!maker.held_by_others().unwrap().contains(&coin(3)));
        assert!(maker.hold_until(&[coin(4)], now + 300).unwrap());
        let file = dir.join("wallet.json.claims");
        assert!(
            !std::fs::read_to_string(&file)
                .unwrap()
                .contains(&coin(3).to_string())
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_hold_is_not_cut_short_by_a_later_one() {
        let (dir, wallet) = wallet_in_new_dir("longest");
        let claims = Claims::open(&wallet).unwrap();
        let now = unix_now();
        // A maker has signed for the first coin's round, and then shows its taker the coin again.
        assert!(claims.hold_until(&[coin(1)], now + 600).unwrap());
        assert!(claims.hold_until(&[coin(1), coin(2)], now + 300).unwrap());
        // It signs for the second one too: that hold gets longer.
        assert!(claims.hold_until(&[coin(2)], now + 900).unwrap());
        let text = std::fs::read_to_string(dir.join("wallet.json.claims")).unwrap();
        let ends: Vec<_> = text
            .lines()
            .map(|line| {
                let fields: Vec<&str> = line.split(' ').collect();
                (fields[1].to_string(), fields[3].parse::<u64>().unwrap())
            })
            .collect();
        assert_eq!(
            ends,
            vec![
                (coin(1).to_string(), now + 600),
                (coin(2).to_string(), now + 900)
            ]
        );
        // Letting go ends it at once all the same.
        claims.release(&[coin(1)]).unwrap();
        let other = Claims::open(&wallet).unwrap();
        assert_eq!(other.held_by_others().unwrap(), HashSet::from([coin(2)]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_hold_answers_with_the_end_the_file_keeps() {
        let (dir, wallet) = wallet_in_new_dir("kept-end");
        let claims = Claims::open(&wallet).unwrap();
        // The clock was set back after the first hold, so the second one asks for an earlier end.
        let kept = unix_now() + 900;
        assert!(claims.hold_until(&[coin(1)], kept).unwrap());
        let end = WalletClaims::hold(&claims, &[coin(1), coin(2)], 600).unwrap();
        assert_eq!(end, Some(kept));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_hold_asked_for_again_and_again_is_renewed_and_stands_beside_anothers() {
        let (dir, wallet) = wallet_in_new_dir("keep");
        let (maker, daemon) = (
            Claims::open(&wallet).unwrap(),
            Claims::open(&wallet).unwrap(),
        );
        let now = unix_now();
        assert!(maker.hold_until(&[coin(1)], now + 600).unwrap());
        // One of them is the maker's. Whoever wants only what is free leaves that alone.
        daemon.keep_free(&[coin(1), coin(2)], 10_000).unwrap();
        assert_eq!(maker.held_by_others().unwrap(), HashSet::from([coin(2)]));
        // Held beside the maker's, it stays the maker's too, and is not free for a moment once the maker lets it go.
        daemon.keep_holding(&[coin(1), coin(2)], 10_000).unwrap();
        let both = HashSet::from([coin(1), coin(2)]);
        assert_eq!(maker.held_by_others().unwrap(), both);
        assert_eq!(daemon.held_by_others().unwrap(), HashSet::from([coin(1)]));
        maker.release(&[coin(1)]).unwrap();
        assert_eq!(maker.held_by_others().unwrap(), both);
        assert!(daemon.held_by_others().unwrap().is_empty());
        // While most of it is left nothing is written; then it starts again, and a longer one is never cut short.
        let file = dir.join("wallet.json.claims");
        let ends = |coin: OutPoint| -> u64 {
            let text = std::fs::read_to_string(&file).unwrap();
            let line = text
                .lines()
                .find(|l| l.contains(&coin.to_string()))
                .unwrap();
            line.rsplit(' ').next().unwrap().parse().unwrap()
        };
        let hold_anew = |coin: OutPoint, until: u64| {
            daemon.release(&[coin]).unwrap();
            assert!(daemon.hold_until(&[coin], until).unwrap());
        };
        hold_anew(coin(1), now + 9_900);
        hold_anew(coin(2), now + 50_000);
        daemon.keep_holding(&[coin(1), coin(2)], 10_000).unwrap();
        assert_eq!((ends(coin(1)), ends(coin(2))), (now + 9_900, now + 50_000));
        hold_anew(coin(1), now + 9_500);
        daemon.keep_holding(&[coin(1), coin(2)], 10_000).unwrap();
        assert!(ends(coin(1)) >= now + 10_000);
        assert_eq!(ends(coin(2)), now + 50_000);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_coin_held_under_a_name_is_free_to_whoever_comes_back_under_it() {
        let (dir, wallet) = wallet_in_new_dir("names");
        let named = |name| Claims::open(&wallet).unwrap().held_as(name).unwrap();
        let until = unix_now() + 600;
        assert!(
            named("ab01")
                .hold_until(&[coin(1), coin(2)], until)
                .unwrap()
        );
        // Another round, or the program after a restart, under the same name; and one under another.
        assert!(named("ab01").held_by_others().unwrap().is_empty());
        assert!(named("ab01").hold_until(&[coin(1)], until + 60).unwrap());
        let other = named("cd02");
        assert_eq!(
            other.held_by_others().unwrap(),
            HashSet::from([coin(1), coin(2)])
        );
        assert!(!other.hold_until(&[coin(1)], until).unwrap());
        assert!(other.hold_until(&[coin(3)], until).unwrap());
        // All that is held under the one name goes at once, and nothing else.
        named("ab01").release_all().unwrap();
        assert!(other.held_by_others().unwrap().is_empty());
        assert_eq!(
            named("ab01").held_by_others().unwrap(),
            HashSet::from([coin(3)])
        );
        // A name that would spoil the file for everyone is refused.
        for name in ["", "a b", "xyz", "ab\ncoin"] {
            assert!(Claims::open(&wallet).unwrap().held_as(name).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_key_that_signed_in_a_ring_is_remembered_for_good() {
        let (dir, wallet) = wallet_in_new_dir("ring");
        let (one, other) = (
            Claims::open(&wallet).unwrap(),
            Claims::open(&wallet).unwrap(),
        );
        assert!(one.signed_in_ring(Pit::Sw0, 1).unwrap().is_empty());
        for (change, first) in [(false, true), (true, true), (false, false)] {
            assert_eq!(one.signs_in_ring(Pit::Sw0, 1, change, 7), Ok(first));
        }
        assert_eq!(other.signs_in_ring(Pit::Sw0, 1, true, 7), Ok(false));
        // Another command sees it, also when the file has been written again for something else.
        assert!(other.hold_until(&[coin(1)], unix_now() + 60).unwrap());
        other.fresh_address(&mut fresh_wallet(), 1, false).unwrap();
        other.release(&[coin(1)]).unwrap();
        let signed = |mixdepth, pit| other.signed_in_ring(pit, mixdepth).unwrap();
        assert_eq!(signed(1, Pit::Sw0), HashSet::from([(false, 7), (true, 7)]));
        // It is of that mixdepth and that pit only.
        assert!(signed(2, Pit::Sw0).is_empty() && signed(1, Pit::Tr0).is_empty());
        let file = std::fs::read_to_string(dir.join("wallet.json.claims")).unwrap();
        assert_eq!(
            file,
            "address sw0 1 receive 0\nring sw0 1 receive 7\nring sw0 1 change 7\n"
        );
        // The last key there is can be written down and read again. One past it, or past the last mixdepth, is not.
        for (mixdepth, index) in [(MIXDEPTHS, 0), (0, MAX_INDEX + 1)] {
            let refused = one.signs_in_ring(Pit::Sw0, mixdepth, false, index);
            assert!(refused.unwrap_err().contains("has no key"));
        }
        let last = MIXDEPTHS - 1;
        assert_eq!(one.signs_in_ring(Pit::Sw0, last, true, MAX_INDEX), Ok(true));
        assert_eq!(signed(last, Pit::Sw0), HashSet::from([(true, MAX_INDEX)]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_address_is_handed_out_once_across_commands_and_runs() {
        let (dir, wallet) = wallet_in_new_dir("addresses");
        // Each process derives the wallet anew, so both would start at the same index.
        let (mut first, mut second) = (fresh_wallet(), fresh_wallet());
        let (a, b) = (
            Claims::open(&wallet).unwrap(),
            Claims::open(&wallet).unwrap(),
        );
        let one = a.fresh_address(&mut first, 1, false).unwrap();
        let two = b.fresh_address(&mut second, 1, false).unwrap();
        let reference = fresh_wallet();
        assert_eq!(one, reference.peek_address(1, false, 0).unwrap());
        assert_eq!(
            two,
            reference.peek_address(1, false, 1).unwrap(),
            "the second process was moved past what the first handed out"
        );
        // The change chain and another mixdepth are their own.
        assert_eq!(
            a.fresh_address(&mut first, 1, true).unwrap(),
            reference.peek_address(1, true, 0).unwrap()
        );
        assert_eq!(
            b.fresh_address(&mut second, 2, false).unwrap(),
            reference.peek_address(2, false, 0).unwrap()
        );

        // A later run starts past all of it, and so does the wallet `apply` moves before it syncs.
        let mut later = fresh_wallet();
        Claims::open(&wallet).unwrap().apply(&mut later).unwrap();
        assert_eq!(
            later.next_receive_address(1).unwrap(),
            reference.peek_address(1, false, 2).unwrap()
        );
        // The file keeps one line per chain, however many addresses were handed out.
        let lines = std::fs::read_to_string(dir.join("wallet.json.claims"))
            .unwrap()
            .lines()
            .count();
        assert_eq!(lines, 3, "receive 1, change 1, receive 2");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_lost_file_can_be_brought_back_to_where_it_was() {
        let (dir, wallet) = wallet_in_new_dir("lost");
        let claims = Claims::open(&wallet).unwrap();
        let mut one = fresh_wallet();
        let pit = one.pit();
        let (mut last, mut address) = claims.fresh_address_indexed(&mut one, 0, false).unwrap();
        for _ in 0..2 {
            (last, address) = claims.fresh_address_indexed(&mut one, 0, false).unwrap();
        }
        assert_eq!(address, one.peek_address(0, false, last).unwrap());
        std::fs::remove_file(dir.join("wallet.json.claims")).unwrap();
        // It is counted up, never down, and only where it is said to be.
        for index in [last, 0] {
            claims.count_through(pit, 0, false, index).unwrap();
        }
        let next = |mixdepth, internal| {
            claims.fresh_address_indexed(&mut fresh_wallet(), mixdepth, internal)
        };
        assert_eq!(next(0, false).unwrap().0, last + 1);
        assert_eq!(next(0, true).unwrap().0, 0);
        assert_eq!(next(1, false).unwrap().0, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_address_that_was_shown_goes_into_no_round() {
        let (dir, wallet) = wallet_in_new_dir("shown");
        let claims = Claims::open(&wallet).unwrap();
        let show = |count, new| claims.show(Pit::Sw0, (0, false), count, new);
        let mut other = fresh_wallet();
        let mut round = || {
            let another = Claims::open(&wallet).unwrap();
            another.fresh_address(&mut other, 0, false).unwrap()
        };
        let reference = fresh_wallet();
        let at = |index| reference.peek_address(0, false, index).unwrap();
        assert_eq!(show(3, false), Ok((0, 0)));
        assert_eq!(round(), at(3));
        // Shown again, they take nothing more. New ones start past the round's.
        assert_eq!(show(3, false), Ok((0, 4)));
        assert_eq!(show(2, true), Ok((4, 4)));
        assert_eq!(round(), at(6));
        assert_eq!(claims.show(Pit::Sw0, (0, true), 1, true), Ok((0, 0)));

        // Not too many new ones at once, and any number of those that were handed out before.
        for (count, new) in [(108, false), (101, true)] {
            assert!(show(count, new).is_err());
        }
        assert_eq!(show(107, false), Ok((0, 7)));
        assert_eq!(show(100, true), Ok((107, 107)));
        assert_eq!(show(207, false), Ok((0, 207)));

        let last = format!("address sw0 0 receive {MAX_INDEX}\n");
        std::fs::write(dir.join("wallet.json.claims"), last).unwrap();
        assert_eq!(show(5, false), Ok((0, MAX_INDEX + 1)));
        assert!(show(1, true).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_address_is_shown_again_only_when_the_disk_has_it() {
        let (dir, wallet) = wallet_in_new_dir("settled");
        let claims = Claims::open(&wallet).unwrap();
        let mode = |mode| std::fs::Permissions::from_mode(mode);
        claims.show(Pit::Sw0, (0, false), 3, false).unwrap();
        // A directory that takes files and cannot be opened: the last step of writing one fails, each time.
        std::fs::set_permissions(&dir, mode(0o300)).unwrap();
        if std::fs::read_dir(&dir).is_err() {
            assert!(claims.show(Pit::Sw0, (0, false), 5, false).is_err());
            assert!(claims.show(Pit::Sw0, (0, false), 5, false).is_err());
        } else {
            eprintln!("not checked: root opens every directory");
        }
        // Whoever may not write there sees what was taken down.
        std::fs::set_permissions(&dir, mode(0o100)).unwrap();
        assert!(claims.show(Pit::Sw0, (0, false), 3, false).is_ok());
        std::fs::set_permissions(&dir, mode(0o700)).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_address_that_was_found_paid_is_not_shown_as_a_new_one() {
        let (dir, wallet) = wallet_in_new_dir("paid");
        let file = dir.join("wallet.json.claims");
        // A wallet restored from its words, after a sync.
        let claims = Claims::open(&wallet).unwrap();
        let mut synced = fresh_wallet();
        claims.learn(&synced).unwrap();
        assert!(!file.exists(), "nothing was paid");
        synced.reveal_through(2, true, 7).unwrap();
        claims.learn(&synced).unwrap();
        let show = |chain| claims.show(Pit::Sw0, chain, 1, true);
        assert_eq!(show((2, true)), Ok((8, 8)));
        assert_eq!(show((2, false)), Ok((0, 0)));
        // What was handed out after the last one that was paid stays taken down, and nothing is written again: not even
        // where that is not allowed.
        let before = std::fs::metadata(&file).unwrap().ino();
        let read_only = |yes| {
            let mode = if yes { 0o400 } else { 0o600 };
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        read_only(true);
        claims.learn(&synced).unwrap();
        let again = claims.show(Pit::Sw0, (2, true), 9, false);
        assert_eq!(again, Ok((0, 9)));
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), before);
        read_only(false);
        assert_eq!(show((2, true)), Ok((9, 9)));
        // One further on is taken down, and a lower one of another chain beside it.
        synced.reveal_through(2, true, 20).unwrap();
        synced.reveal_through(0, false, 1).unwrap();
        claims.learn(&synced).unwrap();
        assert_eq!(show((2, true)), Ok((21, 21)));
        assert_eq!(show((0, false)), Ok((2, 2)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_first_claims_file_belongs_to_the_wallets_user() {
        let (dir, wallet) = wallet_in_new_dir("first");
        let file = dir.join("wallet.json.claims");
        std::fs::write(&wallet, "").unwrap();
        // Only root can give a file away, and only root's commands need this.
        if std::os::unix::fs::chown(&wallet, Some(4_321), Some(4_322)).is_err() {
            eprintln!("not checked: this needs root");
            return;
        }
        let claims = Claims::open(&wallet).unwrap();
        for _ in 0..2 {
            claims.show(Pit::Sw0, (0, false), 1, true).unwrap();
            let made = std::fs::metadata(&file).unwrap();
            assert_eq!((made.uid(), made.gid()), (4_321, 4_322));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_has_been_handed_out_costs_nothing_to_skip() {
        let (dir, wallet) = wallet_in_new_dir("many");
        let claims = Claims::open(&wallet).unwrap();
        let mut busy = fresh_wallet();
        for _ in 0..3_000 {
            claims.fresh_address(&mut busy, 0, false).unwrap();
        }
        // A new process, which knows none of it: one call, one address, past the 3,000.
        let mut restarted = fresh_wallet();
        let next = Claims::open(&wallet)
            .unwrap()
            .fresh_address(&mut restarted, 0, false)
            .unwrap();
        assert_eq!(next, fresh_wallet().peek_address(0, false, 3_000).unwrap());
        assert_eq!(
            std::fs::read_to_string(dir.join("wallet.json.claims"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_write_that_fails_leaves_every_claim_as_it_was() {
        let (dir, wallet) = wallet_in_new_dir("fails");
        let file = dir.join("wallet.json.claims");
        let (pool, maker) = (
            Claims::open(&wallet).unwrap(),
            Claims::open(&wallet).unwrap(),
        );
        let until = unix_now() + 600;
        assert!(pool.hold_until(&[coin(1)], until).unwrap());
        maker.fresh_address(&mut fresh_wallet(), 0, false).unwrap();
        let before = std::fs::read_to_string(&file).unwrap();
        // The new file cannot be made.
        std::fs::create_dir(dir.join("wallet.json.claims.new")).unwrap();
        assert!(maker.check_writable().is_err());
        assert!(maker.hold_until(&[coin(2)], until).is_err());
        assert!(maker.fresh_address(&mut fresh_wallet(), 0, false).is_err());
        assert!(pool.release(&[coin(1)]).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
        assert_eq!(maker.held_by_others().unwrap(), HashSet::from([coin(1)]));
        // Once it can, the claims go on from there.
        std::fs::remove_dir(dir.join("wallet.json.claims.new")).unwrap();
        maker.check_writable().unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
        assert!(maker.hold_until(&[coin(2)], until).unwrap());
        assert_eq!(pool.held_by_others().unwrap(), HashSet::from([coin(2)]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn commands_that_write_at_once_lose_none_of_each_others_claims() {
        let (dir, wallet) = wallet_in_new_dir("at-once");
        let until = unix_now() + 600;
        std::thread::scope(|scope| {
            for thread in 0..8u8 {
                let wallet = &wallet;
                scope.spawn(move || {
                    let claims = Claims::open(wallet).unwrap();
                    for i in 0..10 {
                        assert!(claims.hold_until(&[coin(thread * 10 + i)], until).unwrap());
                    }
                });
            }
        });
        let held = Claims::open(&wallet).unwrap().held_by_others().unwrap();
        assert_eq!(held, (0..80).map(coin).collect());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_hold_lasts_its_seconds_from_when_it_is_written() {
        let (dir, wallet) = wallet_in_new_dir("waits");
        let file = dir.join("wallet.json.claims");
        let maker = Claims::open(&wallet).unwrap();
        assert!(maker.hold_until(&[coin(1)], unix_now() + 600).unwrap());
        // Another process has the file while the maker asks.
        let other = std::fs::File::open(&file).unwrap();
        other.lock().unwrap();
        let freed = std::thread::scope(|scope| {
            let held = scope.spawn(|| WalletClaims::hold(&maker, &[coin(2)], 60));
            std::thread::sleep(std::time::Duration::from_secs(3));
            let freed = unix_now();
            other.unlock().unwrap();
            held.join().unwrap().unwrap();
            freed
        });
        let text = std::fs::read_to_string(&file).unwrap();
        let end = text
            .lines()
            .find(|line| line.contains(&coin(2).to_string()))
            .and_then(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
            .unwrap();
        assert!(end >= freed + 60, "{end} is less than 60 after {freed}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_command_that_only_reads_creates_nothing() {
        let (dir, wallet) = wallet_in_new_dir("reads");
        let claims = Claims::open(&wallet).unwrap();
        let mut reader = fresh_wallet();
        claims.apply(&mut reader).unwrap();
        assert!(claims.held_by_others().unwrap().is_empty());
        assert!(!dir.join("wallet.json.claims").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_damaged_or_linked_claims_file_is_refused_and_an_old_one_is_read() {
        let (dir, wallet) = wallet_in_new_dir("damage");
        let file = dir.join("wallet.json.claims");
        for damaged in [
            "coin nonsense ab 1\n".to_string(),
            format!("coin {} xyz 1\n", coin(1)),
            format!("coin {} ab soon\n", coin(1)),
            "address\n".to_string(),
            "address bc1q!\n".to_string(),
            "address sw0 9 receive 1\n".to_string(),
            "address sw0 0 sideways 1\n".to_string(),
            "address xx0 0 receive 1\n".to_string(),
            "address sw0 0 receive 2147483648\n".to_string(),
            "address sw0 0 receive -1\n".to_string(),
            "ring sw0 1 receive\n".to_string(),
            "ring sw0 1 receive -7\n".to_string(),
            "ring sw0 1 receive 7 8\n".to_string(),
            "hold it\n".to_string(),
        ] {
            std::fs::write(&file, &damaged).unwrap();
            let refused = Claims::open(&wallet).err().unwrap();
            assert!(
                refused.contains("line 1 is not a claim"),
                "{damaged}: {refused}"
            );
        }
        // Addresses named outright, as an earlier version wrote them, are read and let go.
        std::fs::write(&file, "address bcrt1qexample\naddress sw0 0 receive 4\n").unwrap();
        let mut moved = fresh_wallet();
        Claims::open(&wallet).unwrap().apply(&mut moved).unwrap();
        assert_eq!(
            moved.next_receive_address(0).unwrap(),
            fresh_wallet().peek_address(0, false, 5).unwrap()
        );
        std::fs::remove_file(&file).unwrap();
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, "").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        assert!(Claims::open(&wallet).err().unwrap().contains("not a file"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
