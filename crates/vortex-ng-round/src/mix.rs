//! Rounds one after another, each sweeping what the one before it paid, with makers none of them used before.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vortex_ng_chain::CoreRpc;
use vortex_ng_core::bitcoin::{Network, OutPoint};
use vortex_ng_core::offer::Pit;
use vortex_ng_node::UsedMaker;
use vortex_ng_nostr::client::unix_now;
use vortex_ng_taker::PODLE_MIN_CONFIRMATIONS;
use vortex_ng_wallet::file::WalletFile;
use vortex_ng_wallet::{MIXDEPTHS, PitWallet, WalletError};

use crate::avoid::{AVOID_FOR_SECS, AvoidLog};
use crate::coins::{Pick, open_pit_wallet, spendable_coins};
use crate::{Failure, failed, wrong_network};

/// How often a mix looks at the node while it waits for a round's coin to confirm, or for the node itself.
const MIX_POLL: Duration = Duration::from_secs(10);

/// The longest a mix waits for a round's coin to reach the confirmations the next round needs (a day of blocks,
/// for a transaction with a low fee), or for a node that does not answer.
const MIX_WAIT_LIMIT: Duration = Duration::from_secs(24 * 3600);

/// Times in a row that a node which was there all along may fail a mix's wallet sync before the mix stops.
const MIX_SYNCS: u32 = 3;

/// How often a mix that waits says so.
const MIX_TELL: Duration = Duration::from_secs(30 * 60);

/// A mix's node, which may be away for a while: a mix runs for hours, and a node is restarted meanwhile. `connect`
/// logs in to it anew, since a restarted node has a new cookie; `poll` is how often it is asked again.
pub struct MixNode<C> {
    /// The network it has to be on, at every login.
    pub(crate) network: Network,
    pub(crate) chain: CoreRpc,
    pub(crate) connect: C,
    pub(crate) poll: Duration,
    pub(crate) limit: Duration,
}

impl<C: Fn() -> Result<CoreRpc, Failure>> MixNode<C> {
    /// The node on `network` that `connect` logs in to, now for the first time.
    pub fn new(network: Network, connect: C) -> Result<MixNode<C>, Failure> {
        let chain = connect()?;
        if let Some(why) = wrong_network(&chain, network).map_err(failed)? {
            return Err(failed(why));
        }
        Ok(MixNode {
            network,
            chain,
            connect,
            poll: MIX_POLL,
            limit: MIX_WAIT_LIMIT,
        })
    }

    /// Wait until the node answers, logged in to again; whether it had to be waited for. One that is away for
    /// longer than the limit, or a login that cannot be tried at all, stops the mix.
    fn back(&mut self) -> Result<bool, Failure> {
        let started = Instant::now();
        let mut told: Option<Instant> = None;
        loop {
            let why = match (self.connect)() {
                Ok(chain) => match wrong_network(&chain, self.network) {
                    Ok(None) => {
                        self.chain = chain;
                        if told.is_some() {
                            println!("The node answers again.");
                        }
                        return Ok(told.is_some());
                    }
                    Ok(Some(why)) => why,
                    // It has not said which network it is on, so nothing it says next would count.
                    Err(e) => e.to_string(),
                },
                Err(Failure::Failed(why)) => why,
                Err(usage) => return Err(usage),
            };
            if started.elapsed() >= self.limit {
                return Err(failed(format!(
                    "the node did not answer for {} hours: the mix stops here ({why})",
                    self.limit.as_secs() / 3600
                )));
            }
            if told.is_none_or(|at| at.elapsed() >= MIX_TELL) {
                println!("The node does not answer ({why}): waiting for it.");
                told = Some(Instant::now());
            }
            std::thread::sleep(self.poll);
        }
    }

    /// Bring `wallet` up to the node's tip. A node that goes away meanwhile is waited for ([`MixNode::back`]), and
    /// the sync goes on from the blocks it got to, however often that happens. One that is there and still fails it
    /// (its old blocks pruned, say) stops the mix.
    fn sync(&mut self, wallet: &mut PitWallet, birthday: u32) -> Result<u32, Failure> {
        let mut failures = 0;
        loop {
            let why = match wallet.sync(&self.chain, birthday) {
                Err(WalletError::Source(why)) => why,
                done => return done.map_err(failed),
            };
            std::thread::sleep(self.poll);
            failures = if self.back()? { 0 } else { failures + 1 };
            if failures == MIX_SYNCS {
                return Err(failed(WalletError::Source(why)));
            }
            println!("The node failed while the wallet was read from it ({why}): trying again.");
        }
    }

    /// Waits until every coin of `coins` is [`PODLE_MIN_CONFIRMATIONS`] deep: the depth makers want of the coin a
    /// round commits to. With `skip_spent`, a coin the node no longer has (spent since) is waited for no more.
    /// Without it, a coin that had confirmed and is gone was spent by something else, which stops the mix; one
    /// that never confirmed is waited for (a node that restarts takes a while to read its mempool back). A coin
    /// that is not mined, or a chain with no new blocks, stops the mix after the limit; a node that does not answer
    /// is waited for ([`MixNode::back`]), and the time it was away does not count towards the coin's limit.
    fn wait_deep(&mut self, coins: &[OutPoint], skip_spent: bool) -> Result<(), Failure> {
        let mut confirmed: HashSet<OutPoint> = HashSet::new();
        let mut started = Instant::now();
        let mut told: Option<Instant> = None;
        loop {
            let mut shallow = None;
            for coin in coins {
                let depth = match self.chain.utxo(coin) {
                    Ok(Some(utxo)) if utxo.confirmations >= PODLE_MIN_CONFIRMATIONS => continue,
                    Ok(Some(utxo)) => {
                        if utxo.confirmations > 0 {
                            confirmed.insert(*coin);
                        }
                        format!("{} confirmation(s)", utxo.confirmations)
                    }
                    Ok(None) if skip_spent => continue,
                    Ok(None) if confirmed.contains(coin) => {
                        return Err(failed(format!(
                            "{coin}, the coin of the round before, was spent by something else (another command \
                             on this wallet?): the mix stops here"
                        )));
                    }
                    Ok(None) => "not on the node".to_string(),
                    Err(e) => {
                        let asked = Instant::now();
                        self.back()?;
                        started += asked.elapsed();
                        format!("not known ({e})")
                    }
                };
                shallow = Some((coin, depth));
                break;
            }
            let Some((coin, depth)) = shallow else {
                return Ok(());
            };
            if started.elapsed() >= self.limit {
                return Err(failed(format!(
                    "{coin}: {depth} after {} hours: the mix stops here",
                    self.limit.as_secs() / 3600
                )));
            }
            if told.is_none_or(|at| at.elapsed() >= MIX_TELL) {
                println!(
                    "Waiting for {coin} to reach {PODLE_MIN_CONFIRMATIONS} confirmations (now: {depth})."
                );
                told = Some(Instant::now());
            }
            std::thread::sleep(self.poll);
        }
    }
}

/// The coins a mix round's sweep takes from `mixdepth` now, chosen as a round that sweeps it chooses them:
/// confirmed, of the pit, held by no other command, and no young mining reward.
fn round_coins(
    path: &Path,
    file: &WalletFile,
    pit: Pit,
    node: &mut MixNode<impl Fn() -> Result<CoreRpc, Failure>>,
    mixdepth: u32,
) -> Result<Vec<OutPoint>, Failure> {
    let (mut pit_wallet, claims) = open_pit_wallet(path, file, pit)?;
    let height = node.sync(&mut pit_wallet, file.birthday())?;
    let held = claims.held_by_others().map_err(failed)?;
    let any = Pick {
        least: 1,
        closes_only: false,
    };
    Ok(spendable_coins(any, &pit_wallet, mixdepth, height, &held)?
        .into_iter()
        .map(|coin| coin.utxo.outpoint)
        .collect())
}

/// A mix, as asked for.
#[derive(Clone, Debug)]
pub struct MixPlan {
    /// The wallet file, which the files its commands share are kept beside.
    pub wallet: PathBuf,
    /// The pit.
    pub pit: Pit,
    /// How many rounds.
    pub rounds: u32,
    /// The mixdepth the first round sweeps.
    pub from: u32,
    /// The least and the most whole minutes between a round's coin being deep enough and the next round.
    pub gap: (u64, u64),
}

/// The longest gap between two rounds of a mix, in minutes: a day.
pub const MAX_GAP: u64 = 24 * 60;

impl MixPlan {
    /// Whether the parts of the plan go together. A mix checks this before its first round.
    pub fn check(&self) -> Result<(), Failure> {
        let wrong = |why: &str| Err(Failure::Usage(why.into()));
        let (low, high) = self.gap;
        if low > high {
            return wrong("a mix's shortest gap is longer than its longest");
        }
        if high > MAX_GAP {
            return wrong("a mix waits at most a day between two rounds");
        }
        if self.from >= MIXDEPTHS {
            return wrong("no such mixdepth");
        }
        Ok(())
    }
}

/// Sweeps from mixdepth to mixdepth, each round leaving out the makers of the rounds before. `round` runs one:
/// a sweep of the mixdepth it is given, of coins [`PODLE_MIN_CONFIRMATIONS`] deep, leaving out the makers in
/// `avoid_log` and recording its own there, which must spend the coin it is given, if any. It returns what
/// [`crate::round::coinjoin`] does.
pub fn mix<C: Fn() -> Result<CoreRpc, Failure>>(
    plan: &MixPlan,
    file: &WalletFile,
    node: &mut MixNode<C>,
    avoid_log: &AvoidLog,
    mut round: impl FnMut(u32, Option<OutPoint>) -> Result<(Option<OutPoint>, Vec<UsedMaker>), Failure>,
) -> Result<(), Failure> {
    let MixPlan {
        pit,
        rounds,
        from,
        gap: (gap_low, gap_high),
        ..
    } = *plan;
    plan.check()?;
    if node.network != file.network() {
        return Err(failed("the mix's node is not for the wallet's network"));
    }
    // Every maker and bond of this mix stays out of its later rounds, however long it runs: the ledger keeps one
    // for a week from its last record, so the makers of earlier rounds are recorded again before each round, and
    // once more after the last, for the week from there.
    let mut used_in_mix: Vec<UsedMaker> = Vec::new();
    let mut previous: Option<OutPoint> = None;
    for k in 0..rounds {
        let mixdepth = (from + k % MIXDEPTHS) % MIXDEPTHS;
        if let Some(coin) = previous {
            // The coin the last round paid to this mixdepth: until it confirms, the wallet does not count it.
            node.wait_deep(&[coin], false)?;
            let span = gap_high - gap_low + 1;
            let gap = gap_low + vortex_ng_core::tx::random_u64() % span;
            if gap > 0 {
                println!("Waiting {gap} minute(s) before the next round.");
                std::thread::sleep(Duration::from_secs(gap * 60));
            }
        }
        // Every coin this round sweeps is five deep, the depth makers want of a commitment: the coins the sweep
        // would take now (none another command holds) are waited for, any spent meanwhile dropped, and the round
        // takes no coin shallower than that (`--min-confirmations`), a payment that arrived meanwhile included.
        // The node may have gone away during the gap.
        node.back()?;
        let coins = round_coins(&plan.wallet, file, pit, node, mixdepth)?;
        if coins.is_empty() {
            return Err(failed(format!(
                "round {} of {rounds}: mixdepth {mixdepth} holds no coin of this pit to sweep",
                k + 1
            )));
        }
        node.wait_deep(&coins, true)?;
        println!("Round {} of {rounds}: sweeping mixdepth {mixdepth}.", k + 1);
        if !used_in_mix.is_empty() {
            avoid_log
                .record(&used_in_mix, unix_now().saturating_add(AVOID_FOR_SECS))
                .map_err(|e| {
                    failed(format!(
                        "the mix's earlier makers could not be kept out: {e}"
                    ))
                })?;
        }
        let (ours, used) = round(mixdepth, previous).map_err(|e| match e {
            Failure::Failed(why) => failed(format!(
                "round {} of {rounds} (mixdepth {mixdepth}): {why}",
                k + 1
            )),
            other => other,
        })?;
        used_in_mix.extend(used);
        if k + 1 == rounds {
            // The mix itself is done, and each of these is in the ledger from its own round.
            if let Err(e) =
                avoid_log.record(&used_in_mix, unix_now().saturating_add(AVOID_FOR_SECS))
            {
                eprintln!(
                    "vortex-ng: the mix's makers could not be kept out for a week from now ({e}): those of its \
                     earlier rounds may be used again sooner."
                );
            }
            break;
        }
        let Some(coin) = ours else {
            return Err(failed(
                "the round paid no coin of this wallet to sweep next",
            ));
        };
        previous = Some(coin);
    }
    println!(
        "Mix done: the coins are in mixdepth {}.",
        (from + rounds) % MIXDEPTHS
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::atomic::Ordering;

    use vortex_ng_chain::Auth;
    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_core::bitcoin::{Network, Txid};

    use super::*;
    use crate::testing::{RestartingNode, gone_after_login};

    #[test]
    fn a_mix_plan_whose_numbers_cannot_be_is_refused() {
        let plan = |from, gap| MixPlan {
            wallet: "wallet.json".into(),
            pit: Pit::Tr0,
            rounds: 2,
            from,
            gap,
        };
        for fine in [plan(0, (0, 0)), plan(MIXDEPTHS - 1, (MAX_GAP, MAX_GAP))] {
            assert!(fine.check().is_ok(), "{fine:?}");
        }
        for wrong in [
            plan(0, (2, 1)),
            plan(0, (0, MAX_GAP + 1)),
            plan(0, (0, u64::MAX)),
            plan(MIXDEPTHS, (0, 0)),
            plan(u32::MAX, (0, 0)),
        ] {
            assert!(matches!(wrong.check(), Err(Failure::Usage(_))), "{wrong:?}");
        }
    }

    #[test]
    fn a_mix_goes_on_with_no_node_on_another_network() {
        let node = RestartingNode::start(0, false);
        let real = node.mix_node(Duration::from_secs(20)).connect;
        let refused = MixNode::new(Network::Signet, &real);
        assert!(matches!(refused, Err(Failure::Failed(why)) if why.contains("not signet")));
        // One that comes back as another is waited for as if it were away, and the mix gives up in the end.
        let mut waiting = MixNode::new(Network::Regtest, &real).unwrap();
        waiting.network = Network::Signet;
        waiting.poll = Duration::from_millis(5);
        waiting.limit = Duration::from_millis(100);
        assert!(matches!(waiting.back(), Err(Failure::Failed(why)) if why.contains("not signet")));
    }

    #[test]
    fn a_waiting_mix_rides_out_its_nodes_restart() {
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        // Each failed call opens two connections (the client tries a second one): a few polls find nobody.
        let node = RestartingNode::start(8, false);
        let mut waiting = node.mix_node(Duration::from_secs(20));
        if let Err(Failure::Failed(why) | Failure::Usage(why)) = waiting.wait_deep(&[coin], false) {
            panic!("the mix stopped: {why}");
        }
        // The node took only its new cookie, so the mix logged in again.
        assert!(matches!(waiting.chain.tip_height(), Ok(200)));
        let refused = node.refused.load(Ordering::SeqCst);
        assert!(refused <= 1, "{refused} tries with the old cookie");
    }

    #[test]
    fn a_mix_syncs_its_wallet_through_its_nodes_restart() {
        // The BIP84 test mnemonic (a public test vector, not anyone's wallet).
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = vortex_ng_wallet::Seed::from_mnemonic(words, "", Network::Regtest).unwrap();
        let wallet = || PitWallet::new(&seed, Pit::Sw0).unwrap();
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        let node = RestartingNode::start(8, false);
        let mut waiting = node.mix_node(Duration::from_secs(20));
        // The node goes away once it has answered this. The wallet is newer than its tip, so no block is read.
        assert!(waiting.chain.utxo(&coin).is_ok());
        assert!(waiting.chain.tip_height().is_err());
        if let Err(Failure::Failed(why) | Failure::Usage(why)) = waiting.sync(&mut wallet(), 201) {
            panic!("the mix stopped: {why}");
        }
        assert!(matches!(waiting.chain.tip_height(), Ok(200)));
        // A node that answers and has no block to give is not away: the mix stops, and does not wait a day.
        let Err(Failure::Failed(why)) = waiting.sync(&mut wallet(), 1) else {
            panic!("a block came from nowhere")
        };
        assert!(why.contains("block source"), "{why}");
    }

    /// A login, which asks a node nothing, where there is none.
    fn nobody() -> CoreRpc {
        // Nothing listens on port 1.
        let auth = Auth::UserPass("user".into(), "password".into());
        CoreRpc::new("http://127.0.0.1:1", &auth, Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn a_mix_asks_nothing_of_a_node_that_has_not_said_its_network() {
        let node = RestartingNode::start(0, false);
        let real = node.mix_node(Duration::from_secs(20)).connect;
        let logins = Cell::new(0);
        let mut waiting = MixNode {
            network: Network::Regtest,
            chain: nobody(),
            connect: || {
                logins.set(logins.get() + 1);
                if logins.get() < 3 {
                    Ok(nobody())
                } else {
                    real()
                }
            },
            poll: Duration::from_millis(5),
            limit: Duration::from_secs(20),
        };
        assert!(matches!(waiting.back(), Ok(true)));
        assert_eq!(logins.get(), 3);
        assert!(matches!(waiting.chain.tip_height(), Ok(200)));
    }

    #[test]
    fn only_a_node_that_is_there_and_fails_stops_a_mixs_sync() {
        // The BIP84 test mnemonic (a public test vector, not anyone's wallet).
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = vortex_ng_wallet::Seed::from_mnemonic(words, "", Network::Regtest).unwrap();
        let node = RestartingNode::start(0, false);
        let real = node.mix_node(Duration::from_secs(20)).connect;
        let logins = Cell::new(0);
        let mix = |outages: bool| {
            logins.set(0);
            let mut waiting = MixNode {
                network: Network::Regtest,
                chain: nobody(),
                connect: || {
                    logins.set(logins.get() + 1);
                    match logins.get() {
                        n if outages && n % 2 == 1 => Err(failed("away")),
                        n if outages && n > 2 * MIX_SYNCS + 2 => real(),
                        // It says its network, and is gone again before it is asked for anything else.
                        _ => Ok(gone_after_login()),
                    }
                },
                poll: Duration::from_millis(5),
                limit: Duration::from_secs(20),
            };
            let synced = waiting.sync(&mut PitWallet::new(&seed, Pit::Sw0).unwrap(), 201);
            (synced, logins.get())
        };
        // More outages than failures allowed, each waited for: the sync still gets there.
        assert!(matches!(mix(true), (Ok(_), n) if n == 2 * MIX_SYNCS + 4));
        // With the node there each time it is looked for, it stops.
        assert!(matches!(mix(false), (Err(Failure::Failed(_)), MIX_SYNCS)));
    }

    #[test]
    fn a_mix_stops_when_its_coin_was_spent_elsewhere() {
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        // Seen with a confirmation, then gone: it was spent, and no wait brings it back.
        let node = RestartingNode::start(0, true);
        let mut waiting = node.mix_node(Duration::from_secs(20));
        let Err(Failure::Failed(why)) = waiting.wait_deep(&[coin], false) else {
            panic!("the coin is gone")
        };
        assert!(why.contains("spent by something else"), "{why}");
        // A round that only wants to know which of its coins are left goes on without it.
        assert!(matches!(waiting.wait_deep(&[coin], true), Ok(())));
        // One that never confirmed may only be missing from a mempool being read back: waited for, to the limit.
        waiting.limit = Duration::from_millis(100);
        let Err(Failure::Failed(why)) = waiting.wait_deep(&[coin], false) else {
            panic!("the coin never came")
        };
        assert!(why.contains("not on the node"), "{why}");
    }

    #[test]
    fn a_mix_does_not_wait_for_ever_for_its_node() {
        let coin = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        };
        let node = RestartingNode::start(usize::MAX, false);
        let mut waiting = node.mix_node(Duration::from_millis(300));
        let Err(Failure::Failed(why)) = waiting.wait_deep(&[coin], false) else {
            panic!("the node never came back")
        };
        assert!(why.contains("the mix stops here"), "{why}");
    }
}
