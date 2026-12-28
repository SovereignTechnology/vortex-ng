//! The wallet's coins a round may spend, and the commitment it makes to one of them.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::path::Path;

use vortex_ng_chain::ChainLookup;
use vortex_ng_core::bitcoin::{OutPoint, TxOut};
use vortex_ng_core::lnclose::CloseEvidence;
use vortex_ng_core::offer::Pit;
use vortex_ng_taker::{
    Coin, PODLE_MIN_CONFIRMATIONS, PODLE_MIN_PERCENT, TakerConfig, TakerError, least_sweep_amount,
    podle_for,
};
use vortex_ng_wallet::{MIXDEPTHS, PitWallet};

use crate::claims::Claims;
use crate::podle_log::PodleLog;
use crate::{Failure, Host, failed, not_mainnet};

/// Which of the wallet's coins a round takes, among those nobody else holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pick {
    /// How deep a coin must be. A mix round asks five, the depth makers want of a commitment, so none of its inputs
    /// is shallower, a payment that arrived meanwhile included.
    pub least: u32,
    /// Only the coins a channel close paid the wallet.
    pub closes_only: bool,
    /// Only this coin.
    pub only: Option<OutPoint>,
}

/// The pit's wallet from `file` (read from `path`), past every address a command on it handed out
/// (`<wallet>.claims`), and that file, for the coins and addresses commands on one wallet share.
pub fn open_pit_wallet(
    path: &Path,
    file: &vortex_ng_wallet::file::WalletFile,
    pit: Pit,
) -> Result<(PitWallet, Claims), Failure> {
    not_mainnet(file.network())?;
    let mut pit_wallet = PitWallet::new(&file.seed().map_err(failed)?, pit).map_err(failed)?;
    let claims = Claims::open(path).map_err(failed)?;
    claims.apply(&mut pit_wallet).map_err(failed)?;
    Ok((pit_wallet, claims))
}

/// A taker's failure in plain words.
pub fn taker_failed(error: TakerError) -> Failure {
    match error {
        TakerError::Funds(why) => failed(why),
        TakerError::Maker(nick, why) => failed(format!("maker {nick}: {why}")),
        TakerError::Internal(why) => failed(why),
    }
}

/// The wallet's confirmed coins in `mixdepth`, with their depth at `height`.
pub fn confirmed_coins(
    wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
) -> Result<Vec<Coin>, Failure> {
    Ok(confirmed_coins_with_origin(wallet, mixdepth, height)?
        .into_iter()
        .map(|(coin, _)| coin)
        .collect())
}

/// The wallet's confirmed coins in `mixdepth`, each with the evidence that a channel close made it, if any.
fn confirmed_coins_with_origin(
    wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
) -> Result<Vec<(Coin, Option<CloseEvidence>)>, Failure> {
    Ok(wallet
        .utxos_with_origin(mixdepth)
        .map_err(failed)?
        .into_iter()
        .filter_map(|(utxo, origin)| {
            let at = utxo.chain_position.confirmation_height_upper_bound()?;
            (at <= height).then(|| {
                (
                    Coin {
                        confirmations: height - at + 1,
                        utxo,
                    },
                    origin,
                )
            })
        })
        .collect())
}

/// The coins a sweep of `mixdepth` could take at `height`, however deep: confirmed, none of `held`, and no young mining
/// reward.
pub fn to_sweep(
    pit_wallet: &PitWallet,
    held: &HashSet<OutPoint>,
    mixdepth: u32,
    height: u32,
) -> Result<Vec<OutPoint>, Failure> {
    let any = Pick {
        least: 1,
        closes_only: false,
        only: None,
    };
    Ok(spendable_coins(any, pit_wallet, mixdepth, height, held)?
        .into_iter()
        .map(|coin| coin.utxo.outpoint)
        .collect())
}

/// The mixdepth the wallet's unspent coin `coin` lies in, as far as the wallet has read the chain. `None` when it is
/// not one of its coins.
pub fn mixdepth_of(pit_wallet: &PitWallet, coin: &OutPoint) -> Result<Option<u32>, Failure> {
    for mixdepth in 0..MIXDEPTHS {
        let coins = pit_wallet.utxos(mixdepth).map_err(failed)?;
        if coins.iter().any(|utxo| utxo.outpoint == *coin) {
            return Ok(Some(mixdepth));
        }
    }
    Ok(None)
}

/// The outpoints of `coins`.
pub(crate) fn outpoints_of(coins: &[Coin]) -> Vec<OutPoint> {
    coins.iter().map(|coin| coin.utxo.outpoint).collect()
}

/// What `choose` makes of the coins of `mixdepth` that are not in `held`, and which of the wallet's coins that takes.
/// One of them can look unspent to the wallet and not be: a transaction spends it that is in no block yet, or in none
/// of those the wallet has read. It goes into `held` then, and `choose` runs again. The node is asked about chosen
/// coins only, so it hears of none that the round has no use for.
pub(crate) fn choose_unspent<T>(
    host: &dyn Host,
    chain: &impl ChainLookup,
    mixdepth: u32,
    held: &mut HashSet<OutPoint>,
    mut choose: impl FnMut(&HashSet<OutPoint>) -> Result<(T, Vec<OutPoint>), Failure>,
) -> Result<T, Failure> {
    loop {
        let (chosen, coins) = choose(held)?;
        let before = held.len();
        for coin in coins {
            if chain.utxo(&coin).map_err(failed)?.is_none() {
                held.insert(coin);
            }
        }
        let spent = held.len() - before;
        if spent == 0 {
            return Ok(chosen);
        }
        host.say(format_args!(
            "Left out: {spent} coin(s) of mixdepth {mixdepth} that a transaction in no block yet has spent."
        ));
    }
}

/// The confirmed coins of `mixdepth` a round may spend: none of `held`, and only what `pick` takes.
pub(crate) fn spendable_coins(
    pick: Pick,
    pit_wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
    held: &HashSet<OutPoint>,
) -> Result<Vec<Coin>, Failure> {
    let mut candidates = confirmed_coins_with_origin(pit_wallet, mixdepth, height)?;
    candidates.retain(|(coin, _)| !held.contains(&coin.utxo.outpoint));
    // A coinbase output under 100 blocks deep is not taken: it would make the round's whole transaction invalid, and a
    // sweep takes every coin of the mixdepth, so each try would fail the same way.
    let mut mature = Vec::with_capacity(candidates.len());
    for (coin, origin) in candidates {
        let coinbase = pit_wallet
            .from_coinbase(mixdepth, &coin.utxo.outpoint)
            .map_err(failed)?;
        if coin.spendable_now(coinbase) {
            mature.push((coin, origin));
        }
    }
    let mut candidates = mature;
    candidates.retain(|(coin, _)| coin.confirmations >= pick.least);
    if let Some(only) = pick.only {
        candidates.retain(|(coin, _)| coin.utxo.outpoint == only);
        if candidates.is_empty() {
            return Err(failed(format!(
                "{only} is not among the coins of mixdepth {mixdepth} to spend now (spent, held by another command \
                 on this wallet, or less than {} confirmation(s) deep?)",
                pick.least
            )));
        }
    }
    if pick.closes_only {
        // Only coins a channel close paid the wallet: they are not merged with coins of another history.
        candidates.retain(|(_, origin)| origin.is_some());
        if candidates.is_empty() {
            return Err(failed(format!(
                "no confirmed coin from a channel close in mixdepth {mixdepth}: `vortex-ng coins \
                 --closes-only` lists them (a close needs a wallet address as its delivery address, \
                 and a force close its sweep, to show up here)"
            )));
        }
    }
    Ok(candidates.into_iter().map(|(coin, _)| coin).collect())
}

/// A round's inputs from its `chosen` coins of `mixdepth`, and a commitment to one of them.
pub(crate) fn commit_to_one(
    cfg: &TakerConfig,
    pit_wallet: &PitWallet,
    mixdepth: u32,
    log: &PodleLog,
    mut chosen: Vec<Coin>,
    sweep: bool,
) -> Result<(Vec<(OutPoint, TxOut)>, vortex_ng_core::podle::Podle), Failure> {
    if sweep {
        // The commitment comes from the largest that fits.
        chosen.sort_by_key(|coin| Reverse(coin.utxo.txout.value));
    }
    // Makers check the committed coin against the amount they are sent. A sweep's is known only once its makers
    // are (`Taker::start` checks the coin then), so here a coin is ruled out only when it cannot fit even the
    // least the sweep can come to.
    let commit_for = if sweep {
        least_sweep_amount(cfg, chosen.len())
    } else {
        cfg.amount
    };
    // A sweep takes every coin, so nothing has checked yet that one of them can carry the commitment.
    if !chosen.iter().any(|coin| coin.fit_to_commit(commit_for)) {
        return Err(failed(format!(
            "no coin to commit to: makers ask for one with {PODLE_MIN_CONFIRMATIONS} confirmations worth \
             {PODLE_MIN_PERCENT} % of the amount"
        )));
    }
    // The first commitment of the chosen coins that was never sent: three per coin (NUMS indices 0-2).
    let mut podle = None;
    'coins: for coin in chosen.iter().filter(|coin| coin.fit_to_commit(commit_for)) {
        for index in 0..3u8 {
            let candidate =
                podle_for(pit_wallet, mixdepth, &coin.utxo, index).map_err(taker_failed)?;
            if !log.contains(&candidate.commitment()) {
                podle = Some(candidate);
                break 'coins;
            }
        }
    }
    let Some(podle) = podle else {
        return Err(failed(
            "every commitment of the chosen coins has been used (three per coin, spent even by a round \
             that failed): use another mixdepth, or wait for other coins to reach 5 confirmations",
        ));
    };
    let inputs = chosen
        .iter()
        .map(|coin| (coin.utxo.outpoint, coin.utxo.txout.clone()))
        .collect();
    Ok((inputs, podle))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::Mutex;

    use vortex_ng_chain::Utxo;
    use vortex_ng_core::bitcoin::blockdata::constants::genesis_block;
    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_core::bitcoin::{
        Amount, Block, Network, ScriptBuf, Transaction, TxIn, Txid, absolute, transaction,
    };
    use vortex_ng_wallet::Seed;

    use super::*;

    /// The BIP39 test mnemonic (a public test vector, not anyone's wallet).
    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// A node that has this coin unspent, and no other; and the coins it was asked about.
    struct Node(OutPoint, RefCell<Vec<OutPoint>>);

    /// A program that has nothing for a round, and keeps what it is told.
    #[derive(Default)]
    struct Told(Mutex<Vec<String>>);

    impl Host for Told {
        fn lnd(&self) -> Result<vortex_ng_ln::lnd::Lnd, Failure> {
            Err(failed("no LND node"))
        }
        fn confirm(&self) -> Result<(), Failure> {
            Ok(())
        }
        fn channels(
            &self,
            _: &tokio::runtime::Runtime,
        ) -> Result<vortex_ng_channel::set::ChannelSet, Failure> {
            Err(failed("no channels"))
        }
        fn log_in_again(&self) -> Option<vortex_ng_chain::CoreRpc> {
            None
        }
        fn say(&self, line: std::fmt::Arguments<'_>) {
            self.0.lock().unwrap().push(line.to_string());
        }
    }

    impl ChainLookup for Node {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
            self.1.borrow_mut().push(*outpoint);
            Ok((*outpoint == self.0).then(|| Utxo {
                value: Amount::from_sat(1_000_000),
                script_pubkey: ScriptBuf::new(),
                confirmations: 1,
                coinbase: false,
            }))
        }
        fn tip_height(&self) -> Result<u32, String> {
            Ok(1)
        }
        fn block_time(&self, _: u32) -> Result<u32, String> {
            Err("nobody asks for this".into())
        }
    }

    /// A `tr0` wallet that has read a block with one transaction, which pays a coin to the receive address of each of
    /// `to`, a mixdepth and an index; and those coins.
    fn paid(to: &[(u32, u32)]) -> (PitWallet, Vec<OutPoint>) {
        let seed = Seed::from_mnemonic(WORDS, "", Network::Regtest).unwrap();
        let mut wallet = PitWallet::new(&seed, Pit::Tr0).unwrap();
        let output = to.iter().map(|(mixdepth, index)| TxOut {
            value: Amount::from_sat(1_000_000),
            script_pubkey: wallet
                .peek_address(*mixdepth, false, *index)
                .unwrap()
                .script_pubkey(),
        });
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([7; 32]),
                    vout: 0,
                },
                ..TxIn::default()
            }],
            output: output.collect(),
        };
        let txid = tx.compute_txid();
        let genesis = genesis_block(Network::Regtest);
        let mut header = genesis.header;
        header.prev_blockhash = genesis.block_hash();
        let block = Block {
            header,
            txdata: vec![tx],
        };
        wallet.apply_block(&block, 1).unwrap();
        let coins = (0..).take(to.len()).map(|vout| OutPoint { txid, vout });
        (wallet, coins.collect())
    }

    #[test]
    fn a_coin_is_found_in_the_mixdepth_it_lies_in() {
        let (wallet, coins) = paid(&[(0, 0), (3, 1), (4, 0)]);
        for (coin, mixdepth) in coins.iter().zip([0, 3, 4]) {
            assert_eq!(mixdepth_of(&wallet, coin).unwrap(), Some(mixdepth));
        }
        let another = OutPoint {
            vout: 3,
            ..coins[0]
        };
        assert_eq!(mixdepth_of(&wallet, &another).unwrap(), None);
    }

    #[test]
    fn a_coin_that_a_transaction_in_no_block_yet_spends_is_left_alone() {
        let (wallet, coins) = paid(&[(0, 0), (0, 1), (0, 2), (0, 3), (1, 0)]);
        // The wallet has them all unspent, the node only the second, and another command holds the fourth.
        let node = Node(coins[1], RefCell::default());
        let mut held = HashSet::from([coins[3]]);
        let host = Told::default();
        let left = |held: &HashSet<OutPoint>| {
            let any = Pick {
                least: 1,
                closes_only: false,
                only: None,
            };
            let left = spendable_coins(any, &wallet, 0, 1, held).unwrap();
            let mut left: Vec<OutPoint> = left.into_iter().map(|coin| coin.utxo.outpoint).collect();
            left.sort();
            left
        };
        // A round that takes one coin takes the next one, and the node hears of no other.
        let first = |held: &HashSet<OutPoint>| {
            let first = left(held)[0];
            Ok((first, vec![first]))
        };
        let chosen = choose_unspent(&host, &node, 0, &mut held, first).unwrap();
        assert_eq!(chosen, coins[1]);
        assert_eq!(node.1.take(), coins[..2]);
        assert_eq!(held, HashSet::from([coins[0], coins[3]]));
        // It is the round's host that hears of it: a daemon may have no standard output to print it on.
        let told =
            "Left out: 1 coin(s) of mixdepth 0 that a transaction in no block yet has spent.";
        assert_eq!(*host.0.lock().unwrap(), [told]);
        // One that takes all it may is left with that one as well.
        let all = |held: &HashSet<OutPoint>| Ok((left(held), left(held)));
        let chosen = choose_unspent(&host, &node, 0, &mut held, all).unwrap();
        assert_eq!(chosen, [coins[1]]);
        assert_eq!(node.1.take(), [coins[1], coins[2], coins[1]]);
        // Without a coin left, the choice's own error is what is said.
        let node = Node(coins[4], RefCell::default());
        let none = |held: &HashSet<OutPoint>| match left(held) {
            left if left.is_empty() => Err(failed("no coin left")),
            left => Ok(((), left)),
        };
        let Err(Failure::Failed(why)) = choose_unspent(&host, &node, 0, &mut held, none) else {
            panic!("they are all spent")
        };
        assert_eq!(why, "no coin left");
        assert_eq!(node.1.take(), [coins[1]]);
        // A round for one coin takes no other that lies beside it, and has none if that one is not free.
        let for_one = |held: &HashSet<OutPoint>| {
            let pick = Pick {
                least: 1,
                closes_only: false,
                only: Some(coins[0]),
            };
            spendable_coins(pick, &wallet, 0, 1, held)
        };
        let taken = for_one(&HashSet::new()).unwrap();
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].utxo.outpoint, coins[0]);
        assert!(for_one(&HashSet::from([coins[0]])).is_err());
    }
}
