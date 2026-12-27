//! The wallet's coins a round may spend, and the commitment it makes to one of them.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::path::Path;

use vortex_ng_chain::ChainLookup;
use vortex_ng_core::bitcoin::{OutPoint, TxOut};
use vortex_ng_core::lnclose::CloseEvidence;
use vortex_ng_core::offer::Pit;
use vortex_ng_taker::{
    Coin, PODLE_MIN_CONFIRMATIONS, PODLE_MIN_PERCENT, TakerConfig, TakerError, choose_coins,
    least_sweep_amount, podle_for,
};
use vortex_ng_wallet::PitWallet;

use crate::claims::Claims;
use crate::podle_log::PodleLog;
use crate::{Failure, failed, not_mainnet};

/// Which of the wallet's coins a round takes, among those nobody else holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pick {
    /// How deep a coin must be. A mix round asks five, the depth makers want of a commitment, so none of its inputs
    /// is shallower, a payment that arrived meanwhile included.
    pub least: u32,
    /// Only the coins a channel close paid the wallet.
    pub closes_only: bool,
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

/// The coins of `mixdepth` that look unspent to the wallet and are not: a transaction spends them that is in no block
/// yet, or in none of those the wallet has read.
pub(crate) fn spent_meanwhile(
    chain: &impl ChainLookup,
    pit_wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
) -> Result<Vec<OutPoint>, Failure> {
    let mut spent = Vec::new();
    for coin in confirmed_coins(pit_wallet, mixdepth, height)? {
        let outpoint = coin.utxo.outpoint;
        if chain.utxo(&outpoint).map_err(failed)?.is_none() {
            spent.push(outpoint);
        }
    }
    Ok(spent)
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

/// The coins of `mixdepth` for a round, and a commitment to one of them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn wallet_coins(
    pick: Pick,
    cfg: &TakerConfig,
    pit_wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
    log: &PodleLog,
    held: &HashSet<OutPoint>,
    sweep: bool,
) -> Result<(Vec<(OutPoint, TxOut)>, vortex_ng_core::podle::Podle), Failure> {
    let candidates = spendable_coins(pick, pit_wallet, mixdepth, height, held)?;
    let chosen = if sweep {
        // Every coin: a sweep leaves nothing behind. The commitment comes from the largest that fits.
        let mut all = candidates;
        all.sort_by_key(|coin| Reverse(coin.utxo.txout.value));
        all
    } else {
        choose_coins(cfg, candidates).map_err(taker_failed)?
    };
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

    /// A node that has this coin unspent, and no other.
    struct Node(OutPoint);

    impl ChainLookup for Node {
        fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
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
    fn a_coin_that_a_transaction_in_no_block_yet_spends_is_left_alone() {
        let (wallet, coins) = paid(&[(0, 0), (0, 1), (1, 0)]);
        // The wallet has them all unspent, and the node one of them.
        let node = Node(coins[1]);
        let spent = spent_meanwhile(&node, &wallet, 0, 1).unwrap();
        assert_eq!(spent, [coins[0]]);
        let any = Pick {
            least: 1,
            closes_only: false,
        };
        let left = spendable_coins(any, &wallet, 0, 1, &HashSet::from_iter(spent)).unwrap();
        let left: Vec<OutPoint> = left.into_iter().map(|coin| coin.utxo.outpoint).collect();
        assert_eq!(left, [coins[1]]);
    }
}
