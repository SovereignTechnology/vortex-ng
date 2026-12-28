//! The LND half of a round from the node (ADR 0008): the coins a channel close left in its own wallet, spent with the
//! node signing.

use std::collections::HashSet;

use vortex_ng_core::bitcoin::{Network, OutPoint, Script, TxOut};
use vortex_ng_core::offer::Pit;
use vortex_ng_core::podle::Podle;
use vortex_ng_ln::lnd::{Lnd, keeps_reserve};
use vortex_ng_taker::{TakerConfig, choose_external, podle_for};
use vortex_ng_wallet::PitWallet;

use crate::coins::{confirmed_coins, taker_failed};
use crate::podle_log::PodleLog;
use crate::{Failure, failed, network_name};

/// `lnd`, which has to say that it is on `network`.
pub fn on_network(lnd: Lnd, network: Network) -> Result<Lnd, Failure> {
    let on = lnd.network().map_err(failed)?;
    if on != network_name(network) {
        return Err(failed(format!(
            "the LND node is on {on}, not {}",
            network_name(network)
        )));
    }
    Ok(lnd)
}

/// The pit a coin of this script can be spent in, if any: an LND wallet holds P2WPKH and P2TR coins.
pub fn pit_of(script: &Script) -> Option<(Pit, &'static str)> {
    if script.is_p2wpkh() {
        Some((Pit::Sw0, "sw0"))
    } else if script.is_p2tr() {
        Some((Pit::Tr0, "tr0"))
    } else {
        None
    }
}

/// What a round from the node spends and commits to.
pub(crate) struct Selection {
    /// The node's coins going in: channel-close coins of the pit, and no others.
    pub(crate) inputs: Vec<(OutPoint, TxOut)>,
    /// The commitment, from a coin of the vortex-ng wallet: the node cannot prove one.
    pub(crate) podle: Podle,
    /// The wallet's coin committed to. It is not spent in the round, but it must stay unspent until the makers
    /// have checked the commitment.
    pub(crate) committed: (OutPoint, TxOut),
}

/// How a selection may spend the wallet.
#[derive(Clone, Copy)]
pub(crate) struct Spend<'a> {
    /// Whether the node's channel-close coins may be merged into one round.
    pub(crate) merge: bool,
    /// Coins that are not ours to spend: another command on this wallet holds them, or a transaction in no block yet
    /// has spent them.
    pub(crate) held: &'a HashSet<OutPoint>,
}

/// Choose the node's close coins for a round in `cfg`'s pit, leaving what the node must keep for its anchor
/// channels, and a commitment from `mixdepth` of `wallet`.
pub(crate) fn select(
    lnd: &Lnd,
    cfg: &TakerConfig,
    wallet: &PitWallet,
    mixdepth: u32,
    height: u32,
    log: &PodleLog,
    spend: Spend<'_>,
) -> Result<Selection, Failure> {
    let Spend { merge, held } = spend;
    let coins = lnd.coins().map_err(failed)?;
    let closes: Vec<_> = coins
        .iter()
        .filter(|coin| coin.close.is_some())
        .cloned()
        .collect();
    if closes.is_empty() {
        return Err(failed(
            "the LND node's wallet holds no confirmed coin from a channel close (a force close counts \
             once the node has resolved all of it)",
        ));
    }
    let other_pit = closes
        .iter()
        .filter(|coin| pit_of(&coin.txout.script_pubkey).is_none_or(|(pit, _)| pit != cfg.pit))
        .count();
    let usable: Vec<(OutPoint, TxOut)> = closes
        .into_iter()
        .filter(|coin| pit_of(&coin.txout.script_pubkey).is_some_and(|(pit, _)| pit == cfg.pit))
        .map(|coin| (coin.outpoint, coin.txout))
        .collect();
    if usable.is_empty() {
        return Err(failed(format!(
            "none of the node's {other_pit} channel-close coin(s) can be spent in this pit: \
             `vortex-ng lnd-coins --closes-only` shows each coin's pit, and `--pit` picks one"
        )));
    }
    let inputs = choose_external(cfg, usable, merge).map_err(taker_failed)?;
    let spending: Vec<OutPoint> = inputs.iter().map(|(outpoint, _)| *outpoint).collect();
    let reserve = lnd.anchor_reserve().map_err(failed)?;
    if !keeps_reserve(&coins, &spending, reserve) {
        return Err(failed(format!(
            "this round would leave the LND wallet under the {reserve} sat it must keep to fee-bump the \
             force close of its open anchor channels: nothing was sent"
        )));
    }
    let (podle, committed) = commitment(wallet, mixdepth, cfg.amount, height, log, held)?;
    Ok(Selection {
        inputs,
        podle,
        committed,
    })
}

/// A fresh commitment from the smallest suitable coin of `mixdepth`. Makers see this coin and can tie it to
/// the round, so it must not tie anything else: it comes from the round's own mixdepth, never from a
/// CoinJoin (that would show makers whose output it was), and never from a coin already committed to
/// (that would let a maker in both rounds link two channels).
fn commitment(
    wallet: &PitWallet,
    mixdepth: u32,
    amount: u64,
    height: u32,
    log: &PodleLog,
    held: &HashSet<OutPoint>,
) -> Result<(Podle, (OutPoint, TxOut)), Failure> {
    let mut fit = Vec::new();
    // A coin another command on this wallet holds is not ours to show makers as a commitment either.
    for coin in confirmed_coins(wallet, mixdepth, height)? {
        if !held.contains(&coin.utxo.outpoint)
            && coin.fit_to_commit(amount)
            && !wallet
                .came_from_coinjoin(mixdepth, &coin.utxo.outpoint)
                .map_err(failed)?
        {
            fit.push(coin);
        }
    }
    fit.sort_by_key(|coin| coin.utxo.txout.value);
    for coin in &fit {
        let podles = (0..3u8)
            .map(|index| podle_for(wallet, mixdepth, &coin.utxo, index))
            .collect::<Result<Vec<_>, _>>()
            .map_err(taker_failed)?;
        if podles
            .iter()
            .all(|podle| !log.contains(&podle.commitment()))
            && let Some(podle) = podles.into_iter().next()
        {
            return Ok((podle, (coin.utxo.outpoint, coin.utxo.txout.clone())));
        }
    }
    Err(failed(format!(
        "the node cannot prove a PoDLE, so mixdepth {mixdepth} of this wallet needs a coin of the pit to \
         commit to: five confirmations, a fifth of the amount, not from a CoinJoin, and never committed to \
         before (each one serves one round, so that no maker can link two)"
    )))
}

/// With the coins leased, and before any maker hears of them: the node still keeps its reserve, and will
/// sign. A commitment spent on a round that cannot finish is lost, and makers would have seen the coins.
pub(crate) fn check_before_round(lnd: &Lnd, inputs: &[(OutPoint, TxOut)]) -> Result<(), Failure> {
    let spending: Vec<OutPoint> = inputs.iter().map(|(outpoint, _)| *outpoint).collect();
    let reserve = lnd.anchor_reserve().map_err(failed)?;
    if !keeps_reserve(&lnd.coins().map_err(failed)?, &spending, reserve) {
        return Err(failed(format!(
            "the LND wallet would fall under the {reserve} sat it must keep for its anchor channels: \
             nothing was sent"
        )));
    }
    lnd.check_can_sign(inputs).map_err(failed)
}
