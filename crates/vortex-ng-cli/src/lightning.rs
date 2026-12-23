//! `vortex-ng lnd-coins`, and the LND node that `coinjoin --from-lnd` and `--open-channel` name (what a round does
//! with it: `vortex_ng_round::lnd`).

use std::path::Path;

use vortex_ng_core::bitcoin::Network;
use vortex_ng_ln::lnd::Lnd;
use vortex_ng_round::lnd::pit_of;

use crate::Failure;
use crate::args::Args;
use crate::wallet::{self, failed, network_name, parse};

/// The options that say how to reach an LND node.
pub(crate) const OPTIONS: [&str; 3] = ["lnd-rest", "lnd-tls-cert", "lnd-macaroon"];

/// The node the options name, checked to be on `network`.
pub(crate) fn connect(args: &Args, network: Network) -> Result<Lnd, Failure> {
    if network == Network::Bitcoin {
        return Err(failed(
            "mainnet is disabled in this pre-release: vortex-ng is unaudited",
        ));
    }
    let required = |name| args.required(name).map_err(Failure::Usage);
    let lnd = Lnd::open(
        required("lnd-rest")?,
        Path::new(required("lnd-tls-cert")?),
        Path::new(required("lnd-macaroon")?),
    )
    .map_err(failed)?;
    let on = lnd.network().map_err(failed)?;
    if on != network_name(network) {
        return Err(failed(format!(
            "the LND node is on {on}, not {}",
            network_name(network)
        )));
    }
    Ok(lnd)
}

/// `vortex-ng lnd-coins`: the node's confirmed coins, with the ones a channel close paid it marked by the
/// node's own records.
pub(crate) fn lnd_coins(rest: &[String]) -> Result<(), Failure> {
    let mut valued = vec!["network"];
    valued.extend(OPTIONS);
    let args = parse(rest, &valued, &["closes-only", "outpoints"])?;
    let network = wallet::network(&args)?;
    let lnd = connect(&args, network)?;
    let mut coins = lnd.coins().map_err(failed)?;
    let reserve = lnd.anchor_reserve().map_err(failed)?;
    if args.flag("closes-only") {
        coins.retain(|coin| coin.close.is_some());
    }
    coins.sort_by_key(|coin| std::cmp::Reverse(coin.txout.value));
    println!("LND wallet ({})", network_name(network));
    let (mut total, mut close_count, mut close_total) = (0u64, 0usize, 0u64);
    for coin in &coins {
        let sats = coin.txout.value.to_sat();
        let pit = pit_of(&coin.txout.script_pubkey).map_or("-", |(_, name)| name);
        let depth = format!("{} conf", coin.confirmations);
        let origin = coin.close.map_or_else(String::new, |kind| {
            format!("channel close: {}", kind.describe())
        });
        let outpoint = if args.flag("outpoints") {
            format!("  {}", coin.outpoint)
        } else {
            String::new()
        };
        println!("  {sats:>14} sat  {depth:>11}  {pit:<4} {origin}{outpoint}");
        total += sats;
        if coin.close.is_some() {
            close_count += 1;
            close_total += sats;
        }
    }
    println!(
        "{} coin(s), {total} sat; {close_count} coin(s), {close_total} sat of it from channel closes.",
        coins.len()
    );
    println!(
        "The node keeps {reserve} sat for its anchor channels: a round will not spend into it."
    );
    Ok(())
}
