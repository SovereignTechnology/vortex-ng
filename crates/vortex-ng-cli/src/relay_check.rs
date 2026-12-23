//! `vortex-ng relay-check`: the Nostr draft's relay conformance check against each relay named, all at once.

use vortex_ng_nostr::conformance::{CHECK_NETWORK, Outcome, Timing, check_relays};
use vortex_ng_round::round::runtime;

use crate::Failure;
use crate::market::relays;
use crate::tor::Way;
use crate::wallet::{failed, parse};

/// `vortex-ng relay-check --relays <url[,url...]> [--proxy <address> | --direct]`.
pub(crate) fn relay_check(rest: &[String]) -> Result<(), Failure> {
    let args = parse(rest, &["relays", "proxy"], &["direct"])?;
    let relays = relays(&args)?;
    if relays.is_empty() {
        return Err(Failure::Usage(
            "give the relays to check: `--relays <url[,url...]>`".into(),
        ));
    }
    // No network is named: Tor unless `--direct` (or `--proxy`) says otherwise.
    let outbound = Way::of(&args, None)?.outbound()?;
    let timing = Timing::default();
    println!(
        "Checking {} relay(s) from fresh keys, each step on a connection of its own. Offers, public messages and \
         deletions name the network `{CHECK_NETWORK}`; offers and gift wraps expire within {} s, and the check \
         waits for that, so it takes a little longer.",
        relays.len(),
        timing.expiry
    );
    let reports = runtime()?.block_on(check_relays(&relays, &outbound, timing));
    let mut failures = 0;
    for (relay, findings) in relays.iter().zip(reports) {
        println!("{relay}");
        for finding in findings {
            let (mark, detail) = match finding.outcome {
                Outcome::Pass => ("PASS", String::new()),
                Outcome::Fail(why) => {
                    failures += 1;
                    ("FAIL", format!(": {why}"))
                }
                Outcome::Note(what) => ("NOTE", format!(": {what}")),
            };
            // A reason can carry a relay's own words: no control character reaches the terminal.
            let detail: String = detail
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect();
            println!("  {mark}  {}{detail}", finding.check);
        }
    }
    if failures > 0 {
        return Err(failed(format!("{failures} check(s) failed")));
    }
    Ok(())
}
