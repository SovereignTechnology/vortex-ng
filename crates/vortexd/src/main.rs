//! `vortexd`: opens Lightning channels inside CoinJoin rounds, and mixes coins in rounds that open nothing, for a
//! program on the same machine that asks for them over a unix socket (bipnip; its `docs/executor-api.md` is the
//! contract, ADR 0009 the decision). It runs the same rounds as `vortex-ng coinjoin`, from the same code, and remembers
//! what it was asked to do: it can be stopped at any moment, and takes up what was left when it starts again.

mod journal;
mod mix;
mod request;
mod scan;
mod serve;
mod work;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use rustix::process::{DumpableBehavior, geteuid, set_dumpable_behavior};
use vortex_ng_cli::args::Args;
use vortex_ng_cli::session::{self, Session};
use vortex_ng_core::host::plain;
use vortex_ng_round::claims::Claims;
use vortex_ng_round::round::MAX_CHANNEL_WAIT;
use vortex_ng_round::{Failure, MAX_MAKERS};

use crate::journal::Journal;
use crate::request::Limits;
use crate::serve::Desk;
use crate::work::{Follower, Keeper, Manner};

const USAGE: &str = "\
vortexd: opens Lightning channels inside CoinJoin rounds, and mixes, asked over a local socket (pre-release, unaudited)

Usage:
  vortexd --socket <path> --wallet <file> where node lnd
          --max-capacity <sats> --max-fee <sats> --opens-per-day <n> [--mix-rounds-per-day <n>]
          [--makers <n>] [--min-makers <n>] [--wait <seconds>] [--fee-rate <sat/vB>] [--max-maker-fee <sats>]
          [--allow-bondless-fees] [--strict-routes] [--avoid-used] [--proxy <address> | --direct]
  vortexd --version

--socket <path>            Where to listen. The directory must be yours, and closed to everyone else (mode 700). Whoever
                           can open the socket can spend the wallet's coins on channels and on the fees of rounds,
                           within the limits below.
--max-capacity <sats>      The largest channel, whatever is asked for.
--max-fee <sats>           The most one round may cost, makers and miners together, whatever is asked for.
--opens-per-day <n>        How many channels may be asked for in any 24 hours. A request that failed before the channel's
                           peer was asked does not count.
--mix-rounds-per-day <n>   How many rounds that open nothing may be asked for in any 24 hours, all mixes together. Not
                           given, no mix is taken on.

where, node, lnd and the options of a round are those of `vortex-ng coinjoin`: see `vortex-ng --help`. The macaroon
needs `uri:/lnrpc.Lightning/PendingChannels` as well: a channel is abandoned only while the node still lists it as
waiting for its funding transaction. With `--rpc-user`, the node's password comes from `--rpc-password-file`. The
wallet's password is asked for once, at the start, unless `--password-file` names a file with it. The rounds of mixes
always leave out the makers of a week's earlier ones, as `--avoid-used` has every round do.

It hands out addresses of the wallet as well, to close channels to: at most 20 new ones in any 24 hours.

Each request is kept in <wallet>.intents/. Never delete a file there, nor put back an older one: vortexd goes by them.
When it starts, it lets go of every channel whose transaction never went out, and sends every transaction that may be
out, until it confirms or another one has taken one of its inputs for good. Never abandon one of its channels by hand
unless the request's file says `failed` or `conflicted`, whether or not there is a <wallet>.funding-<txid>.hex: until
then vortexd lets go of it itself, or sends its transaction as soon as it can. (The .hex, which `vortex-ng coinjoin`
keeps as well, may go once its channel is open.)

vortexd can be stopped at any moment. Do not leave it down for three days with a request open: the coins that it holds
for one stay held for close to that long, and are then free for every other command. It ends if Tor, the Bitcoin node or
the LND node does not answer when it starts, so let something start it again. The Bitcoin node must have every block
since the wallet's birthday.

Regtest, signet and testnet only.";

/// What went wrong, in words.
pub(crate) fn text(failure: Failure) -> String {
    match failure {
        Failure::Usage(why) | Failure::Failed(why) => why,
    }
}

/// Say `what` on standard error, whether or not anybody reads it, and without control characters: it can carry the words
/// of a server.
pub(crate) fn warn(what: impl std::fmt::Display) {
    let _ = writeln!(std::io::stderr(), "vortexd: {}", plain(&what.to_string()));
}

fn run(given: &[String]) -> Result<(), Failure> {
    let mut valued = session::options();
    valued.extend([
        "socket",
        "max-capacity",
        "max-fee",
        "opens-per-day",
        "mix-rounds-per-day",
        "makers",
        "min-makers",
        "wait",
        "fee-rate",
        "max-maker-fee",
    ]);
    let mut flags = session::FLAGS.to_vec();
    flags.extend(["allow-bondless-fees", "strict-routes", "avoid-used"]);
    let args = Args::parse(given, &valued, &flags).map_err(Failure::Usage)?;

    let socket = PathBuf::from(args.required("socket").map_err(Failure::Usage)?);
    let amount = |name: &str| {
        args.sats(name)
            .and_then(|sats| sats.ok_or_else(|| format!("`--{name} <sats>` is required")))
            .map_err(Failure::Usage)
    };
    args.required("opens-per-day").map_err(Failure::Usage)?;
    let limits = Limits {
        max_capacity_sat: amount("max-capacity")?,
        max_fee_sat: amount("max-fee")?,
        opens_per_day: args
            .number("opens-per-day", 0, 0..=1000)
            .map_err(Failure::Usage)?,
        mix_rounds_per_day: args
            .number("mix-rounds-per-day", 0, 0..=1000)
            .map_err(Failure::Usage)?,
    };
    let makers = args
        .number("makers", 3, 1..=MAX_MAKERS as u32)
        .map_err(Failure::Usage)?;
    let manner = Manner {
        makers: makers as usize,
        min_makers: args
            .number("min-makers", makers, 1..=makers)
            .map_err(Failure::Usage)? as usize,
        wait: args
            .number("wait", 15, 1..=MAX_CHANNEL_WAIT)
            .map_err(Failure::Usage)?,
        fee_rate: match args.get("fee-rate") {
            None => None,
            Some(_) => Some(
                args.number("fee-rate", 1, 1..=10_000)
                    .map_err(Failure::Usage)?,
            ),
        },
        max_maker_fee: args.sats("max-maker-fee").map_err(Failure::Usage)?,
        allow_bondless_fees: args.flag("allow-bondless-fees"),
        strict_routes: args.flag("strict-routes"),
        avoid_used: args.flag("avoid-used"),
    };

    // The wallet's keys are in here for as long as it runs: no other program of this user may look, and a crash leaves
    // no copy.
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|e| Failure::Failed(format!("other programs could not be kept out: {e}")))?;
    let session = Arc::new(Session::open(args)?);
    let wallet = session.wallet_path()?.to_owned();
    // A wrong option shows now, not at the first request, or when a channel is to be let go.
    session.node()?;
    session.lnd()?.may_list_waiting().map_err(|e| {
        Failure::Failed(format!(
            "the LND node does not list its pending channels (the macaroon needs \
             `uri:/lnrpc.Lightning/PendingChannels`): {e}"
        ))
    })?;
    let journal = Arc::new(Journal::open(&wallet).map_err(Failure::Failed)?);
    Claims::open(&wallet)
        .and_then(|claims| claims.check_writable())
        .map_err(Failure::Failed)?;
    work::settle_in(&journal, &wallet, session.file()).map_err(Failure::Failed)?;
    let listener = serve::bind(&socket).map_err(Failure::Failed)?;

    let spawn = |name: &str, work: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                // Without one of its threads the daemon would take requests that nobody works on.
                let _end = EndWithMe;
                work();
            })
            .map(|_| ())
            .map_err(|e| Failure::Failed(e.to_string()))
    };
    {
        let (journal, wallet) = (Arc::clone(&journal), wallet.clone());
        spawn(
            "keeper",
            Box::new(move || Keeper::new(&journal, &wallet).run()),
        )?;
    }
    {
        let (session, journal) = (Arc::clone(&session), Arc::clone(&journal));
        let wallet = wallet.clone();
        spawn(
            "follower",
            Box::new(move || Follower::new(&journal, &wallet).run(&session)),
        )?;
    }
    {
        let (session, journal) = (Arc::clone(&session), Arc::clone(&journal));
        let (wallet, manner) = (wallet.clone(), manner.clone());
        spawn(
            "rounds",
            Box::new(move || work::run_rounds(&session, &journal, &limits, &manner, &wallet)),
        )?;
    }
    warn(format_args!("listening on {}", socket.display()));
    let addresses = Arc::clone(&journal);
    serve::serve(
        &listener,
        &Arc::new(Desk {
            owner: geteuid(),
            journal,
            limits,
            manner,
            wallet,
            fresh_address: Mutex::new(Box::new(move |pit| {
                work::fresh_address(&session, &addresses, pit)
            })),
            undecided: Arc::default(),
        }),
    );
    Ok(())
}

/// Ends the program when the thread that holds it ends, which none of them does unless it panicked. Whatever was under
/// way is in the journal, for the next start.
struct EndWithMe;

impl Drop for EndWithMe {
    fn drop(&mut self) {
        warn("a part of the daemon stopped unexpectedly: it ends here. Start it again");
        std::process::exit(1);
    }
}

fn main() -> ExitCode {
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let result = match args {
        Ok(args) => match args.as_slice() {
            [only] if only == "--version" || only == "-V" => {
                println!("vortexd {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            [only] if only == "--help" || only == "-h" => {
                println!("{USAGE}");
                Ok(())
            }
            args => run(args),
        },
        Err(_) => Err(Failure::Failed("arguments must be UTF-8".into())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(why)) => {
            warn(why);
            let _ = writeln!(std::io::stderr(), "\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Failed(why)) => {
            warn(why);
            ExitCode::FAILURE
        }
    }
}
