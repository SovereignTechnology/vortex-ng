//! A taker's CoinJoin rounds on a wallet file, for the programs that run them: the `vortex-ng` command and the daemon
//! `vortexd`. What keeps a round's coins and its Lightning channel safe is here, once:
//!
//! - [`round`]: one round, from the choice of its coins to its broadcast. It holds the coins, records the
//!   commitment, has the channel's peer sign before the taker does, and keeps a copy of a channel's funding
//!   transaction before that is broadcast;
//! - [`mix`]: rounds one after another, each spending what the one before it paid;
//! - [`claims`], [`avoid`] and [`podle_log`]: the files beside the wallet file that every program using the wallet
//!   shares;
//! - [`coins`] and [`lnd`]: the coins a round may spend, from the wallet or from an LND node.
//!
//! The program that runs a round says what it wants in a [`Plan`], and is asked for the rest through [`Host`]. What
//! the round has to say goes there too ([`Host::say`]). Only that it waits for a Bitcoin node goes to standard error.

pub mod avoid;
pub mod claims;
pub mod coins;
pub mod files;
pub mod lnd;
pub mod mix;
pub mod podle_log;
pub mod round;
#[cfg(test)]
mod testing;

use std::fmt::Arguments;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

pub use vortex_ng_chain::network_name;
use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_channel::set::ChannelSet;
use vortex_ng_core::bitcoin::address::NetworkUnchecked;
use vortex_ng_core::bitcoin::{Address, Network, OutPoint, Transaction};
use vortex_ng_core::host::plain;
use vortex_ng_core::offer::Pit;
use vortex_ng_ln::funding::{ChannelKind, OpenRequest};
use vortex_ng_ln::lnd::Lnd;
use vortex_ng_wallet::MIXDEPTHS;

/// Why something did not succeed.
#[derive(Debug)]
pub enum Failure {
    /// What was asked for was not understood, or does not go together: the command line shows its usage.
    Usage(String),
    /// It was understood, and failed.
    Failed(String),
}

/// A [`Failure::Failed`] for `why`.
pub fn failed(why: impl std::fmt::Display) -> Failure {
    Failure::Failed(why.to_string())
}

/// The node at `url`, which has to be on `network` ([`CoreRpc::require`]).
pub fn log_in(url: &str, auth: &Auth, network: Network) -> Result<CoreRpc, Failure> {
    let rpc = CoreRpc::new(url, auth, Duration::from_secs(60)).map_err(failed)?;
    rpc.require(network)
        .map_err(|e| failed(format!("{url}: {e}")))?;
    Ok(rpc)
}

/// The most makers a round asks for.
pub const MAX_MAKERS: usize = 20;

/// Mainnet is refused, whoever asks: every command and round on a wallet passes here before it reads or holds
/// anything.
pub(crate) fn not_mainnet(network: Network) -> Result<(), Failure> {
    if network == Network::Bitcoin {
        return Err(failed(
            "mainnet is disabled in this pre-release: vortex-ng is unaudited",
        ));
    }
    Ok(())
}

/// Whose coins a round spends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The wallet's.
    Wallet,
    /// The wallet's, but only those a channel close paid it.
    Closes,
    /// This coin of the wallet, and no other that lies beside it.
    Coin(OutPoint),
    /// The LND node's own channel-close coins, the node signing (ADR 0008).
    Lnd {
        /// Whether several of them may go into one round.
        merge: bool,
    },
}

/// Where a round's CoinJoin output goes.
#[derive(Clone, Debug)]
pub enum Pays {
    /// The next mixdepth of the wallet.
    Wallet,
    /// This address.
    Address(Address<NetworkUnchecked>),
    /// The funding output of a channel the LND node opens for the round, whose capacity is the round's amount.
    Channel(OpenRequest),
}

/// One round, as asked for.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The wallet file, which the files its commands share are kept beside.
    pub wallet: PathBuf,
    /// The pit.
    pub pit: Pit,
    /// The amount in sat, or `None` for a sweep: everything in the mixdepth, or the one coin of [`Source::Coin`], with
    /// no change.
    pub amount: Option<u64>,
    /// How many makers.
    pub makers: usize,
    /// With how few of them the round goes on when others fail.
    pub min_makers: usize,
    /// The mixdepth whose coins are spent; for a round from the LND node, the one whose coin is committed to.
    pub mixdepth: u32,
    /// How long offers are gathered, in seconds.
    pub wait: u32,
    /// The mining fee rate in sat/vB; the node's estimate when not given.
    pub fee_rate: Option<u32>,
    /// The most one maker may charge, in sat: 0.1 % of the amount, and at least 2,000, when not given.
    pub max_maker_fee: Option<u64>,
    /// The most the round may cost in all, makers' fees and mining fee together, in sat. The makers are chosen to
    /// leave room for the mining fee, and what the round really costs is checked before anything is signed.
    pub max_cost: Option<u64>,
    /// Whether a maker without a fidelity bond may charge a fee.
    pub allow_bondless_fees: bool,
    /// Whether only what a maker sent itself counts, on every channel.
    pub strict_routes: bool,
    /// Whether the makers of earlier rounds are left out, and this round's recorded (`<wallet>.avoid`).
    pub avoid_used: bool,
    /// How deep each of the wallet's coins going in must be.
    pub min_confirmations: u32,
    /// Whose coins are spent.
    pub source: Source,
    /// Where the CoinJoin output goes.
    pub pays: Pays,
    /// A coin the round must spend, or not run: the one the round before it in a mix paid.
    pub spends: Option<OutPoint>,
    /// Coins of the wallet that the round leaves alone even if no command holds them: those of a transaction that may
    /// be out, say, which only the program that runs the round knows of.
    pub leave: Vec<OutPoint>,
    /// The Unix second after which the round broadcasts nothing. It does not start with less than a round's time left
    /// before it. The clock is looked at right before the call that sends the transaction, and that call may take a
    /// minute: a deadline that others go by has to be later by that much. Before [`Stage::Broadcasting`] nothing is
    /// sent, whatever the clock says.
    pub broadcast_by: Option<u64>,
    /// The name the round's coins are held under in `<wallet>.claims` ([`claims::Claims::held_as`]), so that a program
    /// can hold a coin for a round that comes later. A name nobody else has, made for the round, when not given.
    pub holder: Option<String>,
}

/// How far a round has come, for the program that runs it ([`Host::reached`]).
#[derive(Clone, Copy, Debug)]
pub enum Stage<'a> {
    /// The channel's peer is about to be asked to sign for the funding output `funding`. If the program dies from here
    /// on, the node may be left holding the channel pending there. An error ends the round: the peer is not asked, and
    /// the node is told to cancel the open.
    AskingPeer {
        /// The channel's funding output.
        funding: OutPoint,
    },
    /// The peer has signed, and the node holds the channel pending at `funding`. An error ends the round: nothing is
    /// signed, and the node is told to abandon the channel.
    PeerSigned {
        /// The channel's funding output.
        funding: OutPoint,
    },
    /// `tx` is signed. Once this has returned it is kept beside the wallet, if it funds a channel
    /// ([`round::funding_copy`]), and broadcast. Until then only the round and the program have it, and the Bitcoin
    /// node, which was asked whether it would take it. With an error neither happens, but a channel stays pending all
    /// the same: the program may have written the transaction down before it failed, and send it one day. Letting that
    /// channel go is then left to the program.
    Broadcasting {
        /// The signed transaction.
        tx: &'a Transaction,
        /// The funding output of the channel the round opens, if it opens one.
        funding: Option<OutPoint>,
        /// The CoinJoin output that stays in the wallet ([`Pays::Wallet`]), if one does.
        kept: Option<OutPoint>,
    },
}

impl Plan {
    /// Whether the parts of the plan go together. A round checks this before it does anything.
    pub fn check(&self) -> Result<(), Failure> {
        let wrong = |why: &str| Err(Failure::Usage(why.into()));
        if self.amount == Some(0) {
            return wrong("a round's amount is at least 1 sat");
        }
        if self.makers == 0 || !(1..=self.makers).contains(&self.min_makers) {
            return wrong("a round needs at least one maker, and no more than it asks for");
        }
        if self.makers > MAX_MAKERS {
            return wrong("a round asks for at most 20 makers");
        }
        if self.mixdepth >= MIXDEPTHS {
            return wrong("no such mixdepth");
        }
        let from_lnd = matches!(self.source, Source::Lnd { .. });
        if from_lnd && self.amount.is_none() {
            return wrong("a sweep spends a mixdepth of the wallet, not the LND node's coins");
        }
        let Pays::Channel(request) = &self.pays else {
            return Ok(());
        };
        if from_lnd {
            return wrong("a channel is funded from the wallet's coins, not the LND node's");
        }
        if self.amount.is_none() {
            return wrong("a channel needs an amount: a sweep's is not known in time");
        }
        if self.wait > round::MAX_CHANNEL_WAIT {
            return wrong("a channel's peer does not wait that long for the whole round");
        }
        if request.announce && request.kind == ChannelKind::Taproot {
            return wrong("a taproot channel cannot be announced");
        }
        if self.pit != funding_pit(request.kind) {
            return wrong("the channel's funding output does not belong in this pit");
        }
        Ok(())
    }
}

/// The pit whose rounds pay outputs like the funding output of a channel of this kind: a taproot channel is funded
/// in `tr0`, an anchors channel in `wsh0`.
pub fn funding_pit(kind: ChannelKind) -> Pit {
    match kind {
        ChannelKind::Taproot => Pit::Tr0,
        ChannelKind::Anchors => Pit::Wsh0,
    }
}

/// What a round asks of the program that runs it.
pub trait Host: Sync {
    /// The LND node. Asked for only by a round that spends its coins or opens a channel on it, before anything is
    /// held. The round checks that it is on the wallet's network.
    fn lnd(&self) -> Result<Lnd, Failure>;
    /// Whether to go on, once the round has said what it will do. With an error, nothing is sent.
    fn confirm(&self) -> Result<(), Failure>;
    /// The channels to the makers, connected on `runtime`. This comes before the coins are held or a commitment is
    /// used: channels that cannot be reached cost neither. Outside regtest, connect to none that may not be used there
    /// ([`Channel::beyond_regtest`](vortex_ng_channel::Channel::beyond_regtest)): the round refuses such a set and
    /// sends nothing on it, but its servers would have seen the connection. There, also connect through Tor unless the
    /// user chose otherwise: a relay sees which address a connection comes from, and the round cannot tell.
    fn channels(&self, runtime: &tokio::runtime::Runtime) -> Result<ChannelSet, Failure>;
    /// The Bitcoin node, logged in to again after a restart; `None` when it cannot be reached yet, or not without
    /// asking for its password again. The round checks its network before it asks it for anything.
    fn log_in_again(&self) -> Option<CoreRpc>;
    /// The round has come this far. A program that has to pick a round up after it was stopped writes this down before
    /// it returns; with an error, the round does not go on ([`Stage`] says what becomes of it).
    ///
    /// The round's own error does not say whether the LND node did let a channel go: the node may have been away for
    /// longer than the round tries. A program that has to know asks the node: [`Lnd::abandon_waiting`]. That also says
    /// for how long it has to go on asking when the round stopped after [`Stage::AskingPeer`] and before
    /// [`Stage::PeerSigned`], where an answer of "none waits there" is not the last word, and which macaroon it takes.
    fn reached(&self, _stage: Stage<'_>) -> Result<(), String> {
        Ok(())
    }
    /// A line on how the round goes, for whoever watches it. It names coins, amounts and transactions. It goes to
    /// standard output, unless the program has another place for it, or none.
    fn say(&self, line: Arguments<'_>) {
        // The reader of the output being gone must not stop the round: `println!` panics then.
        let _ = writeln!(std::io::stdout(), "{line}");
    }
    /// [`Host::say`] for what went wrong and what is to be done about it by hand: on standard error.
    fn warn(&self, line: Arguments<'_>) {
        warn(line);
    }
}

/// Print a line on standard error, without control characters: it can carry the words of a server. And whether or not
/// anybody can read it there: `eprintln!` panics when nobody can.
pub fn warn(line: Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "vortex-ng: {}", plain(&line.to_string()));
}

#[cfg(test)]
mod tests {
    use vortex_ng_core::bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

    use super::*;

    fn plan() -> Plan {
        Plan {
            wallet: "wallet.json".into(),
            pit: Pit::Tr0,
            amount: Some(1_000_000),
            makers: 3,
            min_makers: 3,
            mixdepth: 0,
            wait: 15,
            fee_rate: None,
            max_maker_fee: None,
            max_cost: None,
            allow_bondless_fees: false,
            strict_routes: false,
            avoid_used: false,
            min_confirmations: 1,
            source: Source::Wallet,
            pays: Pays::Wallet,
            spends: None,
            leave: Vec::new(),
            broadcast_by: None,
            holder: None,
        }
    }

    fn channel(kind: ChannelKind, announce: bool) -> Pays {
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        Pays::Channel(OpenRequest {
            peer: PublicKey::from_secret_key(&Secp256k1::new(), &key),
            peer_address: None,
            capacity_sat: 0,
            announce,
            kind,
        })
    }

    #[test]
    fn a_plan_whose_parts_do_not_go_together_is_refused() {
        let from_lnd = Source::Lnd { merge: false };
        let taproot = || channel(ChannelKind::Taproot, false);
        let fine = [
            plan(),
            Plan {
                amount: None,
                ..plan()
            },
            Plan {
                source: from_lnd,
                ..plan()
            },
            Plan {
                pays: taproot(),
                wait: round::MAX_CHANNEL_WAIT,
                ..plan()
            },
            Plan {
                pays: channel(ChannelKind::Anchors, true),
                pit: Pit::Wsh0,
                ..plan()
            },
        ];
        for plan in fine {
            assert!(plan.check().is_ok(), "{plan:?}");
        }
        let wrong = [
            Plan {
                amount: Some(0),
                ..plan()
            },
            Plan {
                makers: 0,
                min_makers: 0,
                ..plan()
            },
            Plan {
                min_makers: 0,
                ..plan()
            },
            Plan {
                min_makers: 4,
                ..plan()
            },
            Plan {
                makers: MAX_MAKERS + 1,
                ..plan()
            },
            Plan {
                makers: usize::MAX,
                min_makers: 1,
                ..plan()
            },
            Plan {
                mixdepth: MIXDEPTHS,
                ..plan()
            },
            Plan {
                amount: None,
                source: from_lnd,
                ..plan()
            },
            Plan {
                pays: taproot(),
                source: from_lnd,
                ..plan()
            },
            Plan {
                pays: taproot(),
                amount: None,
                ..plan()
            },
            Plan {
                pays: taproot(),
                wait: round::MAX_CHANNEL_WAIT + 1,
                ..plan()
            },
            Plan {
                pays: channel(ChannelKind::Taproot, true),
                ..plan()
            },
            Plan {
                pays: taproot(),
                pit: Pit::Wsh0,
                ..plan()
            },
            Plan {
                pays: channel(ChannelKind::Anchors, false),
                ..plan()
            },
        ];
        for plan in wrong {
            assert!(matches!(plan.check(), Err(Failure::Usage(_))), "{plan:?}");
        }
    }
}
