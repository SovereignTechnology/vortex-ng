//! The message channel a vortex-ng maker or taker runs over.
//!
//! JoinMarket separates its protocol (commands, NaCl sessions, PoDLE, fidelity bonds) from the message
//! channel that carries it: public messages to everyone, private messages to a nick, offers, and the
//! `!hp2` broadcast (JMP-0001). vortex-ng's maker and taker are state machines that speak the protocol; the
//! drivers in `vortex-ng-node` connect them to a [`Channel`]. Nostr (`vortex-ng-nostr`) is one; JoinMarket's
//! onion directories and IRC are others (ADR 0007).
//!
//! A channel signs the private lines it sends with its own nick key and `hostid`, and hands the driver only
//! lines it has verified. How a peer is reached on the channel is the channel's business: it hands the
//! driver an opaque [`Channel::Route`] with each message, and the driver gives the route back to answer.

pub mod set;
pub mod socks;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
pub mod tls;
#[cfg(feature = "tor")]
pub mod tor;

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use vortex_ng_core::command::Command;
use vortex_ng_core::line::{LineError, PrivMsg};
use vortex_ng_core::offer::{Offer, Pit};

/// Most unlinked lines ([`Channel::publish_unlinked`]) a channel publishes at once.
pub const MAX_UNLINKED: usize = 4;
/// How long a task on the side may run before it is given up, so that stalled ones cannot keep every place.
pub const SIDE_TASK_LIMIT: Duration = Duration::from_secs(120);

/// Work a channel does on the side, at most a fixed number at once and each for at most [`SIDE_TASK_LIMIT`], so
/// that a peer who stalls it cannot hold up the driver's loop and every round in it.
#[derive(Clone, Debug)]
pub struct SideTasks {
    running: Arc<AtomicUsize>,
    max: usize,
}

/// A place among the running tasks, given back when the task ends or is aborted.
struct SidePlace(Arc<AtomicUsize>);

impl Drop for SidePlace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl SideTasks {
    /// Room for `max` tasks at once.
    pub fn new(max: usize) -> SideTasks {
        SideTasks {
            running: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    /// Start `work`, or refuse it when the room is taken.
    pub fn spawn(
        &self,
        work: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), ChannelError> {
        self.spawn_within(SIDE_TASK_LIMIT, work)
    }

    /// Start `work` for at most `limit` instead of [`SIDE_TASK_LIMIT`] (work whose own steps are bounded, and add
    /// up to more), or refuse it when the room is taken. When the time is up, `work` is dropped, and with it
    /// whatever it was doing (tasks it spawned are not: keep its work in `work` itself).
    pub fn spawn_within(
        &self,
        limit: Duration,
        work: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), ChannelError> {
        self.take()?.spawn_within(limit, work);
        Ok(())
    }

    /// Take a place for work started later ([`SideSlot::spawn_within`]), or refuse when the room is taken. A place
    /// not used is given back when it is dropped, so work that needs a place in several rooms can take them all
    /// before it starts any.
    pub fn take(&self) -> Result<SideSlot, ChannelError> {
        self.running
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < self.max).then_some(n + 1)
            })
            .map_err(|_| ChannelError::Transport("too many lines being published".into()))?;
        Ok(SideSlot(SidePlace(Arc::clone(&self.running))))
    }
}

/// A place taken among a room's tasks ([`SideTasks::take`]) for work not started yet.
pub struct SideSlot(SidePlace);

impl SideSlot {
    /// Start `work` in this place for at most `limit`, as [`SideTasks::spawn_within`] does.
    pub fn spawn_within(self, limit: Duration, work: impl Future<Output = ()> + Send + 'static) {
        let place = self.0;
        tokio::spawn(async move {
            let _place = place;
            let _ = tokio::time::timeout(limit, work).await;
        });
    }
}

/// Why a channel operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelError {
    /// An argument breaks the channel's rules, or a peer cannot be reached on it.
    Invalid(&'static str),
    /// A private-message line could not be signed or did not verify (JMP-0001 nick signature).
    Line(LineError),
    /// Sending or receiving failed; the text says how.
    Transport(String),
}

impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChannelError::Invalid(why) => f.write_str(why),
            ChannelError::Line(e) => write!(f, "{e}"),
            ChannelError::Transport(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for ChannelError {}

/// A message that arrived on a channel and passed all of its checks, with the way back to its sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Incoming<R> {
    /// A verified JMP-0001 private message.
    Private {
        /// The line, its signature checked against the sender's nick and the channel's `hostid`.
        msg: PrivMsg,
        /// How to answer the sender.
        route: R,
    },
    /// A maker's offers as the channel announces them publicly. Not authoritative: a taker acts on the
    /// offers a maker sends privately in answer to `!orderbook` (JMP-0001); public offers only tell it who
    /// is there.
    Offers {
        /// The maker's nick.
        nick: String,
        /// Its offers.
        offers: Vec<Offer>,
        /// How to reach it.
        route: R,
    },
    /// A public message: `!orderbook`, `!hp2` or `!cancel`.
    Public {
        /// The sender's nick.
        nick: String,
        /// The commands.
        commands: Vec<Command>,
        /// How to answer it.
        route: R,
    },
}

/// What [`Channel::receive`] came back with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next<R> {
    /// A message.
    Message(Incoming<R>),
    /// Nothing arrived in time.
    Timeout,
    /// The channel has stopped and nothing more will arrive.
    Closed,
}

/// A message channel for one nick.
pub trait Channel: Send + Sync {
    /// How a peer is reached on this channel; kept by the driver per nick and handed back to answer.
    type Route: Clone + std::fmt::Debug + Send + Sync + 'static;

    /// This channel's nick.
    fn nick(&self) -> &str;

    /// The nick this channel uses toward the peer reached by `route` (what a fidelity-bond proof from that
    /// peer is made out to). One nick per channel, so normally [`Channel::nick`]; a set of channels can use
    /// a different nick on each.
    fn nick_on(&self, route: &Self::Route) -> &str {
        let _ = route;
        self.nick()
    }

    /// Which channel `route` leads through, for keeping per-channel state (a rate limit) apart. `0` for a
    /// single channel.
    fn channel_of(&self, route: &Self::Route) -> usize {
        let _ = route;
        0
    }

    /// Whether a private line that came by `route` had its sender and recipient authenticated by the
    /// channel itself, beyond the line's own signature (which covers neither the command nor the
    /// recipient). Where they are not, a line seen once can be delivered again to anyone, so a driver must
    /// not act on a lone `!error`.
    fn authenticates(&self, route: &Self::Route) -> bool;

    /// Whether a private line that came by `route` can only have been written by the peer it names, or
    /// delivered by that peer's own connection to us, which no directory or server in between can add lines
    /// to: on Nostr the gift wrap's sender, on onion a direct connection. A relaying directory or an IRC
    /// server can deliver any line a peer ever signed (the signature covers neither the command nor the
    /// recipient), so what arrives that way can be a signed line of another exchange. Not the same as
    /// [`Channel::authenticates`], which a direct onion connection fails: the directory chose whom we
    /// connected to. Defaults to `authenticates`.
    fn first_hand(&self, route: &Self::Route) -> bool {
        self.authenticates(route)
    }

    /// Whether this channel may carry a round on another network than regtest. In this pre-release only Nostr may
    /// (ADR 0007), so a channel that does not say otherwise may not.
    fn beyond_regtest(&self) -> bool {
        false
    }

    /// Start receiving private messages, and also offers and public messages as asked.
    fn listen(
        &self,
        offers: bool,
        public: bool,
    ) -> impl Future<Output = Result<(), ChannelError>> + Send;

    /// Sign and send a private message `!command body` to `to`, reached by `route`. `Ok` says that it is on its
    /// way, not that it arrived. How long a peer, or what it is reached through, takes over a maker's answers must
    /// not hold up the driver's loop: anybody can ask for one.
    fn send_private(
        &self,
        route: &Self::Route,
        to: &str,
        command: &str,
        body: &str,
    ) -> impl Future<Output = Result<(), ChannelError>> + Send;

    /// Ask every maker for its offers (public `!orderbook`).
    fn ask_orderbook(&self) -> impl Future<Output = Result<(), ChannelError>> + Send;

    /// Announce this nick's offers in `pit` publicly, replacing what it announced before.
    fn announce_offers(
        &self,
        pit: Pit,
        offers: &[Offer],
    ) -> impl Future<Output = Result<(), ChannelError>> + Send;

    /// Withdraw this nick's public offers in `pit`.
    fn withdraw_offers(&self, pit: Pit) -> impl Future<Output = Result<(), ChannelError>> + Send;

    /// Make a public line known without linking it to this nick: what a maker does with a taker's PoDLE
    /// commitment (`!hp2`). Each channel has its own way.
    fn publish_unlinked(&self, line: &str)
    -> impl Future<Output = Result<(), ChannelError>> + Send;

    /// The driver is about to talk privately to these peers (a taker, to the makers it chose). A channel that
    /// can reach a peer more directly than through what relays its lines may get ready to: the onion channel
    /// opens direct connections to makers that serve an onion. It waits a bounded time and never fails: a
    /// peer it cannot reach directly is reached as before.
    fn prepare(&self, peers: &[(String, Self::Route)]) -> impl Future<Output = ()> + Send {
        let _ = peers;
        async {}
    }

    /// A maker's round with the peer reached by `route` goes on, and that peer has shown a coin for it. A channel that
    /// lets anybody connect to it, and runs short of places, keeps this peer's connection for a while. Most have
    /// nothing to keep.
    fn keep(&self, route: &Self::Route) {
        let _ = route;
    }

    /// Wait up to `wait` for the next message.
    fn receive(&mut self, wait: Duration) -> impl Future<Output = Next<Self::Route>> + Send;

    /// Stop.
    fn shutdown(&self) -> impl Future<Output = ()> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_place_taken_holds_the_room_until_its_work_ends_or_it_is_dropped() {
        let room = SideTasks::new(2);
        let first = room.take().unwrap();
        let second = room.take().unwrap();
        assert!(room.take().is_err(), "the room is full");
        assert!(room.spawn(async {}).is_err());
        drop(first);
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        second.spawn_within(Duration::from_secs(60), async {
            let _ = wait.await;
        });
        let third = room.take().unwrap();
        assert!(room.take().is_err(), "the running work keeps its place");
        drop(third);
        go.send(()).unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while room.running.load(Ordering::SeqCst) != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the work's place came back"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(room.take().is_ok() && room.take().is_ok());
    }
}
