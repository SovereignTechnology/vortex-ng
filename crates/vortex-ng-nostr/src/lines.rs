//! A nick's private lines on their way.
//!
//! They go to relays the recipient chose, and anybody can ask a maker for one. If the driver's loop waited for those
//! relays to take a line, a stranger with a silent one would hold the loop, and every round in it, for as long as a
//! relay has to answer. So a line is handed over at once, in the order the lines are given, and what becomes of it is
//! seen to on the side.
//!
//! What anybody can ask for has connections of its own and only so many places, and when those are taken, one drawn
//! at random makes room for the next. The lines of a round go out on others, over a way out of their own. So no
//! number of strangers takes the place of a round's line, and a relay cannot tell, by asking a maker for its offers,
//! which connection its rounds go over. Nor can they keep Tor, or the system's resolver, so busy with names they made
//! up that a round's line finds no way through: only so many of those are sought at a time.

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use nostr::prelude::Event;
use nostr::types::RelayUrl;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

use crate::outbox::Outbox;
use crate::socks::Outbound;
use crate::{ChannelError, random_below};

/// Most lines under way that anybody can ask for.
const MAX_FREE_LINES: usize = 1024;
/// Most lines of rounds under way: a signature for every coin in as many rounds as a maker joins at once.
const MAX_ROUND_LINES: usize = 1024;
/// How long a `!fill`, an offer or a refusal is tried: long enough for a second connection when the first one hangs.
const SHORT_PATIENCE: Duration = Duration::from_secs(30);
/// How long the lines of a round before its transaction are tried.
const ANSWER_PATIENCE: Duration = Duration::from_secs(60);
/// The same for those from the transaction on: a taker needs every signature, and waits for them until its round ends.
const SIGNING_PATIENCE: Duration = Duration::from_secs(300);

/// Who can ask a nick for a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AskedBy {
    /// Anybody: an offer, the `!pubkey` that answers a `!fill`, a refusal.
    Anyone,
    /// The other side of a round: a taker whose `!auth` held, or a maker the taker chose.
    Round,
}

impl AskedBy {
    /// Who can ask for a `!command` line. `None` for one that is not sent on the side: a taker waits to hear whether
    /// its `!fill` could go, and goes on without the maker when it could not.
    pub(crate) fn of(command: &str) -> Option<AskedBy> {
        match command {
            "ioauth" | "sig" | "auth" | "tx" | "push" => Some(AskedBy::Round),
            "tbond" | "pubkey" | "error" => Some(AskedBy::Anyone),
            offer if offer.ends_with("offer") => Some(AskedBy::Anyone),
            _ => None,
        }
    }
}

/// How long a `!command` line is tried: about as long as the other side waits for it.
pub(crate) fn patience(command: &str) -> Duration {
    match command {
        "pubkey" | "auth" | "ioauth" => ANSWER_PATIENCE,
        "tx" | "sig" | "push" => SIGNING_PATIENCE,
        _ => SHORT_PATIENCE,
    }
}

/// A line in its gift wraps, and the relays it goes to.
pub(crate) struct Parcel {
    pub(crate) relays: Vec<RelayUrl>,
    pub(crate) wraps: Vec<Event>,
}

/// Lines of one kind, and the connections they go out on.
struct Side {
    outbox: Outbox,
    /// The tasks that see to a line each. One that is aborted gives its line up.
    under_way: Mutex<Vec<JoinHandle<()>>>,
}

impl Side {
    fn new(outbound: &Outbound, own: Vec<RelayUrl>, all_local: bool, asked_by: AskedBy) -> Side {
        let mut outbox = Outbox::new(outbound.connector(), own);
        if !all_local {
            outbox = outbox.wary();
        }
        if asked_by == AskedBy::Anyone {
            outbox = outbox.sparing();
        }
        Side {
            outbox,
            under_way: Mutex::new(Vec::new()),
        }
    }

    /// The lines under way.
    fn under_way(&self) -> MutexGuard<'_, Vec<JoinHandle<()>>> {
        let mut lines = self.under_way.lock().unwrap_or_else(|e| e.into_inner());
        lines.retain(|line| !line.is_finished());
        lines
    }

    fn send(&self, parcel: &Parcel, patience: Duration, under_way: &mut Vec<JoinHandle<()>>) {
        let until = Instant::now() + patience;
        let given = self.outbox.hand_over(&parcel.relays, &parcel.wraps, until);
        under_way.push(tokio::spawn(async move {
            // Nobody to tell. The other side notices a line that does not come, or does without it.
            let _ = given.taken().await;
        }));
    }
}

/// The private lines of one nick. Those under way are given up when it is dropped.
pub(crate) struct Lines {
    /// Those anybody can ask for.
    free: Side,
    /// Those of rounds.
    rounds: Side,
}

impl Lines {
    /// The lines of a nick whose own relays are `own`, on two ways out of their own from `outbound`. Others' relays may
    /// be on our own network only with `all_local`.
    pub(crate) fn new(outbound: &Outbound, own: Vec<RelayUrl>, all_local: bool) -> Lines {
        Lines {
            free: Side::new(outbound, own.clone(), all_local, AskedBy::Anyone),
            rounds: Side::new(outbound, own, all_local, AskedBy::Round),
        }
    }

    /// Send `parcel` on the side, for as long as `patience`. `Ok` says that it is on its way, not that a relay took it.
    pub(crate) fn send(
        &self,
        parcel: &Parcel,
        asked_by: AskedBy,
        patience: Duration,
    ) -> Result<(), ChannelError> {
        match asked_by {
            AskedBy::Anyone => {
                let mut under_way = self.free.under_way();
                if under_way.len() >= MAX_FREE_LINES {
                    let gone = random_below(under_way.len());
                    under_way.swap_remove(gone).abort();
                }
                self.free.send(parcel, patience, &mut under_way);
            }
            AskedBy::Round => {
                let mut under_way = self.rounds.under_way();
                if under_way.len() >= MAX_ROUND_LINES {
                    return Err(ChannelError::Invalid(
                        "too many lines of rounds are waiting for their relays",
                    ));
                }
                self.rounds.send(parcel, patience, &mut under_way);
            }
        }
        Ok(())
    }

    /// Send `parcel`, a line of a round, and wait until its relays have taken it. One that they were sent and say
    /// nothing to counts as well: the other side may have it.
    pub(crate) async fn deliver(&self, parcel: &Parcel) -> Result<(), ChannelError> {
        let until = Instant::now() + SHORT_PATIENCE;
        let outbox = &self.rounds.outbox;
        let given = outbox.hand_over(&parcel.relays, &parcel.wraps, until);
        if given.may_be_there().await {
            Ok(())
        } else {
            Err(ChannelError::Crypto(
                "no recipient relay accepted the message".into(),
            ))
        }
    }

    /// Wait until every line has been taken, for at most `limit`, then end the connections, with what has not.
    pub(crate) async fn finish(&self, limit: Duration) {
        let sides = [&self.free, &self.rounds];
        let lines = sides.map(|side| std::mem::take(&mut *side.under_way()));
        let all = futures::future::join_all(lines.into_iter().flatten());
        let _ = timeout(limit, all).await;
        for side in sides {
            side.outbox.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use futures::StreamExt;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn a_rounds_lines_are_told_from_those_anybody_can_ask_for() {
        for command in ["ioauth", "sig", "auth", "tx", "push"] {
            assert_eq!(AskedBy::of(command), Some(AskedBy::Round), "{command}");
        }
        for command in ["pubkey", "error", "tbond", "sw0reloffer", "tr0absoffer"] {
            assert_eq!(AskedBy::of(command), Some(AskedBy::Anyone), "{command}");
        }
        assert_eq!(AskedBy::of("fill"), None);
        // Each is tried for as long as somebody waits for it: longer than one connection that hangs may take.
        for (command, wait) in [("fill", 30), ("pubkey", 60), ("ioauth", 60), ("sig", 300)] {
            assert_eq!(patience(command), Duration::from_secs(wait), "{command}");
        }
    }

    /// A relay that takes connections and never says a word.
    async fn silent_relay() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        (listener, url)
    }

    /// A line for the relay at `url`.
    fn parcel(url: &str) -> Parcel {
        let wrap = EventBuilder::new(Kind::TextNote, "a line").finalize(&Keys::generate());
        Parcel {
            relays: vec![RelayUrl::parse(url).unwrap()],
            wraps: vec![wrap.unwrap()],
        }
    }

    #[tokio::test]
    async fn no_number_of_strangers_lines_takes_the_place_of_a_rounds() {
        let (_relay, url) = silent_relay().await;
        let lines = Lines::new(&Outbound::Direct, Vec::new(), true);
        // By several names, so that no single queue is full.
        let parcels: Vec<Parcel> = (0..8).map(|n| parcel(&format!("{url}/{n}"))).collect();
        let send = |count: usize, asked_by: AskedBy| {
            let parcels = parcels.iter().cycle().take(count);
            for parcel in parcels {
                lines.send(parcel, asked_by, SIGNING_PATIENCE).unwrap();
            }
        };
        let under_way = |side: &Side| -> HashSet<tokio::task::Id> {
            side.under_way().iter().map(|line| line.id()).collect()
        };
        send(MAX_FREE_LINES, AskedBy::Anyone);
        let first = under_way(&lines.free);
        assert_eq!(first.len(), MAX_FREE_LINES);
        send(MAX_ROUND_LINES, AskedBy::Round);
        let rounds = under_way(&lines.rounds);
        assert_eq!(rounds.len(), MAX_ROUND_LINES);

        // As many again: each takes the place of another, not always of the oldest.
        send(MAX_FREE_LINES, AskedBy::Anyone);
        let now = under_way(&lines.free);
        assert_eq!(now.len(), MAX_FREE_LINES);
        let left = first.intersection(&now).count();
        assert!(left > 0 && left < MAX_FREE_LINES, "{left}");
        // The lines of rounds are all still there. One more is refused, which their driver hears of.
        assert_eq!(under_way(&lines.rounds), rounds);
        let refused = lines.send(&parcels[0], AskedBy::Round, SIGNING_PATIENCE);
        assert!(refused.is_err());
        assert_eq!(under_way(&lines.rounds), rounds);
    }

    #[tokio::test]
    async fn a_rounds_line_does_not_wait_for_onions_that_strangers_made_up() {
        const WAIT: Duration = Duration::from_secs(20);
        // Whoever goes by this proxy is kept waiting.
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outbound = Outbound::IsolatingProxy(proxy.local_addr().unwrap());
        let lines = Lines::new(&outbound, Vec::new(), false);
        let send = |asked_by: AskedBy| {
            for n in 0..12 {
                let onion = parcel(&format!("ws://{n:a>56}.onion"));
                lines.send(&onion, asked_by, SIGNING_PATIENCE).unwrap();
            }
        };
        send(AskedBy::Anyone);
        let mut sought = Vec::new();
        sought.push(timeout(WAIT, proxy.accept()).await.expect("none").unwrap());
        while let Ok(more) = timeout(Duration::from_millis(500), proxy.accept()).await {
            sought.push(more.unwrap());
        }
        assert!(sought.len() < 12, "all of them at once");
        send(AskedBy::Round);
        // Before those that were sought first are given up, and others have their turn.
        let all = async {
            for _ in 0..12 {
                sought.push(proxy.accept().await.unwrap());
            }
        };
        timeout(WAIT / 2, all).await.expect("held up");
    }

    #[tokio::test]
    async fn a_line_that_was_sent_to_a_relay_which_does_not_say_is_delivered() {
        let (relay, url) = silent_relay().await;
        for reads in [true, false] {
            let lines = Lines::new(&Outbound::Direct, Vec::new(), true);
            let line = parcel(&url);
            let ending = async {
                let (conn, _) = relay.accept().await.unwrap();
                if reads {
                    let mut conn = tokio_tungstenite::accept_async(conn).await.unwrap();
                    conn.next().await.expect("nothing came").unwrap();
                }
                // No answer comes any more.
                lines.rounds.outbox.shutdown();
            };
            let (delivered, ()) = tokio::join!(lines.deliver(&line), ending);
            assert_eq!(delivered.is_ok(), reads);
        }
    }

    #[tokio::test]
    async fn the_end_waits_for_a_line_that_is_on_its_way() {
        for asked_by in [AskedBy::Anyone, AskedBy::Round] {
            let (relay, url) = silent_relay().await;
            let lines = Lines::new(&Outbound::Direct, Vec::new(), true);
            lines
                .send(&parcel(&url), asked_by, SIGNING_PATIENCE)
                .unwrap();
            // This relay takes its time.
            let reading = async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let (conn, _) = relay.accept().await.unwrap();
                let mut conn = tokio_tungstenite::accept_async(conn).await.unwrap();
                conn.next().await.expect("nothing came").unwrap();
            };
            tokio::select! {
                () = lines.finish(SHORT_PATIENCE) => panic!("cut off"),
                () = reading => {}
            }
        }
    }

    #[tokio::test]
    async fn the_end_waits_only_so_long_for_a_relay() {
        let (relay, url) = silent_relay().await;
        let lines = Lines::new(&Outbound::Direct, Vec::new(), true);
        for asked_by in [AskedBy::Anyone, AskedBy::Round] {
            lines
                .send(&parcel(&url), asked_by, SIGNING_PATIENCE)
                .unwrap();
        }
        let conns = [
            relay.accept().await.unwrap().0,
            relay.accept().await.unwrap().0,
        ];
        let ending = lines.finish(Duration::from_millis(200));
        timeout(SHORT_PATIENCE / 2, ending).await.expect("held up");
        // And the connections have ended with it, long before the relay's time to answer is over.
        for mut conn in conns {
            let mut sent = Vec::new();
            let read = timeout(Duration::from_secs(5), conn.read_to_end(&mut sent)).await;
            let _ = read.expect("still open");
        }
    }
}
