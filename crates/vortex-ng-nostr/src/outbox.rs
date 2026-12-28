//! Connections that events go out on, apart from the one their sender listens on: a nick's gift wraps, to the relays
//! the recipients read, and what a joinstr peer says in its pool.
//!
//! Most of those relays are a stranger's choice, so none of them may cost more than the events sent to it. A task of
//! its own looks after each connection: one that is slow, refuses or cannot be reached holds up neither the others nor
//! an event for someone else. All that happens on one is that events are handed over and the relay says whether it
//! took them. Nothing is asked of a relay there, whatever else it says is dropped, and AUTH is never answered, since
//! that would name the sender. A connection that is lost, or whose relay stops answering, is made again for as long as
//! an event given to it is wanted; one that nobody uses ends.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures::stream::FuturesUnordered;
use futures::{SinkExt, StreamExt};
use nostr::prelude::{ClientMessage, Event, EventId, RelayMessage};
use nostr::types::RelayUrl;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use tokio_tungstenite::tungstenite::{Message, Utf8Bytes};

use crate::random_below;
use crate::socks::{NickConnector, is_onion};
use crate::transport::{self, Socket};

/// Most connections kept to relays that are not the sender's own: as many as the rounds that a maker has open at once
/// can name, 64 with four each.
const MAX_STRANGERS: usize = 256;
/// Most onion relays, of those that are not the sender's own, that an outbox which is [`Outbox::sparing`] connects to at
/// a time. A Tor daemon builds no more than 32 circuits at once, for everything that goes through it, and looks for an
/// onion in several places before it gives up, also when nobody waits any more. A name that leads nowhere costs whoever
/// makes it up nothing.
const MAX_ONIONS_SOUGHT: usize = 4;
/// Most events waiting to be given to one relay.
const MAX_QUEUED: usize = 1024;
/// Most events a relay has been given and has not answered: the rest wait here, where those given up are left out.
const MAX_UNANSWERED: usize = 64;
/// Most messages in a row that a relay sends for nothing before its connection ends. One that only takes events has a
/// notice, a challenge or a ping to send now and then.
const MAX_UNASKED: usize = 64;
/// The largest message read, bytes: whether an event was taken, and why not, is all there is to read.
const LARGEST_ANSWER: usize = 64 * 1024;

/// How long a relay may take over each step, and we between two.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// To be connected to: a relay behind an onion name takes its time.
    dial: Duration,
    /// To read an event it is sent.
    write: Duration,
    /// To say whether it took an event.
    answer: Duration,
    /// To be given another event, before the connection ends.
    idle: Duration,
    /// The least time from one connection that came to nothing to the next.
    pause: Duration,
}

const LIMITS: Limits = Limits {
    dial: Duration::from_secs(15),
    write: Duration::from_secs(10),
    answer: Duration::from_secs(10),
    idle: Duration::from_secs(60),
    pause: Duration::from_secs(5),
};

/// An event on its way to one relay.
struct Handover {
    id: EventId,
    /// The message that hands it over.
    message: Utf8Bytes,
    /// Told whether the relay took it. Dropped when that will not be known.
    answer: oneshot::Sender<bool>,
    /// How often the relay was sent it, each time over another connection.
    sent: usize,
    /// How many relays may have it ([`Handed::may_have_it`]).
    may_have_it: Arc<AtomicUsize>,
    /// When it is not worth sending any more.
    until: Instant,
    /// Whether its sender has given it up.
    given_up: Arc<AtomicBool>,
    /// While this is held the connection is in use.
    _use: Arc<()>,
}

impl Handover {
    /// Whether the relay should still get it.
    fn is_wanted(&self) -> bool {
        Instant::now() < self.until && !self.given_up.load(Ordering::SeqCst)
    }

    /// Whether the relay is to be sent it now. If so it may have it from here on, also when the write is cut off.
    /// That is noted before the look at whether it is still wanted, and [`Delivery::may_be_there`] does the two the
    /// other way round: so one of them always sees the other, and nothing goes out that its sender was told has not.
    fn goes_out(&mut self) -> bool {
        let is_first = self.sent == 0;
        if is_first {
            self.may_have_it.fetch_add(1, Ordering::SeqCst);
        }
        if self.is_wanted() {
            self.sent += 1;
            return true;
        }
        if is_first {
            self.may_have_it.fetch_sub(1, Ordering::SeqCst);
        }
        false
    }

    /// The relay has said whether it took it. A refusal is about the last time it was sent: if an earlier connection
    /// was lost before the relay had said anything, it may have it from then.
    fn was_answered(self, taken: bool) {
        if self.sent == 1 && !taken {
            self.may_have_it.fetch_sub(1, Ordering::SeqCst);
        }
        let _ = self.answer.send(taken);
    }
}

/// The connection to one relay.
struct Link {
    url: RelayUrl,
    /// Whether the relay is one of the sender's own.
    own: bool,
    /// Closed when no more events are taken: the next one needs a new link.
    queue: mpsc::Sender<Handover>,
    task: AbortHandle,
    uses: Arc<()>,
}

impl Link {
    /// Whether nothing is on its way over it.
    fn is_idle(&self) -> bool {
        Arc::strong_count(&self.uses) == 1
    }
}

/// Some of a sender's connections of this kind, all by one way out.
pub(crate) struct Outbox {
    way: Arc<NickConnector>,
    /// The same one, for relays that are not the sender's own.
    to_strangers: Arc<NickConnector>,
    /// The sender's own relays. Whoever found a nick reads one of the nick's, and no stranger's relay takes the place of
    /// one that they call by the same name.
    own: Vec<RelayUrl>,
    /// For the onion relays that are not the sender's own: one is connected to only when it has a turn.
    turns: Option<Arc<Semaphore>>,
    links: Mutex<Vec<Link>>,
    limits: Limits,
}

impl Outbox {
    /// Nothing is connected yet. Relays are reached by `way`; `own` are the sender's.
    pub(crate) fn new(way: NickConnector, own: Vec<RelayUrl>) -> Outbox {
        let way = Arc::new(way);
        Outbox {
            to_strangers: Arc::clone(&way),
            way,
            own,
            turns: None,
            links: Mutex::new(Vec::new()),
            limits: LIMITS,
        }
    }

    /// None of the relays that are not the sender's own is on our own network ([`NickConnector::for_strangers`]).
    pub(crate) fn wary(mut self) -> Outbox {
        self.to_strangers = Arc::new(self.way.for_strangers());
        self
    }

    /// Only so many onion relays that are not the sender's own are connected to at a time: for events that anybody can
    /// have sent wherever they like.
    pub(crate) fn sparing(mut self) -> Outbox {
        self.turns = Some(Arc::new(Semaphore::new(MAX_ONIONS_SOUGHT)));
        self
    }

    fn links(&self) -> MutexGuard<'_, Vec<Link>> {
        self.links.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Hand every one of `events` to every one of `relays`, behind what is on its way there already, and go on trying
    /// until `until`. What becomes of them is the [`Delivery`]'s to tell. To be called within the runtime that runs
    /// the connections.
    pub(crate) fn hand_over(
        &self,
        relays: &[RelayUrl],
        events: &[Event],
        until: Instant,
    ) -> Delivery {
        let given_up = Arc::new(AtomicBool::new(false));
        let mut links = self.links();
        let handed = events
            .iter()
            .map(|event| {
                let message = Utf8Bytes::from(ClientMessage::event(event.clone()).as_json());
                let may_have_it = Arc::new(AtomicUsize::new(0));
                let heard = relays.iter().filter_map(|url| {
                    self.hand_to(&mut links, url, |answer, in_use| Handover {
                        id: event.id,
                        message: message.clone(),
                        answer,
                        sent: 0,
                        may_have_it: Arc::clone(&may_have_it),
                        until,
                        given_up: Arc::clone(&given_up),
                        _use: in_use,
                    })
                });
                Handed {
                    answers: heard.collect(),
                    may_have_it,
                }
            })
            .collect();
        Delivery {
            handed,
            until,
            wanted: Some(given_up),
        }
    }

    /// Queue an event for `url`. `None` when there is no room for it: that relay does not get it.
    fn hand_to(
        &self,
        links: &mut Vec<Link>,
        url: &RelayUrl,
        handover: impl Fn(oneshot::Sender<bool>, Arc<()>) -> Handover,
    ) -> Option<oneshot::Receiver<bool>> {
        // The connection there is may be ending just now. A new one is not, unless the runtime is.
        for _ in 0..2 {
            let link = self.link(links, url);
            let (answer, heard) = oneshot::channel();
            match link
                .queue
                .try_send(handover(answer, Arc::clone(&link.uses)))
            {
                Ok(()) => return Some(heard),
                Err(TrySendError::Full(_)) => return None,
                Err(TrySendError::Closed(_)) => {}
            }
        }
        None
    }

    /// The connection to `url`: the one there is, or a new one.
    fn link<'a>(&self, links: &'a mut Vec<Link>, url: &RelayUrl) -> &'a Link {
        links.retain(|link| !link.queue.is_closed());
        let at = match links.iter().position(|link| link.url == *url) {
            Some(at) => at,
            None => {
                let own = self.own.contains(url);
                if !own {
                    make_room(links);
                }
                let (queue, given) = mpsc::channel(MAX_QUEUED);
                let way = Arc::clone(if own { &self.way } else { &self.to_strangers });
                let sought = !own && is_onion_relay(url);
                let turns = self.turns.clone().filter(|_| sought);
                let task = look_after(url.clone(), way, turns, self.limits, given);
                let task = tokio::spawn(task);
                links.push(Link {
                    url: url.clone(),
                    own,
                    queue,
                    task: task.abort_handle(),
                    uses: Arc::new(()),
                });
                links.len() - 1
            }
        };
        &links[at]
    }

    /// End every connection, with what is still on its way.
    pub(crate) fn shutdown(&self) {
        for link in self.links().drain(..) {
            link.task.abort();
        }
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Whether the relay at `url` is an onion service.
pub(crate) fn is_onion_relay(url: &RelayUrl) -> bool {
    url.domain().is_some_and(is_onion)
}

/// Room for one more connection to a stranger's relay: when there are too many, one gives way, one that is not in
/// use if there is any. Which one is drawn: whoever opens many cannot tell that a certain one goes.
fn make_room(links: &mut Vec<Link>) {
    let strangers: Vec<usize> = (0..links.len()).filter(|at| !links[*at].own).collect();
    if strangers.len() < MAX_STRANGERS {
        return;
    }
    let idle: Vec<usize> = strangers
        .iter()
        .copied()
        .filter(|at| links[*at].is_idle())
        .collect();
    let from = if idle.is_empty() { strangers } else { idle };
    let gone = links.swap_remove(from[random_below(from.len())]);
    gone.task.abort();
}

/// An event handed to relays.
struct Handed {
    /// One answer from each relay that is to get it.
    answers: FuturesUnordered<oneshot::Receiver<bool>>,
    /// How many relays were sent it, whole or in part, and have not refused it each time.
    may_have_it: Arc<AtomicUsize>,
}

/// Events handed to relays, and what those say. Dropping it gives up those that no relay has taken yet.
pub(crate) struct Delivery {
    handed: Vec<Handed>,
    until: Instant,
    /// Set when the events are given up; `None` once that is not to happen any more.
    wanted: Option<Arc<AtomicBool>>,
}

impl Delivery {
    /// Wait until one relay has taken each of the events, or none is left that could take one of them, or the time is
    /// up: whether they were taken. The other relays still get them, unless the outbox is shut down first: one that
    /// says it took an event may keep it to itself.
    pub(crate) async fn taken(mut self) -> bool {
        self.is_taken().await
    }

    /// Wait as [`Delivery::taken`] does: whether each of the events was taken, or is with a relay that has not said.
    /// One with much to do may pass an event on long before it says that it took it.
    pub(crate) async fn may_be_there(mut self) -> bool {
        if self.is_taken().await {
            return true;
        }
        // Given up before this looks, so that none is sent after it ([`Handover::goes_out`]).
        self.give_up();
        (self.handed.iter()).all(|event| event.may_have_it.load(Ordering::SeqCst) > 0)
    }

    /// No relay is sent any of them from now on, unless each was taken.
    fn give_up(&self) {
        if let Some(given_up) = &self.wanted {
            given_up.store(true, Ordering::SeqCst);
        }
    }

    async fn is_taken(&mut self) -> bool {
        let every_one = async {
            for event in &mut self.handed {
                loop {
                    match event.answers.next().await {
                        Some(Ok(true)) => break,
                        Some(_) => {}
                        None => return false,
                    }
                }
            }
            true
        };
        let taken = timeout_at(self.until, every_one).await.unwrap_or(false);
        if taken {
            self.wanted = None;
        }
        taken
    }

    /// Leave the events on their way until the time is up. Nobody hears what became of them.
    pub(crate) fn let_go(mut self) {
        self.wanted = None;
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        self.give_up();
    }
}

/// An event the relay has not answered.
struct Unanswered {
    handover: Handover,
    /// When it was sent, over the connection there is.
    sent: Instant,
}

impl Unanswered {
    /// One that has not been sent yet.
    fn new(handover: Handover) -> Unanswered {
        Unanswered {
            handover,
            sent: Instant::now(),
        }
    }
}

/// Give the relay at `url`, reached by `way`, what comes from `given`, and tell what it says to each, until nobody
/// uses the connection, or it is lost and nothing is left that is worth another one. If there are `turns`, it is
/// connected to only with one of them.
async fn look_after(
    url: RelayUrl,
    way: Arc<NickConnector>,
    turns: Option<Arc<Semaphore>>,
    limits: Limits,
    mut given: mpsc::Receiver<Handover>,
) {
    let mut unanswered = VecDeque::new();
    // What the connection is made for is given right after this has begun.
    unanswered.extend(given.recv().await.map(Unanswered::new));
    while is_needed(&mut given, &mut unanswered).await {
        let turn = turns.clone().map(Semaphore::try_acquire_owned);
        // Whoever comes back first once there is one has it. One stranger could fill a line.
        let Ok(turn) = turn.transpose() else {
            sleep(limits.pause).await;
            continue;
        };
        let mut again = Instant::now() + limits.pause;
        let turn = turn.map(|turn| Turn::kept(turn, again));
        let opening = transport::open((&url).into(), &way, LARGEST_ANSWER);
        let mut useful = false;
        if let Ok(Ok(mut socket)) = timeout(limits.dial, opening).await {
            if let Some(turn) = turn {
                turn.over();
            }
            match serve(&mut socket, limits, &mut given, &mut unanswered).await {
                End::Unused => {
                    let _ = timeout(limits.write, socket.close(None)).await;
                    return;
                }
                End::Lost { answered } => useful = answered,
            }
        } else if let Some(turn) = turn {
            // The next one that waits has its turn now: each comes back within a pause, and so before this one does.
            turn.over();
            again = Instant::now() + limits.pause;
        }
        // A connection that did some good, and was lost with something still to do, is made again at once.
        if !useful {
            sleep_until(again).await;
        }
    }
}

/// One of the turns to look for an onion. It is over when it is dropped, but not before a certain time: whoever makes
/// room for one more connection may end the one that has it, and Tor goes on looking.
struct Turn {
    _turn: Arc<OwnedSemaphorePermit>,
    keeping: AbortHandle,
}

impl Turn {
    fn kept(turn: OwnedSemaphorePermit, until: Instant) -> Turn {
        let turn = Arc::new(turn);
        let kept = Arc::clone(&turn);
        let keeping = tokio::spawn(async move {
            sleep_until(until).await;
            drop(kept);
        });
        Turn {
            _turn: turn,
            keeping: keeping.abort_handle(),
        }
    }

    /// The onion was found, or is not to be found: the next one can be sought at once.
    fn over(self) {
        self.keeping.abort();
    }
}

/// Whether a connection is needed: whether an event is left, in `unanswered` or to come from `given`, that is still
/// wanted. If not, no more are taken.
async fn is_needed(
    given: &mut mpsc::Receiver<Handover>,
    unanswered: &mut VecDeque<Unanswered>,
) -> bool {
    unanswered.retain(|event| event.handover.is_wanted());
    while unanswered.is_empty() {
        let next = match given.try_recv() {
            Ok(next) => next,
            Err(_) => {
                given.close();
                // What was given while this was decided still counts.
                match given.recv().await {
                    Some(next) => next,
                    None => return false,
                }
            }
        };
        if next.is_wanted() {
            unanswered.push_back(Unanswered::new(next));
        }
    }
    true
}

/// How a connection ended.
enum End {
    /// Nobody used it for a while, and nothing more is taken from the queue.
    Unused,
    /// It was lost, or its relay does not do its part; `answered`: after it answered an event at least.
    Lost { answered: bool },
}

/// Give the relay behind `socket` what an earlier connection left `unanswered`, as far as it is still wanted, and then
/// what comes from `given`.
async fn serve(
    socket: &mut Socket,
    limits: Limits,
    given: &mut mpsc::Receiver<Handover>,
    unanswered: &mut VecDeque<Unanswered>,
) -> End {
    let mut answered = false;
    // Some may have been given up since the last connection was lost, or are while those before them are written.
    let mut at = 0;
    while let Some(event) = unanswered.get_mut(at) {
        if !event.handover.goes_out() {
            unanswered.remove(at);
            continue;
        }
        if !write(socket, limits, &event.handover).await {
            return End::Lost { answered };
        }
        event.sent = Instant::now();
        at += 1;
    }
    let mut used = Instant::now();
    let mut unasked = 0;
    let mut more = true;
    while more || !unanswered.is_empty() {
        let until = match unanswered.front() {
            Some(first) => first.sent + limits.answer,
            None => used + limits.idle,
        };
        tokio::select! {
            next = given.recv(), if more && unanswered.len() < MAX_UNANSWERED => {
                let Some(mut handover) = next else {
                    more = false;
                    continue;
                };
                if handover.goes_out() {
                    let written = write(socket, limits, &handover).await;
                    used = Instant::now();
                    unanswered.push_back(Unanswered { handover, sent: used });
                    if !written {
                        return End::Lost { answered };
                    }
                }
            }
            said = socket.next() => {
                let said = match said {
                    Some(Ok(said)) if !said.is_close() => said,
                    // After the relay's goodbye nothing more can be written to it, though its end may take a while to
                    // come.
                    _ => return End::Lost { answered },
                };
                let event = verdict(&said).and_then(|(id, taken)| {
                    let at = unanswered.iter().position(|event| event.handover.id == id)?;
                    Some((unanswered.remove(at)?, taken))
                });
                match event {
                    Some((event, taken)) => {
                        event.handover.was_answered(taken);
                        answered = true;
                        unasked = 0;
                    }
                    None => unasked += 1,
                }
                if unasked > MAX_UNASKED {
                    return End::Lost { answered };
                }
            }
            () = sleep_until(until) => {
                if !unanswered.is_empty() {
                    return End::Lost { answered };
                }
                // What was given just now still goes.
                given.close();
            }
        }
    }
    End::Unused
}

/// Write `event` to `socket`: whether all of it went.
async fn write(socket: &mut Socket, limits: Limits, event: &Handover) -> bool {
    let writing = socket.send(Message::Text(event.message.clone()));
    matches!(timeout(limits.write, writing).await, Ok(Ok(())))
}

/// The event that `said` is the relay's answer to, and whether it took it, if it is one.
fn verdict(said: &Message) -> Option<(EventId, bool)> {
    let Message::Text(text) = said else {
        return None;
    };
    match RelayMessage::from_json(text.as_str()).ok()? {
        // A relay that has the event already has it, whichever way it says so.
        RelayMessage::Ok {
            event_id,
            status,
            message,
        } => Some((event_id, status || message.starts_with("duplicate:"))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use futures::FutureExt;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind};
    use tokio::net::{TcpListener, TcpSocket, TcpStream};
    use tokio_tungstenite::WebSocketStream;

    use super::*;
    use crate::socks::UpstreamSocks;
    use crate::testing::AuthSocks;

    /// Longer than anything here takes, also on a machine with much else to do.
    const WAIT: Duration = Duration::from_secs(20);
    /// Every step but `answer` and `idle`, which a test shortens to see what happens then.
    const PATIENT: Limits = Limits {
        dial: WAIT,
        write: WAIT,
        answer: WAIT,
        idle: WAIT,
        pause: Duration::from_millis(50),
    };
    const SHORTLY: Duration = Duration::from_millis(300);

    /// A relay a test speaks for.
    struct Relay {
        listener: TcpListener,
        url: RelayUrl,
    }

    impl Relay {
        async fn start() -> Relay {
            let socket = TcpSocket::new_v4().unwrap();
            // Little is on its way to a relay that does not read, so a large event holds up its sender.
            socket.set_recv_buffer_size(64 * 1024).unwrap();
            socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
            let listener = socket.listen(1024).unwrap();
            let addr = listener.local_addr().unwrap();
            let url = RelayUrl::parse(&format!("ws://{addr}")).unwrap();
            Relay { listener, url }
        }

        /// The next connection made to it.
        async fn accept(&self) -> Conn {
            let accepting = async {
                let (conn, _) = self.listener.accept().await.unwrap();
                Conn(tokio_tungstenite::accept_async(conn).await.unwrap())
            };
            timeout(WAIT, accepting).await.expect("no connection")
        }

        /// Nobody connects to it for a while.
        async fn is_left_alone(&self) {
            let more = timeout(3 * SHORTLY, self.listener.accept()).await;
            assert!(more.is_err(), "connected to again");
        }
    }

    /// The relay's side of a connection.
    struct Conn(WebSocketStream<TcpStream>);

    impl Conn {
        /// The next event it is given; `None` when the other side has ended the connection. Anything else that it is
        /// sent fails the test: there is nothing else to say on such a connection.
        async fn given(&mut self) -> Option<EventId> {
            loop {
                let said = timeout(WAIT, self.0.next()).await.expect("nothing came");
                let text = match said {
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return None,
                    Some(Ok(Message::Pong(_))) => continue,
                    Some(Ok(other)) => panic!("the relay was sent {other:?}"),
                };
                match ClientMessage::from_json(text.as_str()).unwrap() {
                    ClientMessage::Event(event) => return Some(event.id),
                    other => panic!("the relay was sent {other:?}"),
                }
            }
        }

        async fn says(&mut self, text: String) {
            // Our side may have hung up by now, which is for the test to find out.
            let _ = self.0.send(Message::text(text)).await;
        }

        async fn answers(&mut self, id: EventId, taken: bool, why: &str) {
            self.says(format!(r#"["OK","{id}",{taken},"{why}"]"#)).await;
        }
    }

    fn event(n: usize) -> Event {
        let keys = Keys::generate();
        EventBuilder::new(Kind::TextNote, n.to_string())
            .finalize(&keys)
            .unwrap()
    }

    fn outbox(own: &[&Relay], limits: Limits) -> Outbox {
        let own = own.iter().map(|relay| relay.url.clone()).collect();
        let mut outbox = Outbox::new(NickConnector::Direct, own);
        outbox.limits = limits;
        outbox
    }

    impl Outbox {
        fn gives(&self, relays: &[&Relay], events: &[Event]) -> Delivery {
            let relays: Vec<RelayUrl> = relays.iter().map(|relay| relay.url.clone()).collect();
            self.hand_over(&relays, events, Instant::now() + WAIT)
        }
    }

    #[tokio::test]
    async fn a_strangers_relay_on_our_own_network_is_not_connected_to() {
        let (strange, own) = (Relay::start().await, Relay::start().await);
        let outbox = outbox(&[&own], PATIENT).wary();
        let event = event(1);
        let given = outbox.gives(&[&strange, &own], std::slice::from_ref(&event));
        let mut conn = own.accept().await;
        assert_eq!(conn.given().await, Some(event.id));
        strange.is_left_alone().await;
        conn.answers(event.id, true, "").await;
        assert!(given.taken().await);
    }

    #[tokio::test]
    async fn an_event_one_relay_took_still_reaches_the_others() {
        let (quick, slow) = (Relay::start().await, Relay::start().await);
        let outbox = outbox(&[], PATIENT);
        let events = [event(1), event(2)];
        let given = outbox.gives(&[&quick, &slow], &events);
        let taken = tokio::spawn(given.taken());
        let mut conn = quick.accept().await;
        // Taken is what every part of a line is.
        assert_eq!(conn.given().await, Some(events[0].id));
        conn.answers(events[0].id, true, "").await;
        assert_eq!(conn.given().await, Some(events[1].id));
        assert!(!taken.is_finished());
        conn.answers(events[1].id, true, "").await;
        assert!(taken.await.unwrap());
        // Only now does the other relay get round to it.
        let mut conn = slow.accept().await;
        assert_eq!(conn.given().await, Some(events[0].id));
        assert_eq!(conn.given().await, Some(events[1].id));
    }

    #[tokio::test]
    async fn a_refusal_stands_and_an_event_the_relay_has_is_taken() {
        let relay = Relay::start().await;
        let outbox = outbox(&[], PATIENT);
        let mut conn = None;
        for (taken, why, is_taken) in [
            (false, "blocked: not here", false),
            (false, "duplicate: have it", true),
            (true, "", true),
        ] {
            let event = event(0);
            let given = outbox.gives(&[&relay], std::slice::from_ref(&event));
            let conn = match &mut conn {
                Some(conn) => conn,
                None => conn.insert(relay.accept().await),
            };
            assert_eq!(conn.given().await, Some(event.id));
            conn.answers(event.id, taken, why).await;
            // Known as soon as the relay has said it, and it is not asked again.
            let known = timeout(WAIT / 2, given.taken()).await;
            assert_eq!(known, Ok(is_taken), "{why}");
        }
        // When all relays have refused one part of a line, the others are of no use.
        let other = Relay::start().await;
        let events = [event(1), event(2)];
        let given = outbox.gives(&[&relay, &other], &events);
        let conn = conn.as_mut().unwrap();
        let mut others = other.accept().await;
        for conn in [conn, &mut others] {
            assert_eq!(conn.given().await, Some(events[0].id));
            conn.answers(events[0].id, false, "blocked: no").await;
        }
        assert_eq!(timeout(WAIT / 2, given.taken()).await, Ok(false));
    }

    #[tokio::test]
    async fn what_a_lost_connection_left_open_is_given_again_if_it_is_wanted() {
        let relay = Relay::start().await;
        let outbox = outbox(&[], PATIENT);
        let events: Vec<Event> = (0..4).map(event).collect();
        let mut given: Vec<Delivery> = events
            .iter()
            .map(|event| outbox.gives(&[&relay], std::slice::from_ref(event)))
            .collect();
        let mut conn = relay.accept().await;
        for event in &events {
            assert_eq!(conn.given().await, Some(event.id));
        }
        conn.answers(events[0].id, true, "").await;
        let fourth = given.pop().unwrap();
        let third = given.pop().unwrap();
        let second = given.pop().unwrap();
        assert!(given.pop().unwrap().taken().await);
        // The second is given up, and nobody asks what becomes of the fourth.
        drop(second);
        fourth.let_go();
        drop(conn);
        let mut conn = relay.accept().await;
        for event in &events[2..] {
            assert_eq!(conn.given().await, Some(event.id));
            conn.answers(event.id, true, "").await;
        }
        assert!(third.taken().await);
    }

    #[tokio::test]
    async fn an_event_given_up_while_its_relay_was_away_is_not_sent_when_it_is_back() {
        let relay = Relay::start().await;
        let outbox = outbox(&[], PATIENT);
        let (first, late) = (event(0), event(1));
        let given = outbox.gives(&[&relay], std::slice::from_ref(&first));
        let mut conn = relay.accept().await;
        assert_eq!(conn.given().await, Some(first.id));
        drop(conn);
        // It is connected to again, but not ready yet.
        let (conn, _) = timeout(WAIT, relay.listener.accept())
            .await
            .unwrap()
            .unwrap();
        drop(given);
        let given = outbox.gives(&[&relay], std::slice::from_ref(&late));
        let mut conn = Conn(tokio_tungstenite::accept_async(conn).await.unwrap());
        assert_eq!(conn.given().await, Some(late.id));
        conn.answers(late.id, true, "").await;
        assert!(given.taken().await);
    }

    /// An event that no connection takes in one go: a relay that does not read holds up its sender.
    fn large_event() -> Event {
        let text = "x".repeat(8 * 1024 * 1024);
        EventBuilder::new(Kind::TextNote, text)
            .finalize(&Keys::generate())
            .unwrap()
    }

    #[tokio::test]
    async fn an_event_given_up_while_another_is_sent_again_is_not_sent_after_it() {
        let relay = Relay::start().await;
        let outbox = outbox(&[], PATIENT);
        let (large, next) = (large_event(), event(1));
        let given = outbox.gives(&[&relay], std::slice::from_ref(&large));
        let given_up = outbox.gives(&[&relay], std::slice::from_ref(&next));
        let mut conn = relay.accept().await;
        assert_eq!(conn.given().await, Some(large.id));
        assert_eq!(conn.given().await, Some(next.id));
        drop(conn);
        // This time the relay does not read at once, and the first one is under way when the other is given up.
        let mut conn = relay.accept().await;
        sleep(SHORTLY).await;
        drop(given_up);
        assert_eq!(conn.given().await, Some(large.id));
        conn.answers(large.id, true, "").await;
        assert!(given.taken().await);
        assert!(timeout(SHORTLY, conn.given()).await.is_err(), "sent again");
    }

    #[tokio::test]
    async fn a_relay_may_have_an_event_that_is_being_written_when_the_time_is_up() {
        let relay = Relay::start().await;
        let outbox = outbox(&[], PATIENT);
        let event = [large_event()];
        let until = Instant::now() + Duration::from_secs(5);
        let given = outbox.hand_over(std::slice::from_ref(&relay.url), &event, until);
        // It is ready for the event, and reads none of it.
        let _conn = relay.accept().await;
        assert!(given.may_be_there().await);
    }

    #[tokio::test]
    async fn a_refusal_counts_only_for_the_time_it_answers() {
        let relay = Relay::start().await;
        for lost_before in [false, true] {
            let outbox = outbox(&[], PATIENT);
            let event = event(0);
            let given = outbox.gives(&[&relay], std::slice::from_ref(&event));
            if lost_before {
                // The relay has read it, and the connection is lost before it can say so.
                let mut conn = relay.accept().await;
                assert_eq!(conn.given().await, Some(event.id));
            }
            let mut conn = relay.accept().await;
            assert_eq!(conn.given().await, Some(event.id));
            conn.answers(event.id, false, "rate-limited: slow down")
                .await;
            assert_eq!(given.may_be_there().await, lost_before);
        }
    }

    #[tokio::test]
    async fn after_a_relays_goodbye_the_next_event_goes_over_another_connection() {
        let relay = Relay::start().await;
        let outbox = outbox(&[], PATIENT);
        let (first, next) = (event(0), event(1));
        let taken = outbox.gives(&[&relay], std::slice::from_ref(&first));
        let mut leaving = relay.accept().await;
        assert_eq!(leaving.given().await, Some(first.id));
        // It keeps the connection open after that.
        leaving.0.send(Message::Close(None)).await.unwrap();
        sleep(SHORTLY).await;
        let refused = outbox.gives(&[&relay], std::slice::from_ref(&next));
        let mut conn = relay.accept().await;
        assert_eq!(conn.given().await, Some(first.id));
        conn.answers(first.id, true, "").await;
        assert_eq!(conn.given().await, Some(next.id));
        conn.answers(next.id, false, "blocked: no").await;
        assert!(taken.taken().await);
        // It was sent this one once only.
        assert!(!refused.may_be_there().await);
    }

    #[tokio::test]
    async fn a_relay_that_was_sent_an_event_and_does_not_say_may_have_it() {
        let (quiet, other) = (Relay::start().await, Relay::start().await);
        let part = [event(1)];
        // Nobody answers.
        let outbox_of_one = outbox(&[], PATIENT);
        let given = outbox_of_one.gives(&[&quiet], &part);
        let mut conn = quiet.accept().await;
        assert_eq!(conn.given().await, Some(part[0].id));
        outbox_of_one.shutdown();
        assert!(given.may_be_there().await);
        // One refuses, and the other does not answer, or cannot be reached.
        for reached in [true, false] {
            let outbox = outbox(&[], PATIENT);
            let given = outbox.gives(&[&quiet, &other], &part);
            let mut refuses = other.accept().await;
            assert_eq!(refuses.given().await, Some(part[0].id));
            refuses.answers(part[0].id, false, "blocked: no").await;
            let mut silent = None;
            if reached {
                let conn = silent.insert(quiet.accept().await);
                assert_eq!(conn.given().await, Some(part[0].id));
            }
            // The refusal has been read once the connection is used for something else.
            let next = [event(2)];
            let after = outbox.gives(&[&other], &next);
            assert_eq!(refuses.given().await, Some(next[0].id));
            refuses.answers(next[0].id, true, "").await;
            assert!(after.taken().await);
            outbox.shutdown();
            assert_eq!(given.may_be_there().await, reached);
        }
        // Taken by one relay is taken.
        let outbox = outbox(&[], PATIENT);
        let given = outbox.gives(&[&other], &part);
        let mut conn = other.accept().await;
        assert_eq!(conn.given().await, Some(part[0].id));
        conn.answers(part[0].id, true, "").await;
        assert!(given.may_be_there().await);
    }

    #[test]
    fn a_runtime_that_ends_holds_nobody_up() {
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let handle = runtime.handle().clone();
            drop(runtime);
            let _within = handle.enter();
            let outbox = Outbox::new(NickConnector::Direct, Vec::new());
            let relay = RelayUrl::parse("ws://127.0.0.1:9").unwrap();
            let given = outbox.hand_over(&[relay], &[event(0)], Instant::now() + WAIT);
            // No relay will get it.
            let _ = done.send(given.handed[0].answers.is_empty());
        });
        assert_eq!(ended.recv_timeout(WAIT), Ok(true));
    }

    #[tokio::test]
    async fn a_relay_that_does_not_answer_or_says_too_much_is_connected_to_again() {
        let limits = Limits {
            answer: Duration::from_secs(3),
            ..PATIENT
        };
        let relay = Relay::start().await;
        // It says nothing.
        let hasty = outbox(&[], limits);
        let event = event(0);
        let given = hasty.gives(&[&relay], std::slice::from_ref(&event));
        let mut conn = relay.accept().await;
        assert_eq!(conn.given().await, Some(event.id));
        assert_eq!(conn.given().await, None, "kept a silent connection");
        let mut conn = relay.accept().await;
        assert_eq!(conn.given().await, Some(event.id));
        conn.answers(event.id, true, "").await;
        assert!(given.taken().await);

        // It says a lot, none of it an answer; or more at once than an answer takes.
        let notice = r#"["NOTICE","hello"]"#.to_string();
        let lots = vec![notice.clone(); MAX_UNASKED + 1];
        let large = vec![format!(r#"["NOTICE","{}"]"#, "x".repeat(LARGEST_ANSWER))];
        for said in [lots, large] {
            let outbox = outbox(&[], PATIENT);
            let given = outbox.gives(&[&relay], std::slice::from_ref(&event));
            let mut conn = relay.accept().await;
            assert_eq!(conn.given().await, Some(event.id));
            // A challenge and a few notices are nothing to end a connection for, and nothing is said to them.
            conn.says(r#"["AUTH","who are you?"]"#.to_string()).await;
            conn.says(notice.clone()).await;
            for text in said {
                conn.says(text).await;
            }
            assert_eq!(conn.given().await, None);
            let mut conn = relay.accept().await;
            assert_eq!(conn.given().await, Some(event.id));
            conn.answers(event.id, true, "").await;
            assert!(given.taken().await);
        }
    }

    #[tokio::test]
    async fn a_connection_nobody_uses_ends_and_the_next_event_makes_another() {
        let limits = Limits {
            idle: SHORTLY,
            ..PATIENT
        };
        let relay = Relay::start().await;
        let outbox = outbox(&[&relay], limits);
        for n in 0..2 {
            let event = event(n);
            let given = outbox.gives(&[&relay], std::slice::from_ref(&event));
            let mut conn = relay.accept().await;
            assert_eq!(conn.given().await, Some(event.id));
            conn.answers(event.id, true, "").await;
            assert!(given.taken().await);
            assert_eq!(conn.given().await, None);
            relay.is_left_alone().await;
        }
    }

    #[tokio::test]
    async fn a_relay_is_not_connected_to_again_for_events_nobody_wants() {
        let relay = Relay::start().await;
        let outbox = outbox(&[], PATIENT);
        let events: Vec<Event> = (0..10).map(event).collect();
        let given: Vec<Delivery> = events
            .iter()
            .map(|event| outbox.gives(&[&relay], std::slice::from_ref(event)))
            .collect();
        // It hangs up on us before it has read any.
        for _ in 0..2 {
            let (conn, _) = timeout(WAIT, relay.listener.accept())
                .await
                .unwrap()
                .unwrap();
            drop(conn);
        }
        drop(given);
        // One more try may be under way, and one just made. Then it is over.
        let mut tries = 0;
        let over = async {
            while outbox.links().iter().any(|link| !link.queue.is_closed()) {
                let next = timeout(Duration::from_millis(20), relay.listener.accept());
                tries += usize::from(next.await.is_ok());
            }
        };
        timeout(WAIT, over).await.expect("still connected to");
        assert!(tries <= 2, "{tries}");
        // One that comes later finds its way.
        let late = event(10);
        let given = outbox.gives(&[&relay], std::slice::from_ref(&late));
        let mut conn = relay.accept().await;
        assert_eq!(conn.given().await, Some(late.id));
        conn.answers(late.id, true, "").await;
        assert!(given.taken().await);
    }

    #[tokio::test]
    async fn a_relay_is_given_only_so_many_events_it_has_not_answered() {
        let relay = Relay::start().await;
        let outbox = outbox(&[], PATIENT);
        let events: Vec<Event> = (0..MAX_UNANSWERED + 3).map(event).collect();
        let (last, first) = events.split_last().unwrap();
        let given = outbox.gives(&[&relay], first);
        let given_up = outbox.gives(&[&relay], std::slice::from_ref(last));
        let mut conn = relay.accept().await;
        for event in &events[..MAX_UNANSWERED] {
            assert_eq!(conn.given().await, Some(event.id), "in order");
        }
        assert!(timeout(SHORTLY, conn.given()).await.is_err(), "one more");
        // While the last one waits here it is given up, and the relay never gets it.
        drop(given_up);
        for event in &events[..MAX_UNANSWERED] {
            conn.answers(event.id, true, "").await;
        }
        for event in &first[MAX_UNANSWERED..] {
            assert_eq!(conn.given().await, Some(event.id));
            conn.answers(event.id, true, "").await;
        }
        assert!(given.taken().await);
        assert!(timeout(SHORTLY, conn.given()).await.is_err());
    }

    #[tokio::test]
    async fn a_full_queue_costs_only_the_relay_that_has_it() {
        let (full, live) = (Relay::start().await, Relay::start().await);
        let outbox = outbox(&[], PATIENT);
        let filling = event(0);
        let fill = vec![filling.clone(); MAX_QUEUED];
        // Nothing here lets the connection's task run, which would take one from the queue.
        let _filling = outbox.gives(&[&full], &fill);
        let next = event(1);
        let next = std::slice::from_ref(&next);
        let refused = outbox.gives(&[&full], next).taken().now_or_never();
        assert_eq!(refused, Some(false), "it waits");
        let given = outbox.gives(&[&full, &live], next);
        let mut conn = live.accept().await;
        assert_eq!(conn.given().await, Some(next[0].id));
        conn.answers(next[0].id, true, "").await;
        assert!(given.taken().await);
    }

    /// The relay with the onion name number `n`, at `port`.
    fn onion(n: usize, port: u16) -> (String, RelayUrl) {
        let name = format!("{n:a>56}.onion");
        let url = RelayUrl::parse(&format!("ws://{name}:{port}")).unwrap();
        (name, url)
    }

    #[tokio::test]
    async fn a_few_onions_of_strangers_are_sought_at_a_time() {
        // Whoever goes by this proxy is kept waiting.
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let way = UpstreamSocks::isolated(proxy.local_addr().unwrap());
        let own = onion(0, 80).1;
        let mut outbox = Outbox::new(NickConnector::Socks(way), vec![own.clone()]).sparing();
        outbox.limits = PATIENT;
        let event = [event(0)];
        let until = Instant::now() + 3 * WAIT;
        let call = async || {
            timeout(WAIT, proxy.accept())
                .await
                .expect("nobody")
                .unwrap()
        };
        let is_quiet = async || timeout(SHORTLY, proxy.accept()).await.is_err();
        let mut made_up: Vec<RelayUrl> = (1..=3 * MAX_ONIONS_SOUGHT)
            .map(|n| onion(n, 80).1)
            .collect();
        // Another way to write such a name.
        made_up[0] = RelayUrl::parse("ws://made-up.ONION./").unwrap();
        let _sought = outbox.hand_over(&made_up, &event, until);
        let mut calls = Vec::new();
        for _ in 0..MAX_ONIONS_SOUGHT {
            calls.push(call().await);
        }
        assert!(is_quiet().await, "one too many");
        // Neither the sender's own nor one with another name has to wait for them.
        let others = [own, RelayUrl::parse("ws://relay.example").unwrap()];
        let _others = outbox.hand_over(&others, &event, until);
        let _calls = [call().await, call().await];
        assert!(is_quiet().await);
        // When one cannot be reached, the next has its turn.
        calls.pop();
        calls.push(call().await);
        assert!(is_quiet().await);
    }

    #[tokio::test]
    async fn an_onion_that_is_refused_at_once_does_not_keep_its_turn() {
        // This proxy finds none.
        let proxy = AuthSocks::start().await.unwrap();
        let way = UpstreamSocks::isolated(proxy.addr());
        let mut outbox = Outbox::new(NickConnector::Socks(way), Vec::new()).sparing();
        outbox.limits = Limits {
            pause: 10 * WAIT,
            ..PATIENT
        };
        let turns = outbox.turns.clone().unwrap();
        let made_up = [onion(0, 80).1];
        let _sought = outbox.hand_over(&made_up, &[event(0)], Instant::now() + 3 * WAIT);
        let given_back = async {
            while proxy.seen().is_empty() || turns.available_permits() < MAX_ONIONS_SOUGHT {
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(WAIT, given_back).await.expect("it is kept");
    }

    #[tokio::test]
    async fn an_onion_that_is_not_found_leaves_its_turn_to_another() {
        // This proxy finds none of them.
        let proxy = AuthSocks::start().await.unwrap();
        let way = UpstreamSocks::isolated(proxy.addr());
        let mut outbox = Outbox::new(NickConnector::Socks(way), Vec::new()).sparing();
        outbox.limits = PATIENT;
        let made_up: Vec<RelayUrl> = (0..3 * MAX_ONIONS_SOUGHT).map(|n| onion(n, 80).1).collect();
        let _sought = outbox.hand_over(&made_up, &[event(0)], Instant::now() + 3 * WAIT);
        let every_one = async {
            let sought = || -> HashSet<String> {
                let seen = proxy.seen();
                seen.into_iter().map(|(_, onion)| onion).collect()
            };
            while sought().len() < made_up.len() {
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(WAIT, every_one).await.expect("some had no turn");
    }

    #[tokio::test]
    async fn an_onion_that_failed_late_lets_the_others_go_first() {
        // These are found, and their relays hang up after two and a half pauses.
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        let pause = Duration::from_millis(400);
        tokio::spawn(async move {
            while let Ok((conn, _)) = relay.accept().await {
                tokio::spawn(async move {
                    sleep(pause * 5 / 2).await;
                    drop(conn);
                });
            }
        });
        let (names, urls): (Vec<_>, Vec<_>) =
            (0..2 * MAX_ONIONS_SOUGHT).map(|n| onion(n, port)).unzip();
        let here = std::net::Ipv4Addr::LOCALHOST.into();
        let names = names.into_iter().map(|name| (name, here)).collect();
        let proxy = AuthSocks::start_with_onions(names).await.unwrap();
        let way = NickConnector::Socks(UpstreamSocks::isolated(proxy.addr()));
        let mut outbox = Outbox::new(way, Vec::new()).sparing();
        outbox.limits = Limits { pause, ..PATIENT };
        let _sought = outbox.hand_over(&urls, &[event(0)], Instant::now() + 3 * WAIT);
        let two_rounds = async {
            while proxy.seen().len() < urls.len() {
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(WAIT, two_rounds).await.expect("no second round");
        let seen = proxy.seen().into_iter().take(urls.len());
        let sought: HashSet<String> = seen.map(|(_, onion)| onion).collect();
        assert_eq!(sought.len(), urls.len(), "some went twice before others");
    }

    #[tokio::test]
    async fn a_connection_that_makes_room_while_an_onion_is_sought_leaves_its_turn_later() {
        // Whoever goes by this proxy is kept waiting.
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let way = UpstreamSocks::isolated(proxy.local_addr().unwrap());
        let mut outbox = Outbox::new(NickConnector::Socks(way), Vec::new()).sparing();
        let pause = Duration::from_secs(3);
        outbox.limits = Limits { pause, ..PATIENT };
        let event = [event(0)];
        let until = Instant::now() + 3 * WAIT;
        let mut sought = Vec::new();
        let mut calls = Vec::new();
        for round in 0..2 {
            let from = round * MAX_ONIONS_SOUGHT;
            let made_up: Vec<RelayUrl> = (from..from + MAX_ONIONS_SOUGHT)
                .map(|n| onion(n, 80).1)
                .collect();
            sought.push(outbox.hand_over(&made_up, &event, until));
            if round > 0 {
                // Those before them are gone, and Tor still looks for their relays.
                assert!(timeout(SHORTLY, proxy.accept()).await.is_err());
            }
            for _ in 0..MAX_ONIONS_SOUGHT {
                let call = timeout(WAIT, proxy.accept()).await;
                calls.push(call.expect("nobody").unwrap());
            }
            outbox.shutdown();
        }
    }

    #[tokio::test]
    async fn an_onion_that_is_connected_to_leaves_its_turn_to_the_next() {
        let relay = Relay::start().await;
        let port = relay.listener.local_addr().unwrap().port();
        let (names, urls): (Vec<_>, Vec<_>) =
            (0..2 * MAX_ONIONS_SOUGHT).map(|n| onion(n, port)).unzip();
        let here = std::net::Ipv4Addr::LOCALHOST.into();
        let names = names.into_iter().map(|name| (name, here)).collect();
        let proxy = AuthSocks::start_with_onions(names).await.unwrap();
        let way = NickConnector::Socks(UpstreamSocks::isolated(proxy.addr()));
        let mut outbox = Outbox::new(way, Vec::new()).sparing();
        outbox.limits = PATIENT;
        let event = event(0);
        let given = outbox.hand_over(&urls, std::slice::from_ref(&event), Instant::now() + WAIT);
        let mut conns = Vec::new();
        for _ in &urls {
            let mut conn = relay.accept().await;
            assert_eq!(conn.given().await, Some(event.id));
            conns.push(conn);
        }
        conns[0].answers(event.id, true, "").await;
        assert!(given.taken().await);
    }

    /// Relays that take connections, as many as there are paths, and never say a word.
    struct Silent(Relay);

    impl Silent {
        fn urls(&self, from: usize, to: usize) -> Vec<RelayUrl> {
            let url = |n: usize| RelayUrl::parse(&format!("{}/{n}", self.0.url.as_str()));
            (from..to).map(|n| url(n).unwrap()).collect()
        }
    }

    #[tokio::test]
    async fn no_number_of_strangers_relays_costs_a_nick_its_own() {
        let (own, strange) = (Relay::start().await, Relay::start().await);
        let silent = Silent(Relay::start().await);
        let outbox = outbox(&[&own], PATIENT);
        let event = event(0);
        let one = std::slice::from_ref(&event);
        let until = Instant::now() + WAIT;
        // One connection to the nick's own relay, one to a stranger's that has answered, and as many busy ones as
        // there is room for.
        let given = outbox.gives(&[&own, &strange], one);
        let mut own_conn = own.accept().await;
        assert_eq!(own_conn.given().await, Some(event.id));
        let mut idle_conn = strange.accept().await;
        assert_eq!(idle_conn.given().await, Some(event.id));
        idle_conn.answers(event.id, true, "").await;
        assert!(given.taken().await);
        let busy = silent.urls(0, MAX_STRANGERS - 1);
        let _busy = outbox.hand_over(&busy, one, until);
        let has = |url: &RelayUrl| outbox.links().iter().any(|link| link.url == *url);
        assert_eq!(outbox.links().len(), MAX_STRANGERS + 1);
        // Wait for the answered event to be gone from its connection.
        let idle = async {
            while outbox
                .links()
                .iter()
                .any(|link| link.url == strange.url && !link.is_idle())
            {
                sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(WAIT, idle).await.expect("still in use");

        // One more: the idle one gives way, and its connection ends.
        let next = silent.urls(1000, 1001);
        let _next = outbox.hand_over(&next, one, until);
        assert!(!has(&strange.url) && has(&own.url) && has(&next[0]));
        assert!(busy.iter().all(&has));
        assert_eq!(idle_conn.given().await, None);

        // Many more: they push out one another.
        let flood = silent.urls(2000, 2000 + 3 * MAX_STRANGERS);
        let _flood = outbox.hand_over(&flood, one, until);
        assert_eq!(outbox.links().len(), MAX_STRANGERS + 1);
        assert!(has(&own.url), "the nick's own relay gave way");
        // Which of them went was drawn: neither the oldest nor the newest alone are left.
        let left = |urls: &[RelayUrl]| urls.iter().filter(|url| has(url)).count();
        let older = left(&busy) + left(&next) + left(&flood[..2 * MAX_STRANGERS]);
        assert!(older > 0 && older < MAX_STRANGERS, "{older}");

        // The connection to its own relay is still the first one.
        own_conn.answers(event.id, true, "").await;
        let later = [self::event(1)];
        let given = outbox.gives(&[&own], &later);
        assert_eq!(own_conn.given().await, Some(later[0].id));
        own_conn.answers(later[0].id, true, "").await;
        assert!(given.taken().await);
    }
}
