//! The transport of a joinstr pool (joinstr `NIP.md`; ADR 0006): pool announcements are kind 2022 events,
//! and everything else is NIP-04 (kind 4), first from a joiner's fresh key to the pool key, then, inside
//! the pool, from the pool key to itself by every peer that was given it.
//!
//! This is separate from the JoinMarket channel in [`crate::client`]: other kinds, other encryption, and
//! one relay per pool (the announced one). NIP-04 hides content only: the relay sees which keys talk and
//! when, and a pool message proves nothing about who wrote it, since every peer holds the pool key. What
//! arrives here is plaintext from strangers for `vortex-ng-joinstr` to judge.
//!
//! The relay may hold the pool key too: whoever runs it only has to join. To it, a peer whose output and input
//! came over one connection, or from one address, would have told which output is theirs. So each message goes out
//! over a connection of its own, by a way out of its own, apart from the one we listen on. Through Tor their timing
//! still connects them, and so does that they come from the same program (ADR 0006).
//!
//! What the relay sends is taken in by a task of its own and waits here until it is read. A round may be busy with its
//! node for a while, and the SDK drops what a slow reader leaves, without a word. Here too there is only so much room;
//! what the pool's key sends has its own, so that nobody outside the pool can fill that, and
//! [`PoolClient::own_messages`] tells when it was not enough. It also tells when somebody had the relay delete messages
//! of the pool, which whoever holds its key can. We have those that came before that, unless the relay was away for a
//! while. That it tells too, until what the relay has is read again ([`PoolIncoming::Again`]).

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures::stream::FuturesUnordered;
use futures::{Stream, StreamExt};
use nostr::key::{Keys, PublicKey, SecretKey};
use nostr::nips::nip04;
use nostr::prelude::{
    Event, EventBuilder, Filter, FinalizeEvent, Kind, RelayMessage, SubscriptionId, Tag, Timestamp,
};
use nostr::types::RelayUrl;
use nostr_sdk::prelude::{Client, ClientNotification, RelayEventLimits, RelayLimits};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

use crate::ChannelError;
use crate::outbox::{Delivery, Outbox};
use crate::seen::Seen;
use crate::socks::Outbound;
use crate::transport::{NickTransport, Witness};

/// Kind of a joinstr pool announcement.
pub const KIND_POOL: u16 = 2022;
/// The largest message from anybody else's key that is read, encrypted, bytes. What the pool's own key says is read
/// up to the 5 MiB that a relay's message may have here: joinstr sets no limit, the others have read it, and a
/// registration carries the whole transaction that its coin comes from.
pub const MAX_CONTENT: usize = 64 * 1024;
/// How long an event is offered to a relay that does not take it.
const PATIENCE: Duration = Duration::from_secs(60);
/// How long a relay is asked that does not deliver.
const ASKING_PATIENCE: Duration = Duration::from_secs(120);
// There is time for a second question.
const _: () = assert!(ASKING_PATIENCE.as_secs() > ANSWER.as_secs() + AGAIN.as_secs());
/// The same for a relay that is only one of several to look for pools on.
const LISTING_PATIENCE: Duration = Duration::from_secs(15);
/// The pause before an event the relay refused is offered again, and before a subscription it ended is asked for again.
/// The latter grows, up to [`PATIENCE`], while it does not deliver.
const AGAIN: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 3 });
/// How long the relay has for the answer to a question, before it is asked again.
const ANSWER: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 60 });
/// How long an event is offered by one way out alone. After that it is offered by the next one as well.
const ANOTHER_WAY: Duration = Duration::from_secs(if cfg!(test) { 10 } else { 20 });
/// The room for what is not read yet, bytes: once for what our own key sent, and once for all the rest.
const ROOM: usize = if cfg!(test) { 128 << 10 } else { 32 << 20 };
/// What an event takes of it besides its content.
const OVERHEAD: usize = 256;
/// Most characters of a relay's text that are told on.
const MAX_REASON: usize = 200;

/// Something a pool connection received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolIncoming {
    /// A kind 2022 event: its author (hex), content and timestamp. The event's signature was checked by
    /// the relay client; whether the author is the pool's key is `Pool::from_announcement`'s check.
    Announcement {
        /// The event's pubkey, hex.
        author: String,
        /// The event's content.
        content: String,
        /// The event's `created_at`.
        created_at: u64,
    },
    /// A decrypted NIP-04 message addressed to our key.
    Direct {
        /// The event's pubkey, hex.
        sender: String,
        /// The decrypted content.
        plaintext: String,
        /// The event's `created_at`.
        created_at: u64,
    },
    /// The relay was asked again for what our own key has sent itself, because the connection was lost or it had
    /// ended that subscription, and has sent what it has. What was deleted meanwhile, or buried under more than it
    /// returns, does not come.
    Again,
}

/// What a client knows of the messages that its own key has sent itself, besides those it reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnMessages {
    /// How many the relay has sent since it was last asked for them, also of those that nobody can read, which
    /// [`PoolClient::next`] passes over.
    pub count: usize,
    /// More came than there is room for until they are read.
    pub lost: bool,
    /// The relay was told to delete some, or to forget our key: then it may take nothing more from it. Or it sent
    /// something that is no event to us, and may say so.
    pub deleted: bool,
    /// When the first of them expires (NIP-40), as unix time, if any does. From then on the relay need not send it.
    pub expires: Option<u64>,
    /// The relay is away or has ended the subscription, or what it has sent since is not all read yet: up to
    /// [`PoolIncoming::Again`]. Something may be missing here that it still has, and something may be gone.
    pub behind: bool,
}

/// What one key does on one pool relay: it listens on one connection, and each message it sends goes out over another.
pub struct PoolClient {
    poster: PoolPoster,
    /// Only listens.
    client: Client,
    /// What came and is not read yet, in the order it came in.
    heard: mpsc::UnboundedReceiver<Heard>,
    known: Arc<Known>,
    asked: Asked,
    /// Takes in what the relay sends.
    listening: AbortHandle,
}

impl std::fmt::Debug for PoolClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolClient")
            .field("relay", &self.relay())
            .finish_non_exhaustive()
    }
}

impl Drop for PoolClient {
    fn drop(&mut self) {
        self.listening.abort();
        lock(&self.asked).clear();
    }
}

/// Sends what one key has to say on a pool's relay ([`PoolClient::poster`]), each event over a connection, and by a way
/// out, that nothing else uses.
#[derive(Clone)]
pub struct PoolPoster {
    keys: Keys,
    relay: RelayUrl,
    outbound: Outbound,
}

impl std::fmt::Debug for PoolPoster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolPoster")
            .field("relay", &self.relay.as_str())
            .finish_non_exhaustive()
    }
}

impl PoolPoster {
    /// Send `plaintext` to `to` (a public key, hex) as a NIP-04 message. Inside a pool `to` is the pool's own key. The
    /// relay is offered it again until it has taken it, or `patience` is over.
    pub async fn send(
        &self,
        to: &str,
        plaintext: &str,
        patience: Duration,
    ) -> Result<(), ChannelError> {
        self.post(&direct(&self.keys, to, plaintext)?, patience)
            .await
    }

    /// Offer `event` to the relay until it has taken it, or `patience` is over. Every try goes out by a way of its own.
    /// One that leads nowhere, such as a Tor exit that the relay serves nothing to, does not lead there later either. So
    /// when nothing has come of a try for a while the next one starts, and the last one goes on beside it: an onion can
    /// take that long to be reached.
    async fn post(&self, event: &Event, patience: Duration) -> Result<(), ChannelError> {
        self.post_until(event, Instant::now() + patience).await
    }

    /// [`PoolPoster::post`], until `until`.
    async fn post_until(&self, event: &Event, until: Instant) -> Result<(), ChannelError> {
        let mut tries = FuturesUnordered::new();
        loop {
            let now = Instant::now();
            tries.push(self.offer(event, until.min(now + 2 * ANOTHER_WAY)));
            while let Ok(Some(taken)) = timeout_at(until.min(now + ANOTHER_WAY), tries.next()).await
            {
                if taken {
                    return Ok(());
                }
            }
            if tries.is_empty() {
                // The relay has refused it.
                sleep_until(until.min(Instant::now() + AGAIN)).await;
            }
            if Instant::now() >= until {
                return Err(io("it did not take the event"));
            }
        }
    }

    /// Offer `event` to the relay by a new way out until `until`. Whether it took it.
    async fn offer(&self, event: &Event, until: Instant) -> bool {
        let outbox = Outbox::new(self.outbound.connector(), Vec::new());
        give(&outbox, &self.relay, event, until).taken().await
    }
}

/// What a pool's creator answers joiners with ([`PoolClient::answers`]), over none of the connections it takes part in
/// the pool on. What is still on its way is given up when this is dropped.
pub struct PoolAnswers {
    poster: PoolPoster,
    /// The credentials on their way.
    admitting: JoinSet<()>,
    /// One connection for every refusal: anybody can ask for any number of them.
    refusals: Outbox,
    known: Arc<Known>,
}

impl std::fmt::Debug for PoolAnswers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolAnswers")
            .field("relay", &self.poster.relay.as_str())
            .finish_non_exhaustive()
    }
}

impl PoolAnswers {
    /// [`OwnMessages::behind`], as it is now.
    pub fn is_behind(&self) -> bool {
        self.known.state().messages.behind
    }

    /// Send the joiner `to` (a public key, hex) the pool's `credentials` as a NIP-04 message. `Ok` says that they are on
    /// their way: they are offered to the relay as a message of the pool is, for up to a minute, but for no longer than
    /// `open`, while the next joiner is answered.
    pub fn admit(
        &mut self,
        to: &str,
        credentials: &str,
        open: Duration,
    ) -> Result<(), ChannelError> {
        let event = direct(&self.poster.keys, to, credentials)?;
        while self.admitting.try_join_next().is_some() {}
        let poster = self.poster.clone();
        // The task may begin a while from now.
        let until = Instant::now() + PATIENCE.min(open);
        self.admitting.spawn(async move {
            let _ = poster.post_until(&event, until).await;
        });
        Ok(())
    }

    /// Send the joiner `to` a `refusal`, which is offered to the relay once.
    pub fn refuse(&self, to: &str, refusal: &str) -> Result<(), ChannelError> {
        let PoolPoster { keys, relay, .. } = &self.poster;
        let event = direct(keys, to, refusal)?;
        give(&self.refusals, relay, &event, Instant::now() + PATIENCE).let_go();
        Ok(())
    }
}

/// What waits to be read.
enum Heard {
    Event(Kept),
    /// [`PoolIncoming::Again`]
    Again,
}

/// An event that came in, as far as it is of use, until it is read.
struct Kept {
    kind: Kind,
    author: PublicKey,
    content: String,
    created_at: u64,
    /// The room it takes meanwhile.
    _room: OwnedSemaphorePermit,
}

/// The subscriptions there are.
type Asked = Arc<Mutex<HashMap<SubscriptionId, Wanted>>>;

/// A subscription, for as long as it is wanted.
struct Wanted {
    /// Why the relay does not deliver it: `None` when it does.
    refusal: watch::Sender<Option<String>>,
    /// Asks the relay for it, and again when it has ended it.
    asking: AbortHandle,
}

impl Drop for Wanted {
    fn drop(&mut self) {
        self.asking.abort();
    }
}

/// A subscription the relay delivers, to be ended with [`PoolClient::unsubscribe`]. The others end with the client.
#[derive(Debug)]
pub struct Subscription(SubscriptionId);

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

/// What is known of the messages that our own key has sent itself, by what the SDK says and by its connection.
#[derive(Debug, Default)]
struct Known {
    state: Mutex<State>,
    /// Whether there is a connection. A new one is told too when nobody has seen that the last one was gone.
    up: watch::Sender<bool>,
}

#[derive(Debug, Default)]
struct State {
    /// The subscription for them, while the relay is asked for it. Only the relay knows its id besides us.
    channel: Option<SubscriptionId>,
    messages: OwnMessages,
    sent: Sent,
    /// Whether the relay has sent what it had at least once. From then on they are read.
    begun: bool,
    /// How many [`Heard::Again`] wait to be read. Not all that the relay has sent is, up to the last of them.
    again: usize,
}

/// How far the relay has come with what it has.
#[derive(Debug, Default, PartialEq, Eq)]
enum Sent {
    /// It has ended the subscription. That it has sent all it has says nothing before it is asked again.
    Ended,
    /// It has not said that this was all, on the connection there is now.
    #[default]
    Some,
    /// It has, and that is to come through the SDK yet, behind all that came before it.
    All,
    /// All that it has is here.
    Here,
}

impl State {
    /// From now on something can come to the relay, and go, that we are not told of.
    fn fall_behind(&mut self) {
        self.sent = Sent::Some;
        self.messages.count = 0;
        self.messages.behind = true;
    }
}

impl Known {
    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn is_channel(&self, id: &SubscriptionId) -> bool {
        self.state().channel.as_ref() == Some(id)
    }

    /// The relay has sent what it has. Whether whoever reads that has to be told where it ends: not the first time,
    /// before anything is read.
    fn catch_up(&self) -> bool {
        let mut state = self.state();
        let first = !std::mem::replace(&mut state.begun, true);
        if state.sent != Sent::All {
            // It said so on a connection that is gone.
            return false;
        }
        state.sent = Sent::Here;
        if first {
            state.messages.behind = false;
            return false;
        }
        state.again += 1;
        true
    }

    /// All that came before a [`Heard::Again`] is read. The relay may be away again, or have been once more.
    fn read_up(&self) {
        let mut state = self.state();
        state.again -= 1;
        state.messages.behind = state.sent != Sent::Here || state.again > 0;
    }
}

impl Witness for Known {
    fn changed(&self, up: bool) {
        self.state().fall_behind();
        self.up.send_replace(up);
    }

    /// What the relay sends for the channel is from our own key: that is what it was asked for. It is counted here,
    /// because the SDK says nothing of an event that it cannot read, such as one with an empty tag, or that it takes
    /// for expired or for changed. Nobody in a pool has a reason to take back what its key sent.
    fn said(&self, text: &str) {
        let for_channel = |id: &SubscriptionId| text.contains(id.as_str());
        if !self.state().channel.as_ref().is_some_and(for_channel) {
            return;
        }
        let said = RelayMessage::from_json(text);
        let mut state = self.state();
        let kind = match said {
            Ok(RelayMessage::Event { event, .. }) => {
                let expires = &mut state.messages.expires;
                *expires = expires.iter().copied().chain(expiry(&event)).min();
                Some(event.kind)
            }
            Err(_) => None,
            Ok(RelayMessage::EndOfStoredEvents(_)) => {
                // Once for each time it is asked: more would tell us nothing, and each of them is kept until it is
                // read.
                if state.sent == Sent::Some {
                    state.sent = Sent::All;
                }
                return;
            }
            Ok(RelayMessage::Closed { .. }) => {
                state.fall_behind();
                state.sent = Sent::Ended;
                return;
            }
            Ok(_) => return,
        };
        match kind {
            Some(Kind::EncryptedDirectMessage) => state.messages.count += 1,
            // It asks for something to be deleted, or may do so.
            _ => state.messages.deleted = true,
        }
    }
}

/// What takes in what the relay sends.
struct Ears {
    us: PublicKey,
    heard: mpsc::UnboundedSender<Heard>,
    /// The room there is for what our own key sent, and for the rest.
    own: Arc<Semaphore>,
    others: Arc<Semaphore>,
    known: Arc<Known>,
    asked: Asked,
}

impl Ears {
    /// Take in what comes until the client is shut down.
    async fn listen(self, mut said: Pin<Box<dyn Stream<Item = ClientNotification> + Send>>) {
        let mut seen = Seen::default();
        while let Some(said) = said.next().await {
            let message = match said {
                ClientNotification::Event { event, .. } => {
                    if seen.insert(event.id) {
                        self.keep(*event);
                    }
                    continue;
                }
                ClientNotification::Message { message, .. } => *message,
                ClientNotification::Shutdown => return,
            };
            let (id, refusal) = match message {
                // It has sent what it had, and goes on with what comes.
                RelayMessage::EndOfStoredEvents(id) => (id, None),
                RelayMessage::Closed {
                    subscription_id,
                    message,
                } => {
                    let why: String = message.escape_default().take(MAX_REASON).collect();
                    (
                        subscription_id,
                        Some(format!("it ends the subscription: {why}")),
                    )
                }
                _ => continue,
            };
            // Before whoever waits for the channel goes on: they go by what is known of it.
            if refusal.is_none() && self.known.is_channel(&id) && self.known.catch_up() {
                let _ = self.heard.send(Heard::Again);
            }
            if let Some(wanted) = lock(&self.asked).get(id.as_ref()) {
                wanted.refusal.send_replace(refusal);
            }
        }
    }

    /// Keep `event` until it is read, if it is of use to us and there is room for it.
    fn keep(&self, event: Event) {
        let announcement = event.kind == Kind::Custom(KIND_POOL);
        let to_us = event.kind == Kind::EncryptedDirectMessage
            && event.tags.public_keys().any(|p| p == self.us);
        let ours = to_us && event.pubkey == self.us;
        let of_use = ours || ((announcement || to_us) && event.content.len() <= MAX_CONTENT);
        if !of_use {
            return;
        }
        let room = Arc::clone(if ours { &self.own } else { &self.others });
        let takes = u32::try_from(event.content.len() + OVERHEAD).unwrap_or(u32::MAX);
        match room.try_acquire_many_owned(takes) {
            Ok(room) => {
                let _ = self.heard.send(Heard::Event(Kept {
                    kind: event.kind,
                    author: event.pubkey,
                    content: event.content,
                    created_at: event.created_at.as_secs(),
                    _room: room,
                }));
            }
            Err(_) if ours => self.known.state().messages.lost = true,
            // Anybody can send any number: it is as if this one had not come.
            Err(_) => {}
        }
    }
}

/// Ask `client`'s relay for what `filters` name, under `id`, and again whenever it does not deliver it, which `refusal`
/// tells, or leaves the question open. The SDK asks again only when a lost connection is back, and only once: a
/// subscription that the relay ends it forgets.
async fn keep_asking(
    client: Client,
    id: SubscriptionId,
    filters: Vec<Filter>,
    refusal: watch::Sender<Option<String>>,
    known: Arc<Known>,
) {
    let mut said = refusal.subscribe();
    let mut up = known.up.subscribe();
    let mut pause = AGAIN;
    let channel = known.is_channel(&id);
    loop {
        if channel {
            // All of it comes again.
            let mut state = known.state();
            state.fall_behind();
            state.channel = Some(id.clone());
        }
        // What it says from here on is the answer.
        let _ = said.borrow_and_update();
        let asked = client.subscribe(filters.clone()).with_id(id.clone()).await;
        let failed = match asked {
            Ok(output) => output.failed.into_values().next(),
            Err(e) => Some(e.to_string()),
        };
        if failed.is_some() {
            refusal.send_replace(failed);
        }
        // Until when the relay has time for an answer, when one is due. There is none while it is away.
        let there = *up.borrow_and_update();
        let mut due = there.then(|| Instant::now() + ANSWER);
        loop {
            let open = sleep_until(due.unwrap_or_else(Instant::now));
            tokio::select! {
                // What it said after a new connection came about is the answer to what it is asked there.
                biased;
                Ok(()) = up.changed() => {
                    let there = *up.borrow_and_update();
                    due = there.then(|| Instant::now() + ANSWER);
                }
                more = said.changed() => {
                    // Only its last word is seen here. If it had ended the channel right before that, the word did
                    // not count, and it has to be asked again.
                    let ended = channel && known.state().sent == Sent::Ended;
                    if more.is_err() || ended || said.borrow_and_update().is_some() {
                        break;
                    }
                    (due, pause) = (None, AGAIN);
                }
                () = open, if due.is_some() => break,
            }
        }
        if channel {
            // An answer that comes now is too late: until it is asked again, nothing new comes from it.
            let mut state = known.state();
            state.fall_behind();
            state.channel = None;
        }
        // One that was ended for a while only is still there, and no id is taken twice. A relay may not take what
        // comes at once in its order.
        let _ = client.unsubscribe(&id).await;
        // One that comes back meanwhile is asked soon.
        let back = async {
            let _ = up.wait_for(|up| !up).await;
            let _ = up.wait_for(|up| *up).await;
            sleep(AGAIN).await;
        };
        tokio::select! {
            () = sleep(pause) => {}
            () = back => {}
        }
        pause = (2 * pause).min(PATIENCE);
    }
}

/// When `event` expires, if it does. A time that we cannot read a relay may take for one that is over.
fn expiry(event: &Event) -> Option<u64> {
    let times = event.tags.iter().filter(|tag| tag.kind() == "expiration");
    let read = |tag: &Tag| tag.content().and_then(|time| time.parse().ok());
    times.map(|tag| read(tag).unwrap_or(0)).min()
}

/// `plaintext` from `keys` to `to` (a public key, hex) as a NIP-04 event.
fn direct(keys: &Keys, to: &str, plaintext: &str) -> Result<Event, ChannelError> {
    let to = PublicKey::from_hex(to).map_err(|e| ChannelError::Crypto(e.to_string()))?;
    let content = nip04::encrypt(keys.secret_key(), &to, plaintext)
        .map_err(|e| ChannelError::Crypto(e.to_string()))?;
    let event = EventBuilder::new(Kind::EncryptedDirectMessage, content).tag(Tag::public_key(to));
    Ok(event.finalize(keys)?)
}

/// `event` on its way to `relay` by `outbox`, until `until`.
fn give(outbox: &Outbox, relay: &RelayUrl, event: &Event, until: Instant) -> Delivery {
    outbox.hand_over(
        std::slice::from_ref(relay),
        std::slice::from_ref(event),
        until,
    )
}

fn io<E: std::fmt::Display>(e: E) -> ChannelError {
    ChannelError::Crypto(format!("relay: {e}"))
}

/// Nostr keys for a 32-byte secret (a pool's private key, or a fresh join key).
pub fn keys_from_secret(secret: &[u8; 32]) -> Result<Keys, ChannelError> {
    SecretKey::from_slice(secret)
        .map(Keys::new)
        .map_err(|e| ChannelError::Crypto(e.to_string()))
}

impl PoolClient {
    /// Connect `keys` to the pool's `relay`, waiting up to `timeout` for the connection. What it listens on has a way out
    /// of its own from `outbound`, by which a lost connection is made again, and so has each message it sends.
    pub async fn connect(
        keys: Keys,
        relay: &str,
        outbound: &Outbound,
        timeout: Duration,
    ) -> Result<PoolClient, ChannelError> {
        let relay = RelayUrl::parse(relay)
            .map_err(|_| ChannelError::Invalid("a pool relay is a ws:// or wss:// URL"))?;
        // It authenticates to nobody. The SDK drops what is over its limits without a word: an event with more tags than
        // most have would be one that we do not count.
        let limits = RelayLimits {
            events: RelayEventLimits::disable(),
            ..RelayLimits::default()
        };
        let known = Arc::<Known>::default();
        let way = NickTransport::new(Arc::new(outbound.connector()));
        let client = Client::builder()
            .websocket_transport(way.seen_by(known.clone()))
            .relay_limits(limits)
            .build();
        let (to_read, heard) = mpsc::unbounded_channel();
        let asked = Asked::default();
        let ears = Ears {
            us: keys.public_key(),
            heard: to_read,
            own: Arc::new(Semaphore::new(ROOM)),
            others: Arc::new(Semaphore::new(ROOM)),
            known: Arc::clone(&known),
            asked: Arc::clone(&asked),
        };
        // It listens before anything is asked for, so that nothing is missed.
        let listening = tokio::spawn(ears.listen(client.notifications())).abort_handle();
        let pool = PoolClient {
            poster: PoolPoster {
                keys,
                relay,
                outbound: outbound.clone(),
            },
            client,
            heard,
            known,
            asked,
            listening,
        };
        pool.client
            .add_relay(&pool.poster.relay)
            .await
            .map_err(io)?;
        pool.client.connect().and_wait(timeout).await;
        Ok(pool)
    }

    /// Our public key, hex (x-only), as pool announcements and message senders are named.
    pub fn public_key(&self) -> String {
        self.poster.keys.public_key().to_hex()
    }

    /// The relay it is on.
    pub fn relay(&self) -> &str {
        self.poster.relay.as_str()
    }

    /// Subscribe to pool announcements made since `since`: to those of the pool key `of`, or to everybody's. A relay
    /// returns only so many events at once.
    pub async fn subscribe_pools(
        &self,
        since: u64,
        of: Option<PublicKey>,
    ) -> Result<Subscription, ChannelError> {
        let filter = Filter::new().kind(Kind::Custom(KIND_POOL));
        let filter = filter.since(Timestamp::from_secs(since));
        let filter = match of {
            Some(key) => filter.author(key),
            None => filter,
        };
        let id = SubscriptionId::generate();
        self.subscribe(id, [filter], LISTING_PATIENCE).await
    }

    /// Subscribe to NIP-04 messages addressed to our key, whoever sent them and whenever: the answer to a join request
    /// for a fresh key, join requests for a pool key. Both keys are made for one pool, so nothing older comes along, and
    /// a sender whose clock is wrong is heard too.
    pub async fn subscribe_direct(&self) -> Result<Subscription, ChannelError> {
        let filter = Filter::new()
            .kind(Kind::EncryptedDirectMessage)
            .pubkey(self.poster.keys.public_key());
        let id = SubscriptionId::generate();
        self.subscribe(id, [filter], ASKING_PATIENCE).await
    }

    /// Subscribe to all that our key has sent itself: the pool's own channel, for a pool key. This is asked for apart
    /// from what others send, of which there may be any number: a relay returns only so many events at once. With it
    /// comes whether our key had any of it deleted ([`OwnMessages::deleted`]).
    ///
    /// Whatever its date: if each peer asked for what was sent from some time on, a message could be dated so that it
    /// counts for some of them and not for the others.
    pub async fn subscribe_channel(&self) -> Result<Subscription, ChannelError> {
        let us = self.poster.keys.public_key();
        let said = Filter::new()
            .kind(Kind::EncryptedDirectMessage)
            .author(us)
            .pubkey(us);
        let deleted = Filter::new()
            .kinds([Kind::EventDeletion, Kind::RequestToVanish])
            .author(us);
        let id = SubscriptionId::generate();
        self.known.state().channel = Some(id.clone());
        let subscription = self.subscribe(id, [said, deleted], ASKING_PATIENCE).await?;
        // They are read from now on. When the answer came too late to count, the relay is asked again, and whoever
        // reads has to be told where the next one ends.
        self.known.state().begun = true;
        Ok(subscription)
    }

    /// Subscribe to what `filters` name, as `id`. The relay has `patience` to deliver it; what it had already can be
    /// read then ([`PoolClient::next`]). From there on it is asked again whenever it ends the subscription.
    async fn subscribe(
        &self,
        id: SubscriptionId,
        filters: impl Into<Vec<Filter>>,
        patience: Duration,
    ) -> Result<Subscription, ChannelError> {
        let filters = filters.into();
        let (refusal, mut said) = watch::channel(Some("it does not answer".to_string()));
        {
            // Nobody looks for the subscription before it is there.
            let mut asked = lock(&self.asked);
            let (client, known) = (self.client.clone(), Arc::clone(&self.known));
            let asking = keep_asking(client, id.clone(), filters, refusal.clone(), known);
            let asking = tokio::spawn(asking).abort_handle();
            asked.insert(id.clone(), Wanted { refusal, asking });
        }
        let subscription = Subscription(id);
        let delivers = timeout(patience, said.wait_for(Option::is_none)).await;
        if delivers.is_ok_and(|said| said.is_ok()) {
            return Ok(subscription);
        }
        let why = said.borrow().clone().unwrap_or_default();
        self.unsubscribe(subscription).await;
        Err(io(why))
    }

    /// Whether the relay answers a question within `patience`. If it does, what it has sent before can be read now. A
    /// connection can be dead for two minutes before the SDK finds out.
    pub async fn is_there(&self, patience: Duration) -> bool {
        let us = self.poster.keys.public_key();
        let newest = Filter::new()
            .kind(Kind::EncryptedDirectMessage)
            .author(us)
            .pubkey(us)
            .limit(1);
        let id = SubscriptionId::generate();
        let (refusal, mut said) = watch::channel(None);
        let (client, asked) = (self.client.clone(), id.clone());
        let asking = async move {
            let _ = client.subscribe(newest).with_id(asked).await;
        };
        let asking = tokio::spawn(asking).abort_handle();
        lock(&self.asked).insert(id.clone(), Wanted { refusal, asking });
        // That it does not deliver it is an answer too.
        let answers = timeout(patience, said.changed()).await;
        self.unsubscribe(Subscription(id)).await;
        matches!(answers, Ok(Ok(())))
    }

    /// End a subscription.
    pub async fn unsubscribe(&self, subscription: Subscription) {
        lock(&self.asked).remove(&subscription.0);
        // It fails when the relay is away, which has forgotten the subscription then.
        let _ = self.client.unsubscribe(&subscription.0).await;
    }

    /// What answers joiners as this client's key, for a task that does so while the round goes on.
    pub fn answers(&self) -> PoolAnswers {
        PoolAnswers {
            poster: self.poster(),
            admitting: JoinSet::new(),
            refusals: Outbox::new(self.poster.outbound.connector(), Vec::new()),
            known: Arc::clone(&self.known),
        }
    }

    /// What sends messages as this client's key, for a task that does so while the round goes on.
    pub fn poster(&self) -> PoolPoster {
        self.poster.clone()
    }

    /// Announce a pool: a kind 2022 event with `content`, signed by our key, which must be the pool's.
    pub async fn announce(&self, content: &str) -> Result<(), ChannelError> {
        let event =
            EventBuilder::new(Kind::Custom(KIND_POOL), content).finalize(&self.poster.keys)?;
        self.poster.post(&event, PATIENCE).await
    }

    /// Send `plaintext` to `to` as [`PoolPoster::send`] does, for up to a minute.
    pub async fn send(&self, to: &str, plaintext: &str) -> Result<(), ChannelError> {
        self.poster.send(to, plaintext, PATIENCE).await
    }

    /// The next announcement or message to us, if one comes within `wait`. One that is here already needs no wait.
    /// `None` too when there will be no more: the client was shut down.
    pub async fn next(&mut self, wait: Duration) -> Option<PoolIncoming> {
        let deadline = Instant::now() + wait;
        loop {
            let heard = match self.heard.try_recv() {
                Ok(heard) => heard,
                Err(_) => timeout_at(deadline, self.heard.recv()).await.ok()??,
            };
            if let Some(incoming) = self.read(heard) {
                return Some(incoming);
            }
        }
    }

    fn read(&self, heard: Heard) -> Option<PoolIncoming> {
        let heard = match heard {
            Heard::Event(heard) => heard,
            Heard::Again => {
                self.known.read_up();
                return Some(PoolIncoming::Again);
            }
        };
        let author = heard.author.to_hex();
        let created_at = heard.created_at;
        if heard.kind == Kind::Custom(KIND_POOL) {
            return Some(PoolIncoming::Announcement {
                author,
                content: heard.content,
                created_at,
            });
        }
        let ours = self.poster.keys.secret_key();
        let plaintext = nip04::decrypt(ours, &heard.author, heard.content.as_str()).ok()?;
        Some(PoolIncoming::Direct {
            sender: author,
            plaintext,
            created_at,
        })
    }

    /// What is known of the messages that our own key has sent itself, as far as the relay has delivered them.
    pub fn own_messages(&self) -> OwnMessages {
        self.known.state().messages
    }

    /// Disconnect from the relay.
    pub async fn shutdown(&self) {
        lock(&self.asked).clear();
        self.client.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use futures::SinkExt;
    use nostr::prelude::{ClientMessage, EventId};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message;

    use super::*;
    use crate::client::unix_now;
    use crate::testing::mock_relay;

    /// Longer than anything here takes, also on a machine with much else to do.
    const WAIT: Duration = Duration::from_secs(20);

    async fn connect(keys: Keys, url: &str) -> PoolClient {
        PoolClient::connect(keys, url, &Outbound::Direct, WAIT)
            .await
            .unwrap()
    }

    /// The text of the next message, and whether our own key sent it.
    async fn read(pool: &mut PoolClient, wait: Duration) -> Option<(String, bool)> {
        let us = pool.public_key();
        match pool.next(wait).await? {
            PoolIncoming::Direct {
                sender, plaintext, ..
            } => Some((plaintext, sender == us)),
            other => panic!("not a message: {other:?}"),
        }
    }

    /// The relay's side of the one connection there is to it, which the test speaks for.
    struct Relay {
        conn: WebSocketStream<TcpStream>,
        listener: TcpListener,
    }

    impl Relay {
        async fn on(listener: TcpListener) -> Relay {
            // The SDK calls again about ten seconds after it lost the relay.
            let called = timeout(2 * WAIT, listener.accept()).await;
            let (conn, _) = called.expect("nobody called").unwrap();
            let conn = tokio_tungstenite::accept_async(conn).await.unwrap();
            Relay { conn, listener }
        }

        /// A client that connects to it, and the relay.
        async fn meet(keys: Keys) -> (PoolClient, Relay) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("ws://{}", listener.local_addr().unwrap());
            tokio::join!(connect(keys, &url), Relay::on(listener))
        }

        /// It hangs up. The client calls again after a while.
        async fn hangs_up(self) -> TcpListener {
            self.listener
        }

        async fn hears(&mut self) -> ClientMessage<'static> {
            loop {
                let said = timeout(WAIT, self.conn.next()).await;
                let said = said.expect("nothing came");
                if let Message::Text(text) = said.expect("it hung up").unwrap() {
                    return ClientMessage::from_json(text.as_str()).unwrap();
                }
            }
        }

        /// The next subscription it is asked for: its id.
        async fn asked(&mut self) -> String {
            loop {
                match self.hears().await {
                    ClientMessage::Req {
                        subscription_id, ..
                    } => return subscription_id.to_string(),
                    ClientMessage::Close(_) => {}
                    other => panic!("the relay was sent {other:?}"),
                }
            }
        }

        /// Nobody waits for the subscription `id` any more.
        async fn ends(&mut self, id: &str) {
            match self.hears().await {
                ClientMessage::Close(ended) => assert_eq!(ended.as_str(), id),
                other => panic!("the relay was sent {other:?}"),
            }
        }

        async fn says(&mut self, text: String) {
            self.conn.send(Message::text(text)).await.unwrap();
        }

        /// All of `texts` in one go.
        async fn says_at_once(&mut self, texts: [String; 2]) {
            for text in texts {
                self.conn.feed(Message::text(text)).await.unwrap();
            }
            self.conn.flush().await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_subscription_the_relay_ends_is_asked_for_again() {
        let keys = Keys::generate();
        let us = keys.public_key().to_hex();
        let (mut pool, mut relay) = Relay::meet(keys.clone()).await;
        let busy_at_first = async {
            let id = relay.asked().await;
            relay
                .says(format!(r#"["CLOSED","{id}","error: busy"]"#))
                .await;
            assert_eq!(relay.asked().await, id);
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
            id
        };
        let (subscribed, id) = tokio::join!(pool.subscribe_channel(), busy_at_first);
        subscribed.unwrap();
        assert!(!pool.own_messages().behind);
        // Later it ends what it delivers: for good or, as the SDK takes it, for a while.
        for why in ["error: going down", "rate-limited: slow down", ""] {
            relay.says(format!(r#"["CLOSED","{id}","{why}"]"#)).await;
            assert_eq!(relay.asked().await, id);
            assert!(pool.own_messages().behind);
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
            // There was a time of which it may not tell everything.
            assert_eq!(pool.next(WAIT).await, Some(PoolIncoming::Again));
            assert!(!pool.own_messages().behind);
            let text = format!("after '{why}'");
            let event = direct(&keys, &us, &text).unwrap();
            relay
                .says(format!(r#"["EVENT","{id}",{}]"#, event.as_json()))
                .await;
            assert_eq!(read(&mut pool, WAIT).await, Some((text, true)));
        }
    }

    /// On one thread, where the client takes in both before it does anything about the first.
    #[tokio::test]
    async fn a_subscription_that_was_ended_right_before_an_answer_is_asked_for_again() {
        let (mut pool, mut relay) = Relay::meet(Keys::generate()).await;
        let has_nothing = async {
            let id = relay.asked().await;
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
            id
        };
        let (subscribed, id) = tokio::join!(pool.subscribe_channel(), has_nothing);
        subscribed.unwrap();
        let ends = format!(r#"["CLOSED","{id}",""]"#);
        let answers = format!(r#"["EOSE","{id}"]"#);
        relay.says_at_once([ends, answers.clone()]).await;
        assert_eq!(relay.asked().await, id);
        relay.says(answers).await;
        assert_eq!(pool.next(WAIT).await, Some(PoolIncoming::Again));
        assert!(!pool.own_messages().behind);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_whose_relay_was_away_twice_is_behind_until_it_has_read_all_of_it() {
        let keys = Keys::generate();
        let us = keys.public_key().to_hex();
        let (mut pool, mut relay) = Relay::meet(keys.clone()).await;
        let has_nothing = async {
            let id = relay.asked().await;
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
            id
        };
        let (subscribed, id) = tokio::join!(pool.subscribe_channel(), has_nothing);
        subscribed.unwrap();
        for (text, waiting) in [("first", 2), ("second", 4)] {
            relay.says(format!(r#"["CLOSED","{id}",""]"#)).await;
            assert_eq!(relay.asked().await, id);
            let event = direct(&keys, &us, text).unwrap();
            relay
                .says(format!(r#"["EVENT","{id}",{}]"#, event.as_json()))
                .await;
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
            let came = async {
                while pool.heard.len() < waiting {
                    sleep(Duration::from_millis(20)).await;
                }
            };
            timeout(WAIT, came).await.expect("it did not come");
        }
        for (text, behind) in [("first", true), ("second", false)] {
            assert_eq!(read(&mut pool, WAIT).await, Some((text.into(), true)));
            assert!(pool.own_messages().behind);
            assert_eq!(pool.next(WAIT).await, Some(PoolIncoming::Again));
            assert_eq!(pool.own_messages().behind, behind);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_whose_relay_was_away_is_behind_until_it_has_read_what_is_there() {
        let keys = Keys::generate();
        let us = keys.public_key().to_hex();
        let (mut pool, mut relay) = Relay::meet(keys.clone()).await;
        let event = |text: &str, id: &str| {
            let event = direct(&keys, &us, text).unwrap();
            format!(r#"["EVENT","{id}",{}]"#, event.as_json())
        };
        let knows = |count, behind| OwnMessages {
            count,
            behind,
            ..OwnMessages::default()
        };
        let has_one = async {
            let id = relay.asked().await;
            relay.says(event("before", &id)).await;
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
            id
        };
        let (subscribed, id) = tokio::join!(pool.subscribe_channel(), has_one);
        subscribed.unwrap();
        assert_eq!(pool.own_messages(), knows(1, false));
        assert_eq!(read(&mut pool, WAIT).await, Some(("before".into(), true)));

        let listener = relay.hangs_up().await;
        let noticed = async {
            while !pool.own_messages().behind {
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(WAIT, noticed).await.expect("nobody would know");
        let mut relay = Relay::on(listener).await;
        assert_eq!(relay.asked().await, id);
        // It may have forgotten the first one, and tells what it has now.
        relay.says(event("meanwhile", &id)).await;
        relay.says(format!(r#"["EOSE","{id}"]"#)).await;
        let meanwhile = Some(("meanwhile".into(), true));
        assert_eq!(read(&mut pool, WAIT).await, meanwhile);
        assert_eq!(pool.own_messages(), knows(1, true));
        assert_eq!(pool.next(WAIT).await, Some(PoolIncoming::Again));
        assert_eq!(pool.own_messages(), knows(1, false));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_question_that_the_relay_leaves_open_is_asked_again() {
        let (mut pool, mut relay) = Relay::meet(Keys::generate()).await;
        let answers = async {
            // It takes the first one for too many.
            let id = relay.asked().await;
            relay.says(r#"["NOTICE","slow down"]"#.into()).await;
            assert_eq!(relay.asked().await, id);
            assert!(pool.own_messages().behind);
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
            id
        };
        let (subscribed, id) = tokio::join!(pool.subscribe_channel(), answers);
        subscribed.unwrap();
        assert!(!pool.own_messages().behind);
        // What it has answered it is not asked again.
        let quiet = timeout(ANSWER + 3 * AGAIN, relay.asked()).await;
        assert!(quiet.is_err(), "{quiet:?}");

        // The SDK asks again by itself when it has lost the relay, once.
        let mut relay = Relay::on(relay.hangs_up().await).await;
        assert_eq!(relay.asked().await, id);
        relay.ends(&id).await;
        // Its answer comes when we are no longer waiting for it.
        relay.says(format!(r#"["EOSE","{id}"]"#)).await;
        assert_eq!(pool.next(AGAIN / 2).await, None);
        assert_eq!(relay.asked().await, id);
        assert!(pool.own_messages().behind);
        relay.says(format!(r#"["EOSE","{id}"]"#)).await;
        assert_eq!(pool.next(WAIT).await, Some(PoolIncoming::Again));
        assert!(!pool.own_messages().behind);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_first_answer_that_comes_too_late_is_followed_by_a_word() {
        let (mut pool, mut relay) = Relay::meet(Keys::generate()).await;
        let answers_late = async {
            let id = relay.asked().await;
            relay.ends(&id).await;
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
            assert_eq!(relay.asked().await, id);
            id
        };
        let (subscribed, id) = tokio::join!(pool.subscribe_channel(), answers_late);
        subscribed.unwrap();
        assert!(pool.own_messages().behind);
        relay.says(format!(r#"["EOSE","{id}"]"#)).await;
        assert_eq!(pool.next(WAIT).await, Some(PoolIncoming::Again));
        assert!(!pool.own_messages().behind);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_that_answers_is_there() {
        let keys = Keys::generate();
        let us = keys.public_key().to_hex();
        let (mut pool, mut relay) = Relay::meet(keys.clone()).await;
        let subscribing = async {
            let id = relay.asked().await;
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
            id
        };
        let (subscribed, channel) = tokio::join!(pool.subscribe_channel(), subscribing);
        subscribed.unwrap();
        for (n, answer) in [r#"["EOSE","ID"]"#, r#"["CLOSED","ID","error: no"]"#]
            .into_iter()
            .enumerate()
        {
            let answers = async {
                let id = relay.asked().await;
                assert_ne!(id, channel);
                let event = direct(&keys, &us, &format!("message {n}")).unwrap();
                relay
                    .says(format!(r#"["EVENT","{channel}",{}]"#, event.as_json()))
                    .await;
                relay.says(answer.replace("ID", &id)).await;
            };
            let (there, ()) = tokio::join!(pool.is_there(WAIT), answers);
            assert!(there, "{answer}");
            // What came before the answer is here.
            let message = Some((format!("message {n}"), true));
            assert_eq!(read(&mut pool, Duration::ZERO).await, message);
        }
        assert!(!pool.is_there(AGAIN).await, "it says nothing");
        // The channel is as it was.
        let known = OwnMessages {
            count: 2,
            ..OwnMessages::default()
        };
        assert_eq!(pool.own_messages(), known);
        assert_eq!(lock(&pool.asked).len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_the_pools_own_key_says_is_read_whatever_its_size() {
        let keys = Keys::generate();
        let us = keys.public_key().to_hex();
        let (mut pool, mut relay) = Relay::meet(keys.clone()).await;
        let large = "x".repeat(60 << 10);
        let has_two = async {
            let id = relay.asked().await;
            for by in [&Keys::generate(), &keys] {
                let event = direct(by, &us, &large).unwrap();
                assert!(event.content.len() > MAX_CONTENT);
                relay
                    .says(format!(r#"["EVENT","{id}",{}]"#, event.as_json()))
                    .await;
            }
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
        };
        let (subscribed, ()) = tokio::join!(pool.subscribe_direct(), has_two);
        subscribed.unwrap();
        assert_eq!(read(&mut pool, WAIT).await, Some((large, true)));
        assert_eq!(read(&mut pool, Duration::ZERO).await, None);
    }

    /// What is known when `channel` is the subscription for our own messages.
    fn known(channel: &SubscriptionId) -> Known {
        let known = Known::default();
        known.state().channel = Some(channel.clone());
        known
    }

    #[test]
    fn what_a_lost_connection_has_said_does_not_count() {
        let (id, other) = (SubscriptionId::generate(), SubscriptionId::generate());
        let known = known(&id);
        let behind = || known.state().messages.behind;
        let [end, of_another] = [&id, &other].map(|id| format!(r#"["EOSE","{id}"]"#));
        known.changed(true);
        known.said(&end);
        assert!(behind());
        assert!(!known.catch_up() && !behind(), "nothing is read yet");
        // The connection is lost right after the relay has said it again.
        known.said(&end);
        known.changed(false);
        assert!(!known.catch_up() && behind());
        // Of another subscription it says nothing about this one.
        known.said(&of_another);
        assert!(!known.catch_up() && behind());
        known.said(&end);
        assert!(known.catch_up() && behind(), "what came is not read yet");
        // It says so twice, and is lost again before that is read.
        known.said(&end);
        assert!(!known.catch_up());
        known.changed(false);
        known.read_up();
        assert!(behind());
        known.said(&end);
        assert!(known.catch_up());
        known.read_up();
        assert!(!behind());
        // It was away twice since anything was read: what came the second time is behind the first word.
        for _ in 0..2 {
            known.changed(false);
            known.said(&end);
            assert!(known.catch_up());
        }
        known.read_up();
        assert!(behind());
        known.read_up();
        assert!(!behind());
    }

    #[test]
    fn a_relay_that_was_not_asked_has_not_sent_what_it_has() {
        let id = SubscriptionId::generate();
        let known = known(&id);
        let [end, closed] = [
            format!(r#"["EOSE","{id}"]"#),
            format!(r#"["CLOSED","{id}","error: busy"]"#),
        ];
        known.said(&end);
        assert!(!known.catch_up() && !known.state().messages.behind);
        known.said(&closed);
        known.said(&end);
        assert!(!known.catch_up() && known.state().messages.behind);
        known.changed(true);
        known.said(&end);
        assert!(known.catch_up());
    }

    #[test]
    fn a_first_end_that_came_with_a_lost_connection_is_followed_by_a_word() {
        let id = SubscriptionId::generate();
        let known = known(&id);
        let end = format!(r#"["EOSE","{id}"]"#);
        known.said(&end);
        known.changed(false);
        // Whoever waits for the subscription goes on, and reads.
        assert!(!known.catch_up());
        known.said(&end);
        assert!(known.catch_up());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_the_sdk_says_nothing_of_is_noticed() {
        let keys = Keys::generate();
        let kinds = [
            Kind::EncryptedDirectMessage,
            Kind::EventDeletion,
            Kind::RequestToVanish,
        ];
        let ended = unix_now() - 1;
        let events = kinds.map(|kind| {
            let event = |more: Option<Tag>| {
                let what = Tag::event(EventId::from_byte_array([1; 32]));
                let event = EventBuilder::new(kind, "").tag(what).tags(more);
                event.finalize(&keys).unwrap()
            };
            let good = event(None);
            let over = Tag::expiration(Timestamp::from_secs(ended));
            let changed = good.as_json().replace(&good.id.to_hex(), &"0".repeat(64));
            // Nobody can make this one with the SDK either.
            let unread = good.as_json().replace("]]", "],[]]");
            [good.as_json(), event(Some(over)).as_json(), changed, unread]
        });
        let (channel, other) = (SubscriptionId::generate(), SubscriptionId::generate());
        let knows = |count, deleted| OwnMessages {
            count,
            deleted,
            ..OwnMessages::default()
        };
        let known_from = |id: &SubscriptionId, event: &str| {
            let known = known(&channel);
            known.said(&format!(r#"["EVENT","{id}",{event}]"#));
            known.state().messages
        };
        let anything = knows(0, true);
        let known = [knows(1, false), knows(0, true), knows(0, true)];
        let over = |known| OwnMessages {
            expires: Some(ended),
            ..known
        };
        for (events, known) in events.iter().zip(known) {
            let known = [known, over(known), known, anything];
            for (event, known) in events.iter().zip(known) {
                assert_eq!(known_from(&channel, event), known, "{event}");
                // Anybody can write to us.
                assert_eq!(known_from(&other, event), OwnMessages::default());
            }
        }
        assert_eq!(known_from(&channel, "what no JSON is"), anything);

        let [[_, late, changed, _], [.., unread], _] = &events;
        let (mut pool, mut relay) = Relay::meet(keys.clone()).await;
        let has_three = async {
            let id = relay.asked().await;
            for event in [late, changed, unread] {
                relay.says(format!(r#"["EVENT","{id}",{event}]"#)).await;
            }
            relay.says(format!(r#"["EOSE","{id}"]"#)).await;
        };
        let (subscribed, ()) = tokio::join!(pool.subscribe_channel(), has_three);
        subscribed.unwrap();
        assert_eq!(pool.own_messages(), over(knows(2, true)));
        assert_eq!(pool.next(Duration::ZERO).await, None);
    }

    #[test]
    fn when_the_first_message_expires_is_known() {
        let keys = Keys::generate();
        let channel = SubscriptionId::generate();
        let known = known(&channel);
        let expires = |times: &[&str]| {
            let tags = times
                .iter()
                .map(|time| Tag::parse(["expiration", *time]).unwrap());
            let event = EventBuilder::new(Kind::EncryptedDirectMessage, "").tags(tags);
            let event = event.finalize(&keys).unwrap().as_json();
            known.said(&format!(r#"["EVENT","{channel}",{event}]"#));
            known.state().messages.expires
        };
        assert_eq!(expires(&[]), None);
        // Whatever comes first and whatever comes later. The second tag of one message counts too.
        assert_eq!(expires(&["3000"]), Some(3_000));
        assert_eq!(expires(&["4000"]), Some(3_000));
        assert_eq!(expires(&["9000", "2000"]), Some(2_000));
        assert_eq!(expires(&[]), Some(2_000));
        assert_eq!(expires(&["soon"]), Some(0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_was_sent_is_heard_whatever_its_date() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let keys = Keys::generate();
        let us = keys.public_key().to_hex();
        let stranger = Keys::generate();
        let mut pool = connect(keys.clone(), &url).await;
        for (by, text) in [(&keys, "output"), (&stranger, "join")] {
            let dated = direct(by, &us, text).unwrap();
            let dated = EventBuilder::new(dated.kind, &dated.content)
                .tags(dated.tags.iter().cloned())
                .custom_created_at(Timestamp::from_secs(unix_now() - 30 * 86_400));
            let dated = dated.finalize(by).unwrap();
            pool.poster.post(&dated, WAIT).await.unwrap();
        }
        pool.subscribe_channel().await.unwrap();
        let output = Some(("output".into(), true));
        assert_eq!(read(&mut pool, Duration::ZERO).await, output);
        assert_eq!(read(&mut pool, Duration::ZERO).await, None);
        pool.subscribe_direct().await.unwrap();
        // It holds the pool's own messages as well, and those were read.
        assert_eq!(read(&mut pool, WAIT).await, Some(("join".into(), false)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_that_does_not_deliver_is_told_from_one_that_has_nothing() {
        let (pool, mut relay) = Relay::meet(Keys::generate()).await;
        for (answer, told) in [
            (Some(r#"["EOSE","ID"]"#), None),
            (
                Some(r#"["CLOSED","ID","auth-required: who\u001b[2J"]"#),
                Some("it ends the subscription: auth-required: who\\u{1b}[2J"),
            ),
            (None, Some("it does not answer")),
        ] {
            let filter = Filter::new().kind(Kind::Custom(KIND_POOL));
            let id = SubscriptionId::generate();
            // It says the same as often as it is asked.
            let relay = async {
                loop {
                    let id = relay.asked().await;
                    if let Some(answer) = answer {
                        relay.says(answer.replace("ID", &id)).await;
                    }
                }
            };
            let subscribed = tokio::select! {
                subscribed = pool.subscribe(id, [filter], 4 * AGAIN) => subscribed,
                () = relay => unreachable!(),
            };
            assert_eq!(subscribed.err(), told.map(io));
        }
        // The two it does not deliver are not asked for any more.
        assert_eq!(lock(&pool.asked).len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_the_relay_had_already_is_read_without_a_wait() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let mut pool = connect(Keys::generate(), &url).await;
        let us = pool.public_key();
        for text in ["output", "input"] {
            pool.send(&us, text).await.unwrap();
        }
        assert_eq!(read(&mut pool, Duration::ZERO).await, None);
        pool.subscribe_channel().await.unwrap();
        let mut had = Vec::new();
        while let Some((text, _)) = read(&mut pool, Duration::ZERO).await {
            had.push(text);
        }
        had.sort_unstable();
        assert_eq!(had, ["input", "output"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_anybody_can_send_takes_no_room_from_the_pool() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let mut pool = connect(Keys::generate(), &url).await;
        let us = pool.public_key();
        let requests = pool.subscribe_direct().await.unwrap();
        pool.subscribe_channel().await.unwrap();
        // Three of these fit, and nothing beside them. None is read before the pool says something.
        let large = "x".repeat(32_530);
        let stranger = connect(Keys::generate(), &url).await;
        for _ in 0..5 {
            stranger.send(&us, &large).await.unwrap();
        }
        pool.send(&us, "output").await.unwrap();
        let taken_in = async {
            while pool.heard.len() < 4 {
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(WAIT, taken_in).await.expect("it did not all come");
        for _ in 0..3 {
            assert_eq!(read(&mut pool, WAIT).await, Some((large.clone(), false)));
        }
        assert_eq!(read(&mut pool, WAIT).await, Some(("output".into(), true)));
        assert!(!pool.own_messages().lost);

        // When nobody else is to be heard any more, only the pool is. The relay knows once it has answered after that.
        pool.unsubscribe(requests).await;
        assert!(pool.is_there(WAIT).await);
        stranger.send(&us, "late").await.unwrap();
        pool.send(&us, "input").await.unwrap();
        assert_eq!(read(&mut pool, WAIT).await, Some(("input".into(), true)));

        // The pool can fill its own room, and then that is known.
        assert!(!pool.own_messages().lost);
        for _ in 0..4 {
            pool.send(&us, &large).await.unwrap();
        }
        let known = async {
            while !pool.own_messages().lost {
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(WAIT, known).await.expect("nobody would know");
        for _ in 0..3 {
            assert_eq!(read(&mut pool, WAIT).await, Some((large.clone(), true)));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pool_is_announced_joined_and_talks_to_itself() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let pool_keys = keys_from_secret(&[9; 32]).unwrap();
        let since = unix_now() - 60;

        // The creator announces and listens for join requests.
        let mut creator = connect(pool_keys.clone(), &url).await;
        creator.subscribe_direct().await.unwrap();
        creator.announce(r#"{"type": "new_pool"}"#).await.unwrap();

        // A joiner with a fresh key finds the pool and asks to join.
        let mut joiner = connect(Keys::generate(), &url).await;
        joiner.subscribe_pools(since, None).await.unwrap();
        joiner.subscribe_direct().await.unwrap();
        let Some(PoolIncoming::Announcement {
            author, content, ..
        }) = joiner.next(WAIT).await
        else {
            panic!("no announcement")
        };
        assert_eq!(
            (author.as_str(), content.as_str()),
            (creator.public_key().as_str(), r#"{"type": "new_pool"}"#)
        );
        joiner
            .send(&author, r#"{"type": "join_pool"}"#)
            .await
            .unwrap();

        let Some(PoolIncoming::Direct {
            sender, plaintext, ..
        }) = creator.next(WAIT).await
        else {
            panic!("no join request")
        };
        assert_eq!(
            (sender.as_str(), plaintext.as_str()),
            (joiner.public_key().as_str(), r#"{"type": "join_pool"}"#)
        );
        creator.send(&sender, "credentials").await.unwrap();
        let Some(PoolIncoming::Direct {
            sender, plaintext, ..
        }) = joiner.next(WAIT).await
        else {
            panic!("no credentials")
        };
        assert_eq!(
            (sender, plaintext.as_str()),
            (creator.public_key(), "credentials")
        );

        // Inside the pool the joiner holds the pool key too, and posts as the pool, to the pool.
        let peer = connect(pool_keys, &url).await;
        peer.subscribe_direct().await.unwrap();
        let pool_key = peer.public_key();
        peer.send(&pool_key, r#"{"address": "bcrt1q", "type": "output"}"#)
            .await
            .unwrap();
        loop {
            let Some(PoolIncoming::Direct {
                sender, plaintext, ..
            }) = creator.next(WAIT).await
            else {
                panic!("no pool message")
            };
            if plaintext.contains("output") {
                assert_eq!(sender, pool_key);
                break;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_message_goes_out_apart_from_the_others_and_from_what_is_read() {
        use crate::testing::AuthSocks;

        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let proxy = AuthSocks::start().await.unwrap();
        let outbound = Outbound::IsolatingProxy(proxy.addr());
        let keys = keys_from_secret(&[9; 32]).unwrap();
        let mut peer = PoolClient::connect(keys, &url, &outbound, WAIT)
            .await
            .unwrap();
        peer.subscribe_direct().await.unwrap();
        let sets = || proxy.usernames().len();
        assert_eq!(sets(), 1, "what it reads");
        // An announcement, an output, an input: nothing connects them.
        let pool_key = peer.public_key();
        peer.announce("a pool").await.unwrap();
        assert_eq!(sets(), 2);
        for (n, text) in ["output", "input"].into_iter().enumerate() {
            peer.send(&pool_key, text).await.unwrap();
            assert_eq!(sets(), 3 + n, "{text}");
            let Some(PoolIncoming::Direct { plaintext, .. }) = peer.next(WAIT).await else {
                panic!("the {text} did not come back")
            };
            assert_eq!(plaintext, text);
        }
        // Whoever the creator admits is told so in the same way. All refusals share one more.
        let mut answers = peer.answers();
        for (n, admitted) in [true, true, false, false].into_iter().enumerate() {
            let mut joiner = connect(Keys::generate(), &url).await;
            joiner.subscribe_direct().await.unwrap();
            let to = joiner.public_key();
            if admitted {
                answers.admit(&to, "credentials", WAIT).unwrap();
            } else {
                answers.refuse(&to, "no").unwrap();
            }
            assert!(joiner.next(WAIT).await.is_some());
            assert_eq!(sets(), 5 + n.min(2));
        }
        assert!(answers.admit("not a key", "credentials", WAIT).is_err());
        assert!(answers.refuse("not a key", "no").is_err());
        // One connection for each set.
        assert_eq!(proxy.seen().len(), 7);
    }

    /// On one thread, which is busy: what is spawned begins only when the pool has closed.
    #[tokio::test]
    async fn credentials_that_are_late_do_not_go_out_after_the_pool_has_closed() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let creator = connect(Keys::generate(), &url).await;
        let mut joiner = connect(Keys::generate(), &url).await;
        joiner.subscribe_direct().await.unwrap();
        let to = joiner.public_key();
        let mut answers = creator.answers();
        let open = Duration::from_secs(1);
        answers.admit(&to, "late", open).unwrap();
        std::thread::sleep(open);
        assert_eq!(read(&mut joiner, 2 * open).await, None);
        answers.admit(&to, "in time", WAIT).unwrap();
        let told = read(&mut joiner, WAIT).await;
        assert_eq!(told, Some(("in time".into(), false)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_message_whose_way_leads_nowhere_takes_another() {
        use crate::testing::AuthSocks;

        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        // What is read comes by the first one. The first try of each message connects, and carries nothing.
        let proxy = AuthSocks::start_with_dead_ways(|way| way % 2 == 1);
        let proxy = proxy.await.unwrap();
        let outbound = Outbound::IsolatingProxy(proxy.addr());
        let keys = keys_from_secret(&[9; 32]).unwrap();
        let mut peer = PoolClient::connect(keys, &url, &outbound, WAIT)
            .await
            .unwrap();
        peer.subscribe_channel().await.unwrap();
        let us = peer.public_key();
        peer.send(&us, "output").await.unwrap();
        assert_eq!(read(&mut peer, WAIT).await, Some(("output".into(), true)));
        assert_eq!(proxy.usernames().len(), 3);
        let mut joiner = connect(Keys::generate(), &url).await;
        joiner.subscribe_direct().await.unwrap();
        let mut answers = peer.answers();
        answers
            .admit(&joiner.public_key(), "credentials", WAIT)
            .unwrap();
        let told = read(&mut joiner, WAIT).await;
        assert_eq!(told, Some(("credentials".into(), false)));
        assert_eq!(proxy.usernames().len(), 5);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn whoever_has_messages_of_the_pool_deleted_is_noticed() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let keys = Keys::generate();
        let us = keys.public_key().to_hex();
        let pool = connect(keys.clone(), &url).await;
        let output = direct(&keys, &us, "output").unwrap();
        pool.poster.post(&output, WAIT).await.unwrap();
        let delete = |by: &Keys, what: EventId| {
            EventBuilder::new(Kind::EventDeletion, "")
                .tag(Tag::event(what))
                .finalize(by)
                .unwrap()
        };
        let known = |count, deleted| OwnMessages {
            count,
            deleted,
            ..OwnMessages::default()
        };
        // Anybody can have something deleted. Only what the pool's key asks for counts.
        let stranger = connect(Keys::generate(), &url).await;
        let theirs = delete(&stranger.poster.keys, EventId::from_byte_array([1; 32]));
        stranger.poster.post(&theirs, WAIT).await.unwrap();
        let mut before = connect(keys.clone(), &url).await;
        before.subscribe_channel().await.unwrap();
        assert_eq!(read(&mut before, WAIT).await, Some(("output".into(), true)));
        assert_eq!(before.own_messages(), known(1, false));
        let ours = delete(&keys, output.id);
        pool.poster.post(&ours, WAIT).await.unwrap();
        let mut after = connect(keys, &url).await;
        after.subscribe_channel().await.unwrap();
        assert_eq!(after.own_messages(), known(0, true));
        assert_eq!(read(&mut after, Duration::ZERO).await, None);
        // Whatever its date, and also when the relay is asked to forget all that the key has sent.
        for kind in [Kind::EventDeletion, Kind::RequestToVanish] {
            let keys = Keys::generate();
            let early = EventBuilder::new(kind, "")
                .tag(Tag::event(output.id))
                .custom_created_at(Timestamp::from_secs(unix_now() - 86_400));
            let early = early.finalize(&keys).unwrap();
            let pool = connect(keys, &url).await;
            pool.poster.post(&early, WAIT).await.unwrap();
            pool.subscribe_channel().await.unwrap();
            assert_eq!(pool.own_messages(), known(0, true), "{kind}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_event_with_many_tags_is_not_passed_over() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let keys = Keys::generate();
        let mut pool = connect(keys.clone(), &url).await;
        let output = direct(&keys, &pool.public_key(), "output").unwrap();
        for (kind, content) in [
            (output.kind, output.content.as_str()),
            (Kind::EventDeletion, ""),
        ] {
            // One more than the SDK lets through unless it is told otherwise.
            let many = (0..2_000).map(|_| Tag::parse(["x"]).unwrap());
            let event = EventBuilder::new(kind, content)
                .tag(Tag::public_key(keys.public_key()))
                .tags(many);
            let event = event.finalize(&keys).unwrap();
            assert_eq!(event.tags.len(), 2_001);
            pool.poster.post(&event, WAIT).await.unwrap();
        }
        pool.subscribe_channel().await.unwrap();
        let known = OwnMessages {
            count: 1,
            deleted: true,
            ..OwnMessages::default()
        };
        assert_eq!(pool.own_messages(), known);
        // It is counted, and it is read as well.
        assert_eq!(read(&mut pool, WAIT).await, Some(("output".into(), true)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn messages_for_other_keys_are_not_read() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let alice = connect(Keys::generate(), &url).await;
        let mut eve = connect(Keys::generate(), &url).await;
        let bob = Keys::generate();
        // Eve subscribes to every kind 4 event she can get, not only her own.
        eve.client
            .subscribe(Filter::new().kind(Kind::EncryptedDirectMessage))
            .await
            .unwrap();
        alice
            .send(&bob.public_key().to_hex(), "for bob")
            .await
            .unwrap();
        assert_eq!(eve.next(Duration::from_secs(2)).await, None);
        for url in ["https://relay.example", "relay.example", "ws://"] {
            let refused = PoolClient::connect(Keys::generate(), url, &Outbound::Direct, WAIT).await;
            assert!(refused.is_err(), "{url}");
        }
    }
}
