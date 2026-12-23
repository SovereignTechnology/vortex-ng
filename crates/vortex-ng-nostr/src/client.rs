//! Relay I/O for one nick (`docs/jmp/jmp-draft-nostr-message-channel.md`).
//!
//! One [`NickClient`] per nick, so a relay connection serves exactly one nick; a per-nick SOCKS proxy (an
//! isolated Tor circuit) can be given. It subscribes to the nick's gift wraps and, as asked, to offers and
//! public messages (filtering on single-letter tags only, as relays index no others), publishes, and sends
//! private lines to the recipient's advertised relays. Gift wraps go out on a connection of their own, on a
//! path of its own, never the one the nick subscribes on: a relay links everything sent over one
//! connection, and would otherwise tie each wrap to its sender (the draft's network privacy). Only the
//! nick's own connection answers NIP-42 AUTH, with the nick key; the one gift wraps go out on never does.
//! [`NickClient::next`] yields only events that passed every check of the draft, deduplicated by event id.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::{Stream, StreamExt};
use nostr::prelude::{Event, EventId, Filter, Kind, Timestamp};
use nostr_sdk::prelude::{Client, ClientNotification, Proxy, SignerAuthenticator};
use vortex_ng_channel::{MAX_UNLINKED, SideTasks};
use vortex_ng_core::command::Command;
use vortex_ng_core::line::PrivMsg;
use vortex_ng_core::offer::{Offer, Pit};

use crate::event::{Author, network_hashtag, read_offer_event, read_public_event};
use crate::keys::NickKeys;
use crate::private::{Reassembler, open_line, unwrap, wrap_line};
use crate::socks::{NickPath, Outbound};
use crate::{ChannelError, KIND_OFFER, KIND_PUBLIC};

/// Most relays a private message is sent to.
pub const MAX_SEND_RELAYS: usize = 4;
/// Incomplete split messages kept, in total.
const REASSEMBLY_CAP: usize = 256;
/// Event ids remembered for deduplication before the oldest are evicted (FIFO).
const SEEN_CAP: usize = 100_000;
/// Offers fetched on subscribe; far more than a market needs, and bounded.
const OFFER_LIMIT: usize = 512;
/// How far into the future an event's `created_at` may be before it is dropped (clock skew).
const MAX_FUTURE_SKEW: u64 = 15 * 60;

/// The current Unix time, seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Something that arrived for this nick and passed the draft's checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Incoming {
    /// A verified JMP-0001 private message, and the relays its sender reads replies on.
    Private(PrivMsg, Vec<String>),
    /// A maker's offer event.
    Offers(Author, Vec<Offer>),
    /// A public message (`!orderbook`, `!hp2`, `!cancel`).
    Public(Author, Vec<Command>),
}

/// A nick's connection to its relays.
pub struct NickClient {
    keys: NickKeys,
    network: String,
    relays: Vec<String>,
    client: Client,
    /// How this nick, and any sibling made from it, reaches the relays.
    outbound: Outbound,
    /// This nick's own way out; a local shim behind it lives as long as the client.
    _path: NickPath,
    /// The connection gift wraps go out on, on a path of its own (with its shim), opened at the first.
    sender: tokio::sync::OnceCell<(Client, NickPath)>,
    // Only `next(&mut self)` touches the stream; the Mutex (reached via `get_mut`, never locked) makes the
    // client `Sync`, so futures holding `&NickClient` can be spawned.
    notifications: std::sync::Mutex<Pin<Box<dyn Stream<Item = ClientNotification> + Send>>>,
    seen: HashSet<EventId>,
    seen_order: VecDeque<EventId>,
    reassembler: Reassembler,
    /// Unlinked lines being published.
    unlinked: SideTasks,
    /// The offer events this nick published that may still be live, per pit, with when each expires: what a
    /// withdrawal names besides the coordinate.
    offers: std::sync::Mutex<HashMap<Pit, Vec<(EventId, u64)>>>,
}

impl std::fmt::Debug for NickClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NickClient")
            .field("nick", &self.keys.nick())
            .field("network", &self.network)
            .finish()
    }
}

fn io<E: std::fmt::Display>(e: E) -> ChannelError {
    ChannelError::Crypto(format!("relay: {e}"))
}

/// A relay client that connects by `path`. It holds no signer (every event is signed before it is sent),
/// and it answers a NIP-42 AUTH challenge only when given `auth`, the key to answer with. Without one it
/// never authenticates, as the connection gift wraps go out on must not: AUTH there would name the sender.
pub fn relay_client(path: &NickPath, auth: Option<&nostr::key::Keys>) -> Client {
    let mut builder = Client::builder();
    if let Some(addr) = path.proxy() {
        builder = builder.proxy(Proxy::all(addr));
    }
    if let Some(keys) = auth {
        builder = builder.authenticator(SignerAuthenticator::new(keys.clone()));
    }
    builder.build()
}

/// The host part of a `ws://`/`wss://` URL, lowercased, brackets stripped from IPv6 literals.
fn relay_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    if let Some(bracketed) = hostport.strip_prefix('[') {
        let host = bracketed.split(']').next()?.to_ascii_lowercase();
        return (!host.is_empty()).then_some(host);
    }
    let host = hostport.split(':').next()?.to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn is_public_ipv4(octets: [u8; 4]) -> bool {
    let [a, b, ..] = octets;
    !(a == 0
        || a == 10
        || a == 127
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
        || a >= 224)
}

/// Whether `url` is a `ws://`/`wss://` relay on a public host, safe for this nick to dial on a peer's
/// say-so. Literal loopback, private, link-local, multicast and unspecified addresses (v4 and v6) and
/// `localhost`-style names are refused. Hostnames are not resolved here: a name that resolves to a
/// private address is out of scope for this check, and the relays a maker/taker dials are also bound
/// by the peer's own choice of relays.
fn is_allowed_peer_relay(url: &str) -> bool {
    if !(url.starts_with("ws://") || url.starts_with("wss://")) {
        return false;
    }
    let Some(host) = relay_host(url) else {
        return false;
    };
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return false;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return is_public_ipv4(v4.octets());
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return is_public_ipv4(mapped.octets());
        }
        let segments = v6.segments();
        let unique_local = (segments[0] & 0xfe00) == 0xfc00;
        let link_local = (segments[0] & 0xffc0) == 0xfe80;
        return !(v6.is_loopback() || v6.is_unspecified() || unique_local || link_local);
    }
    true
}

impl NickClient {
    /// Connect `keys`' nick to `relays` (through `proxy`, a SOCKS5 address, when given), waiting up to
    /// `timeout` for the connections. See [`NickClient::connect_via`] for per-nick isolation.
    pub async fn connect(
        keys: NickKeys,
        network: &str,
        relays: &[String],
        proxy: Option<SocketAddr>,
        timeout: Duration,
    ) -> Result<NickClient, ChannelError> {
        let outbound = match proxy {
            Some(addr) => Outbound::Proxy(addr),
            None => Outbound::Direct,
        };
        NickClient::connect_via(keys, network, relays, &outbound, timeout).await
    }

    /// Connect `keys`' nick to `relays` on a path of its own taken from `outbound`, waiting up to `timeout`
    /// for the connections.
    pub async fn connect_via(
        keys: NickKeys,
        network: &str,
        relays: &[String],
        outbound: &Outbound,
        timeout: Duration,
    ) -> Result<NickClient, ChannelError> {
        // Every relay may be named in our `relay` tags, so each must fit one; the first eight are.
        if relays.is_empty() || !relays.iter().all(|r| crate::valid_relay_url(r)) {
            return Err(ChannelError::Invalid(
                "at least one relay, each a ws:// or wss:// URL of at most 256 bytes",
            ));
        }
        let path = outbound.path().await.map_err(io)?;
        // The nick's own connection answers AUTH with the nick key, for relays that deliver a gift wrap only
        // to its recipient. That tells the relay nothing new: this connection's subscription names the key.
        let client = relay_client(&path, Some(keys.nostr()));
        // Take the notification stream before subscribing, so no event is missed.
        let notifications = client.notifications();
        for relay in relays {
            client.add_relay(relay.as_str()).await.map_err(io)?;
        }
        client.connect().and_wait(timeout).await;
        Ok(NickClient {
            keys,
            network: network.to_string(),
            relays: relays
                .iter()
                .take(crate::private::MAX_REPLY_RELAYS)
                .cloned()
                .collect(),
            client,
            outbound: outbound.clone(),
            _path: path,
            sender: tokio::sync::OnceCell::new(),
            notifications: std::sync::Mutex::new(notifications),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            reassembler: Reassembler::new(REASSEMBLY_CAP),
            unlinked: SideTasks::new(MAX_UNLINKED),
            offers: std::sync::Mutex::new(HashMap::new()),
        })
    }

    /// Another nick on the same relays, reaching them the way this one does but on a path of its own:
    /// what a maker sends `!hp2` from. With [`Outbound::IsolatingProxy`] or `Outbound::Tor` the two share
    /// no circuit; a nick connected directly has a direct sibling.
    pub async fn sibling(
        &self,
        keys: NickKeys,
        timeout: Duration,
    ) -> Result<NickClient, ChannelError> {
        self.sibling_later(keys, timeout).await
    }

    /// [`NickClient::sibling`] as a future that borrows nothing, to run on the side.
    pub(crate) fn sibling_later(
        &self,
        keys: NickKeys,
        timeout: Duration,
    ) -> impl Future<Output = Result<NickClient, ChannelError>> + Send + 'static {
        let (network, relays, outbound) = (
            self.network.clone(),
            self.relays.clone(),
            self.outbound.clone(),
        );
        async move { NickClient::connect_via(keys, &network, &relays, &outbound, timeout).await }
    }

    /// Remember an offer event published for `pit`, live until `expires` (Unix seconds).
    pub(crate) fn remember_offer(&self, pit: Pit, id: EventId, expires: u64) {
        let now = unix_now();
        if let Ok(mut offers) = self.offers.lock() {
            let live = offers.entry(pit).or_default();
            live.retain(|(_, until)| *until > now);
            live.push((id, expires));
        }
    }

    /// The offer events published for `pit` that may still be live.
    pub(crate) fn live_offers(&self, pit: Pit) -> Vec<EventId> {
        let now = unix_now();
        self.offers
            .lock()
            .map(|offers| {
                offers
                    .get(&pit)
                    .into_iter()
                    .flatten()
                    .filter(|(_, until)| *until > now)
                    .map(|(id, _)| *id)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Forget the offer events `ids` of `pit`, once deletions naming them have been published.
    pub(crate) fn forget_offers(&self, pit: Pit, ids: &[EventId]) {
        if let Ok(mut offers) = self.offers.lock()
            && let Some(live) = offers.get_mut(&pit)
        {
            live.retain(|(id, _)| !ids.contains(id));
            if live.is_empty() {
                offers.remove(&pit);
            }
        }
    }

    /// The tasks publishing unlinked lines.
    pub(crate) fn unlinked(&self) -> &SideTasks {
        &self.unlinked
    }

    /// The nick's keys.
    pub fn keys(&self) -> &NickKeys {
        &self.keys
    }

    /// The channel's network name (the `network` tag of its events).
    pub fn network(&self) -> &str {
        &self.network
    }

    /// The relays this nick reads on (advertised in its events and rumors).
    pub fn relays(&self) -> &[String] {
        &self.relays
    }

    /// Subscribe to this nick's private messages since `since`, and optionally to offers and public messages.
    pub async fn subscribe(
        &self,
        since: u64,
        offers: bool,
        public: bool,
    ) -> Result<(), ChannelError> {
        let since = Timestamp::from_secs(since);
        let tag = network_hashtag(&self.network);
        let mut filters = vec![
            Filter::new()
                .kind(Kind::GiftWrap)
                .pubkey(self.keys.nostr().public_key())
                .since(since),
        ];
        if offers {
            filters.push(
                Filter::new()
                    .kind(Kind::Custom(KIND_OFFER))
                    .hashtag(tag.clone())
                    .since(since)
                    .limit(OFFER_LIMIT),
            );
        }
        if public {
            filters.push(
                // Live only: `limit` 0 keeps a relay that stores public messages from replaying old ones
                // (`since` is inclusive, so it alone lets through one from the same second).
                Filter::new()
                    .kind(Kind::Custom(KIND_PUBLIC))
                    .hashtag(tag)
                    .since(since)
                    .limit(0),
            );
        }
        self.client.subscribe(filters).await.map_err(io)?;
        Ok(())
    }

    /// Publish an event to our relays; at least one must accept it.
    pub async fn publish(&self, event: &Event) -> Result<(), ChannelError> {
        self.publish_everywhere(event).await.map(|_| ())
    }

    /// [`publish`](Self::publish), telling whether every one of our relays accepted it (`false`: some did not).
    pub(crate) async fn publish_everywhere(&self, event: &Event) -> Result<bool, ChannelError> {
        let out = self.client.send_event(event).await.map_err(io)?;
        if out.success.is_empty() {
            return Err(ChannelError::Crypto("no relay accepted the event".into()));
        }
        let ours = self.client.relays().await.len();
        Ok(out.failed.is_empty() && out.success.len() >= ours)
    }

    /// Send a JMP-0001 private-message line to `to` (its Nostr key) on up to [`MAX_SEND_RELAYS`] of its
    /// advertised relays. Every part must be accepted by at least one of them. The recipient's relays are
    /// connected for the send and detached afterwards: a peer's choice of relay must not become part of
    /// this nick's pool, where it would receive every future broadcast of ours. Relays that are not
    /// `ws://`/`wss://` to a public host, and relays that fail to connect, are skipped; the send fails
    /// only if no target remains.
    pub async fn send_line(
        &self,
        to: &nostr::key::PublicKey,
        to_relays: &[String],
        line: &str,
    ) -> Result<(), ChannelError> {
        let targets: Vec<&str> = to_relays
            .iter()
            .filter(|relay| is_allowed_peer_relay(relay))
            .take(MAX_SEND_RELAYS)
            .map(String::as_str)
            .collect();
        if targets.is_empty() {
            return Err(ChannelError::Invalid(
                "recipient advertises no usable relay",
            ));
        }
        let sender = self.sender().await?;
        let mut connected: Vec<&str> = Vec::with_capacity(targets.len());
        for relay in &targets {
            match sender.add_relay(*relay).and_connect().await {
                Ok(_) => connected.push(relay),
                Err(_) => continue,
            }
        }
        if connected.is_empty() {
            return Err(ChannelError::Crypto(
                "no recipient relay accepted a connection".into(),
            ));
        }
        let result = async {
            for wrap in wrap_line(&self.keys, to, line, &self.relays, unix_now())? {
                let out = sender
                    .send_event(&wrap)
                    .to(connected.iter().copied())
                    .await
                    .map_err(io)?;
                if out.success.is_empty() {
                    return Err(ChannelError::Crypto(
                        "no recipient relay accepted the message".into(),
                    ));
                }
            }
            Ok(())
        }
        .await;
        // Detach the recipient's relays from the gift-wrap path again, unless one of them is also our
        // own relay: our later sends must not flow to a relay the recipient chose.
        for relay in connected {
            if !self.relays.iter().any(|own| own == relay) {
                let _ = sender.remove_relay(relay).await;
            }
        }
        result
    }

    /// Wait up to `wait` for the next event that passes every check. `None` on timeout or shutdown.
    pub async fn next(&mut self, wait: Duration) -> Option<Incoming> {
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.checked_duration_since(Instant::now())?;
            let notification =
                tokio::time::timeout(left, self.notifications.get_mut().ok()?.next())
                    .await
                    .ok()??;
            let event = match notification {
                ClientNotification::Event { event, .. } => event,
                ClientNotification::Shutdown => return None,
                ClientNotification::Message { .. } => continue,
            };
            if self.seen.len() >= SEEN_CAP {
                if let Some(oldest) = self.seen_order.pop_front() {
                    self.seen.remove(&oldest);
                }
            }
            if !self.seen.insert(event.id) {
                continue;
            }
            self.seen_order.push_back(event.id);
            if let Some(incoming) = self.check(&event) {
                return Some(incoming);
            }
        }
    }

    fn check(&mut self, event: &Event) -> Option<Incoming> {
        let now = unix_now();
        // Drop events from the future: they would otherwise linger in the dedup set and in readers'
        // books forever.
        if event.created_at.as_secs() > now.saturating_add(MAX_FUTURE_SKEW) {
            return None;
        }
        if event.kind == Kind::GiftWrap {
            let received = unwrap(&self.keys, event).ok()?;
            let delivered = self.reassembler.push(received, now)?;
            let msg = open_line(&self.keys, &delivered.sender, &delivered.line).ok()?;
            return Some(Incoming::Private(msg, delivered.relays));
        }
        if event.kind == Kind::Custom(KIND_OFFER) {
            let (author, offers) = read_offer_event(event, &self.network, now).ok()?;
            return (author.nick != self.keys.nick()).then_some(Incoming::Offers(author, offers));
        }
        if event.kind == Kind::Custom(KIND_PUBLIC) {
            let (author, commands) = read_public_event(event, &self.network).ok()?;
            return (author.nick != self.keys.nick()).then_some(Incoming::Public(author, commands));
        }
        None
    }

    /// The connection gift wraps go out on: opened at the first, on a path of its own taken from the
    /// nick's way out, so with [`Outbound::IsolatingProxy`] or `Outbound::Tor` it shares no circuit with the
    /// nick's subscriptions.
    async fn sender(&self) -> Result<&Client, ChannelError> {
        let (client, _) = self
            .sender
            .get_or_try_init(|| async {
                let path = self.outbound.path().await.map_err(io)?;
                Ok::<_, ChannelError>((relay_client(&path, None), path))
            })
            .await?;
        Ok(client)
    }

    /// Disconnect from every relay.
    pub async fn shutdown(&self) {
        self.client.shutdown().await;
        if let Some((sender, _)) = self.sender.get() {
            sender.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use nostr_sdk::prelude::{LocalRelay, LocalRelayBuilderNip42, MockRelay};
    use vortex_ng_core::bitcoin::secp256k1::Secp256k1;
    use vortex_ng_core::line::sign_line;
    use vortex_ng_core::offer::Pit;
    use vortex_ng_core::protocol::NOSTR_HOSTID;

    use super::*;
    use crate::event::{offer_event, public_event};

    const WAIT: Duration = Duration::from_secs(10);

    async fn pair(relay: &str) -> (NickClient, NickClient) {
        let relays = vec![relay.to_string()];
        let maker = NickClient::connect(NickKeys::generate(), "regtest", &relays, None, WAIT)
            .await
            .unwrap();
        let taker = NickClient::connect(NickKeys::generate(), "regtest", &relays, None, WAIT)
            .await
            .unwrap();
        let since = unix_now() - 60;
        maker.subscribe(since, false, true).await.unwrap();
        taker.subscribe(since, true, false).await.unwrap();
        (maker, taker)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_withdrawal_forgets_only_the_offers_it_named() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await.to_string();
        let (maker, _) = pair(&url).await;
        let (a, b) = (
            EventId::from_byte_array([1; 32]),
            EventId::from_byte_array([2; 32]),
        );
        let until = unix_now() + 600;
        maker.remember_offer(Pit::Sw0, a, until);
        let named = maker.live_offers(Pit::Sw0);
        // An offer announced while the withdrawal of `named` was being published.
        maker.remember_offer(Pit::Sw0, b, until);
        maker.forget_offers(Pit::Sw0, &named);
        assert_eq!(maker.live_offers(Pit::Sw0), vec![b]);
        maker.forget_offers(Pit::Sw0, &[b]);
        assert!(maker.live_offers(Pit::Sw0).is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn offers_private_lines_and_public_messages_flow_through_a_relay() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await.to_string();
        let (mut maker, mut taker) = pair(&url).await;
        let relays = [url.as_str()];

        // A maker's offer reaches the taker.
        let offer = Offer::parse("sw0reloffer", "0 50000 10000000 0 0.00025").unwrap();
        let event = offer_event(
            maker.keys(),
            "regtest",
            Pit::Sw0,
            std::slice::from_ref(&offer),
            &[],
            &relays,
            unix_now(),
            600,
        )
        .unwrap();
        maker.publish(&event).await.unwrap();
        let Some(Incoming::Offers(author, offers)) = taker.next(WAIT).await else {
            panic!("no offer")
        };
        assert_eq!(
            (author.nick.as_str(), offers),
            (maker.keys().nick(), vec![offer])
        );

        // The taker's !orderbook reaches the maker.
        let orderbook =
            public_event(taker.keys(), "regtest", "!orderbook", &relays, unix_now()).unwrap();
        taker.publish(&orderbook).await.unwrap();
        let Some(Incoming::Public(author, commands)) = maker.next(WAIT).await else {
            panic!("no orderbook")
        };
        assert_eq!(
            (author.nick.as_str(), commands),
            (taker.keys().nick(), vec![Command::Orderbook])
        );

        // A gift-wrapped !fill reaches the maker as a verified line, on the relays the maker advertised.
        let secp = Secp256k1::new();
        let line = sign_line(
            &secp,
            taker.keys().secret(),
            maker.keys().nick(),
            "fill",
            "0 1000000 ab P00",
            NOSTR_HOSTID,
        )
        .unwrap();
        taker
            .send_line(
                &maker.keys().nostr().public_key(),
                &author_relays(&url),
                &line,
            )
            .await
            .unwrap();
        let Some(Incoming::Private(msg, _)) = maker.next(WAIT).await else {
            panic!("no private message")
        };
        assert_eq!(
            (msg.from.as_str(), msg.command.as_str()),
            (taker.keys().nick(), "fill")
        );

        // A 40 KB line is split, delivered and reassembled.
        let body = "A".repeat(40_000);
        let line = sign_line(
            &secp,
            maker.keys().secret(),
            taker.keys().nick(),
            "tx",
            &body,
            NOSTR_HOSTID,
        )
        .unwrap();
        maker
            .send_line(
                &taker.keys().nostr().public_key(),
                &author_relays(&url),
                &line,
            )
            .await
            .unwrap();
        let Some(Incoming::Private(msg, _)) = taker.next(WAIT).await else {
            panic!("no split message")
        };
        assert_eq!((msg.command.as_str(), msg.body.len()), ("tx", 40_000));

        maker.shutdown().await;
        taker.shutdown().await;
    }

    fn author_relays(url: &str) -> Vec<String> {
        vec![url.to_string()]
    }

    /// A local relay that wants NIP-42 AUTH `nip42` (before it serves reads, or before it takes events).
    async fn relay_with_auth(nip42: LocalRelayBuilderNip42) -> (LocalRelay, String) {
        let relay = LocalRelay::builder().nip42(nip42).build();
        relay.run().await.unwrap();
        let url = relay.url().await.to_string();
        (relay, url)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_nick_authenticates_where_it_reads_its_mail_and_never_where_it_sends() {
        let secp = Secp256k1::new();
        let line = |from: &NickClient, to: &NickClient| {
            sign_line(
                &secp,
                from.keys().secret(),
                to.keys().nick(),
                "fill",
                "0 1000000 ab P00",
                NOSTR_HOSTID,
            )
            .unwrap()
        };

        // A relay that serves gift wraps only after AUTH: the recipient's own connection authenticates
        // with its nick key, and the line arrives.
        let (_relay, url) = relay_with_auth(LocalRelayBuilderNip42::read()).await;
        let (mut maker, taker) = pair(&url).await;
        taker
            .send_line(
                &maker.keys().nostr().public_key(),
                &author_relays(&url),
                &line(&taker, &maker),
            )
            .await
            .unwrap();
        let Some(Incoming::Private(msg, _)) = maker.next(WAIT).await else {
            panic!("no private message from behind AUTH")
        };
        assert_eq!(msg.from, taker.keys().nick());

        // A relay that takes events only after AUTH (a conforming relay takes them without): a nick's own
        // connection publishes there, authenticating with the nick key, which signs what it publishes anyway.
        let (_strict, strict_url) = relay_with_auth(LocalRelayBuilderNip42::write()).await;
        let author = NickClient::connect(
            NickKeys::generate(),
            "regtest",
            &author_relays(&strict_url),
            None,
            WAIT,
        )
        .await
        .unwrap();
        let orderbook = public_event(
            author.keys(),
            "regtest",
            "!orderbook",
            &[strict_url.as_str()],
            unix_now(),
        )
        .unwrap();
        author.publish(&orderbook).await.unwrap();
        author.shutdown().await;
        // The connection gift wraps go out on never authenticates, so the wrap is not taken there.
        assert!(
            taker
                .send_line(
                    &maker.keys().nostr().public_key(),
                    &author_relays(&strict_url),
                    &line(&taker, &maker),
                )
                .await
                .is_err()
        );
        maker.shutdown().await;
        taker.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn someone_elses_mail_and_other_networks_are_ignored() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await.to_string();
        let (mut maker, taker) = pair(&url).await;
        let eve = NickClient::connect(
            NickKeys::generate(),
            "mainnet",
            std::slice::from_ref(&url),
            None,
            WAIT,
        )
        .await
        .unwrap();
        // A mainnet orderbook request is not seen by a regtest maker.
        let other_net = public_event(
            eve.keys(),
            "mainnet",
            "!orderbook",
            &[url.as_str()],
            unix_now(),
        )
        .unwrap();
        eve.publish(&other_net).await.unwrap();
        // A line addressed to someone else (but wrapped for the maker) is refused at the line check.
        let secp = Secp256k1::new();
        let wrong = sign_line(
            &secp,
            taker.keys().secret(),
            eve.keys().nick(),
            "fill",
            "0 1",
            NOSTR_HOSTID,
        )
        .unwrap();
        taker
            .send_line(
                &maker.keys().nostr().public_key(),
                std::slice::from_ref(&url),
                &wrong,
            )
            .await
            .unwrap();
        assert_eq!(maker.next(Duration::from_secs(3)).await, None);
    }
}
