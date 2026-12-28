//! Relay I/O for one nick (`docs/jmp/jmp-draft-nostr-message-channel.md`).
//!
//! One [`NickClient`] per nick, so a relay connection serves exactly one nick; through a proxy or Tor each has
//! circuits of its own. It subscribes to the nick's gift wraps and, as asked, to offers and
//! public messages (filtering on single-letter tags only, as relays index no others), publishes, and sends
//! private lines to the recipient's advertised relays. Gift wraps go out on connections of their own, over a
//! way out of their own, never the one the nick subscribes on: a relay links everything sent over one
//! connection, and would otherwise tie each wrap to its sender (the draft's network privacy). Only the
//! connection the nick subscribes on answers NIP-42 AUTH, with the nick key; those gift wraps go out on never do.
//! [`NickClient::next`] yields only events that passed every check of the draft, deduplicated by event id.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::{Stream, StreamExt};
use nostr::prelude::{Event, EventId, Filter, Kind, Timestamp};
use nostr::types::RelayUrl;
use nostr_sdk::prelude::{Client, ClientNotification, SignerAuthenticator};
use vortex_ng_channel::{MAX_UNLINKED, SideTasks};
use vortex_ng_core::command::Command;
use vortex_ng_core::line::PrivMsg;
use vortex_ng_core::offer::{Offer, Pit};

use crate::event::{
    Author, MAX_CLOCK_SKEW, MAX_OFFER_TTL, network_hashtag, public_event, read_offer_event,
    read_public_event,
};
use crate::keys::NickKeys;
use crate::lines::{AskedBy, Lines, Parcel};
use crate::outbox::is_onion_relay;
use crate::private::{Reassembler, open_line, unwrap, wrap_line};
use crate::seen::Seen;
use crate::socks::{NickConnector, Outbound};
use crate::transport::NickTransport;
use crate::{ChannelError, KIND_OFFER, KIND_PUBLIC, is_local_relay, random_below};

/// Most relays a private message is sent to.
pub const MAX_SEND_RELAYS: usize = 4;
/// Most of those that are not our own, for one that anybody can ask for: each takes a place that somebody else's may
/// need.
const MAX_FREE_STRANGERS: usize = 2;
/// How long a nick that shuts down waits for its lines to be taken.
const LAST_LINES: Duration = Duration::from_secs(10);
/// Incomplete split messages kept, in total.
const REASSEMBLY_CAP: usize = 256;
/// Stored offers asked of a relay, the latest: more than a market has makers, and few enough that a relay full of
/// made-up ones cannot bury the private messages that arrive with them. A maker left out still answers `!orderbook`.
const STORED_OFFERS: usize = 500;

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
    /// How this nick, and any that publishes for it, reaches the relays.
    outbound: Outbound,
    /// The private lines on their way, on connections of their own.
    lines: Lines,
    // Only `next(&mut self)` touches the stream; the Mutex (reached via `get_mut`, never locked) makes the
    // client `Sync`, so futures holding `&NickClient` can be spawned.
    notifications: std::sync::Mutex<Pin<Box<dyn Stream<Item = ClientNotification> + Send>>>,
    seen: Seen,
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

/// A relay client whose connections all go out by `way`. It holds no signer (every event is signed before it is
/// sent), and it answers a NIP-42 AUTH challenge only when given `auth`, the key to answer with. Without one it
/// never authenticates, as a connection gift wraps go out on must not: AUTH there would name the sender.
pub fn relay_client(way: impl Into<Arc<NickConnector>>, auth: Option<&nostr::key::Keys>) -> Client {
    let mut builder = Client::builder().websocket_transport(NickTransport::new(way.into()));
    if let Some(keys) = auth {
        builder = builder.authenticator(SignerAuthenticator::new(keys.clone()));
    }
    builder.build()
}

impl NickClient {
    /// Connect `keys`' nick to `relays` (through `proxy`, when given: a SOCKS5 proxy that isolates streams by
    /// username, as Tor's does), waiting up to `timeout` for the connections.
    pub async fn connect(
        keys: NickKeys,
        network: &str,
        relays: &[String],
        proxy: Option<SocketAddr>,
        timeout: Duration,
    ) -> Result<NickClient, ChannelError> {
        let outbound = match proxy {
            Some(addr) => Outbound::IsolatingProxy(addr),
            None => Outbound::Direct,
        };
        NickClient::connect_via(keys, network, relays, &outbound, timeout).await
    }

    /// Connect `keys`' nick to `relays` over ways out of its own taken from `outbound`, waiting up to `timeout`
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
        // The nick's own connection answers AUTH with the nick key, for relays that deliver a gift wrap only
        // to its recipient. That tells the relay nothing new: this connection's subscription names the key.
        let client = relay_client(outbound.connector(), Some(keys.nostr()));
        // Take the notification stream before subscribing, so no event is missed.
        let notifications = client.notifications();
        for relay in relays {
            client.add_relay(relay.as_str()).await.map_err(io)?;
        }
        client.connect().and_wait(timeout).await;
        let relays: Vec<String> = relays
            .iter()
            .take(crate::private::MAX_REPLY_RELAYS)
            .cloned()
            .collect();
        let lines = Lines::new(outbound, own_relays(&relays), network == "regtest");
        Ok(NickClient {
            keys,
            network: network.to_string(),
            relays,
            client,
            outbound: outbound.clone(),
            lines,
            notifications: std::sync::Mutex::new(notifications),
            seen: Seen::default(),
            reassembler: Reassembler::new(REASSEMBLY_CAP),
            unlinked: SideTasks::new(MAX_UNLINKED),
            offers: std::sync::Mutex::new(HashMap::new()),
        })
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

    /// Subscribe to this nick's private messages since `since`, and optionally to offers and public messages. A sender's
    /// clock may be slow, by up to [`MAX_CLOCK_SKEW`].
    pub async fn subscribe(
        &self,
        since: u64,
        offers: bool,
        public: bool,
    ) -> Result<(), ChannelError> {
        let since = Timestamp::from_secs(since.saturating_sub(MAX_CLOCK_SKEW));
        let tag = network_hashtag(&self.network);
        let mut filters = vec![
            Filter::new()
                .kind(Kind::GiftWrap)
                .pubkey(self.keys.nostr().public_key())
                .since(since),
        ];
        if offers {
            filters.push(
                // An offer older than the longest one may live has expired.
                Filter::new()
                    .kind(Kind::Custom(KIND_OFFER))
                    .hashtag(tag.clone())
                    .since(Timestamp::from_secs(
                        unix_now().saturating_sub(MAX_OFFER_TTL),
                    ))
                    .limit(STORED_OFFERS),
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
    /// advertised relays, and wait until every part of it has been accepted by at least one of them, or at least sent
    /// to one that does not say. A relay that cannot be used, or does not answer, does not keep the line from the others.
    pub async fn send_line(
        &self,
        to: &nostr::key::PublicKey,
        to_relays: &[String],
        line: &str,
    ) -> Result<(), ChannelError> {
        let parcel = self.parcel(to, to_relays, line, AskedBy::Round)?;
        self.lines.deliver(&parcel).await
    }

    /// Send a line as [`NickClient::send_line`] does, but on the side: `Ok` says that it is on its way, for as long as
    /// `patience`. One that anybody can ask for goes to two relays at most that are not our own, as many as the draft
    /// wants it to.
    pub(crate) fn send_on_the_side(
        &self,
        to: &nostr::key::PublicKey,
        to_relays: &[String],
        line: &str,
        asked_by: AskedBy,
        patience: Duration,
    ) -> Result<(), ChannelError> {
        let parcel = self.parcel(to, to_relays, line, asked_by)?;
        self.lines.send(&parcel, asked_by, patience)
    }

    /// Publish `line`, a public one, so that it does not lead to us: on each of our relays from a nick made for that,
    /// which names only this relay, and reaches it the way we do but over a connector of its own. Together our relays
    /// tell who we are, and so would one nick that publishes on all of them. This is a future that borrows nothing, to
    /// run on the side.
    pub(crate) fn publish_apart(
        &self,
        line: &str,
        timeout: Duration,
    ) -> impl Future<Output = ()> + Send + 'static {
        let publishing = self.relays.iter().map(|relay| {
            let (network, outbound) = (self.network.clone(), self.outbound.clone());
            let (relay, line) = ([relay.clone()], line.to_string());
            async move {
                let keys = NickKeys::generate();
                let named = [relay[0].as_str()];
                let event = public_event(&keys, &network, &line, &named, unix_now())?;
                let nick = NickClient::connect_via(keys, &network, &relay, &outbound, timeout);
                let nick = nick.await?;
                let published = nick.publish(&event).await;
                nick.shutdown().await;
                published
            }
        });
        let publishing = futures::future::join_all(publishing);
        async move {
            // One relay that takes it is as good as another.
            let _ = publishing.await;
        }
    }

    /// `line` in gift wraps for `to`, and those of its advertised relays that they go to.
    fn parcel(
        &self,
        to: &nostr::key::PublicKey,
        to_relays: &[String],
        line: &str,
        asked_by: AskedBy,
    ) -> Result<Parcel, ChannelError> {
        let relays = self.targets(to_relays, asked_by);
        if relays.is_empty() {
            return Err(ChannelError::Invalid(
                "recipient advertises no relay we can send to",
            ));
        }
        let wraps = wrap_line(&self.keys, to, line, &self.relays, unix_now())?;
        Ok(Parcel { relays, wraps })
    }

    /// The relays of `advertised` that we send a line to which `asked_by` can ask for, at most [`MAX_SEND_RELAYS`]
    /// different ones. Those we use too come first: a connection to one of them never gives way to a stranger's relay.
    /// None is on our own machine or network ([`is_local_relay`]), unless we use it too, or the coins are regtest's,
    /// whose relays are local. Nor is one an onion when we go without Tor, which reaches none.
    fn targets(&self, advertised: &[String], asked_by: AskedBy) -> Vec<RelayUrl> {
        let own = own_relays(&self.relays);
        let (mut targets, mut strangers) = (Vec::new(), Vec::new());
        for url in advertised {
            let Ok(relay) = RelayUrl::parse(url) else {
                continue;
            };
            let ours = own.contains(&relay);
            let local = self.network != "regtest" && is_local_relay(url);
            let unreachable = self.outbound.is_direct() && is_onion_relay(&relay);
            let kind = if ours { &mut targets } else { &mut strangers };
            if (ours || !local && !unreachable) && !kind.contains(&relay) {
                kind.push(relay);
            }
        }
        if asked_by == AskedBy::Anyone {
            // Drawn: if it were always the first ones, nothing would get through while those are down. The last one that
            // is no onion stays, because onions wait for each other ([`Outbox::sparing`]).
            while strangers.len() > MAX_FREE_STRANGERS {
                let at = random_below(strangers.len());
                let mut others = strangers.iter().enumerate().filter(|(n, _)| *n != at);
                if is_onion_relay(&strangers[at]) || others.any(|(_, relay)| !is_onion_relay(relay))
                {
                    strangers.swap_remove(at);
                }
            }
        }
        targets.append(&mut strangers);
        targets.truncate(MAX_SEND_RELAYS);
        targets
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
            if !self.seen.insert(event.id) {
                continue;
            }
            if let Some(incoming) = self.check(&event) {
                return Some(incoming);
            }
        }
    }

    fn check(&mut self, event: &Event) -> Option<Incoming> {
        let now = unix_now();
        // Gift wraps and public messages are read live and dated when sent, so an old one is a repeat: once a relay
        // could make us forget it, its age still gives it away. (Offers live longer: `read_offer_event`.)
        if event.kind != Kind::Custom(KIND_OFFER)
            && now.abs_diff(event.created_at.as_secs()) > MAX_CLOCK_SKEW
        {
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

    /// Disconnect from every relay, once the lines on their way have been taken or had the time to be.
    pub async fn shutdown(&self) {
        self.lines.finish(LAST_LINES).await;
        self.client.shutdown().await;
    }
}

/// `relays`, a nick's own, as they are compared with those others name.
fn own_relays(relays: &[String]) -> Vec<RelayUrl> {
    relays
        .iter()
        .filter_map(|url| RelayUrl::parse(url).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use nostr_sdk::prelude::{
        LocalRelay, LocalRelayBuilder, LocalRelayBuilderNip42, QueryPolicy, QueryPolicyResult,
    };
    use vortex_ng_core::bitcoin::secp256k1::Secp256k1;
    use vortex_ng_core::line::sign_line;
    use vortex_ng_core::offer::Pit;
    use vortex_ng_core::protocol::NOSTR_HOSTID;

    use super::*;
    use crate::event::{offer_event, public_event};
    use crate::testing::{AuthSocks, local_relay, mock_relay};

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

    /// What a relay is asked for, as it reads the subscriptions.
    #[derive(Clone, Debug, Default)]
    struct Asked(Arc<Mutex<Vec<Filter>>>);

    impl QueryPolicy for Asked {
        fn admit_query<'a>(
            &'a self,
            query: &'a mut Filter,
            _: &'a SocketAddr,
        ) -> Pin<Box<dyn Future<Output = QueryPolicyResult> + Send + 'a>> {
            self.0.lock().unwrap().push(query.clone());
            Box::pin(async { QueryPolicyResult::Accept })
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_is_asked_for_no_more_offers_than_can_be_live() {
        let asked = Asked::default();
        let relay = local_relay(|| LocalRelayBuilder::default().query_policy(asked.clone())).await;
        let url = relay.url().await.to_string();
        let before = unix_now();
        let taker = NickClient::connect(NickKeys::generate(), "regtest", &[url], None, WAIT)
            .await
            .unwrap();
        // A day of private lines may be read again; offers that old have all expired.
        let since = before - 86_400;
        taker.subscribe(since, true, true).await.unwrap();
        let of_kind = |kind: Kind| {
            let asked = asked.0.lock().unwrap();
            let with = |f: &&Filter| f.kinds.as_ref().is_some_and(|k| k.contains(&kind));
            asked.iter().find(with).cloned()
        };
        let mut offers = None;
        for _ in 0..100 {
            offers = of_kind(Kind::Custom(KIND_OFFER));
            if offers.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let offers = offers.expect("no subscription to offers");
        let from = offers.since.expect("offers of any age").as_secs();
        assert!((before - MAX_OFFER_TTL..=unix_now() - MAX_OFFER_TTL).contains(&from));
        assert_eq!(offers.limit, Some(STORED_OFFERS));
        let public = of_kind(Kind::Custom(KIND_PUBLIC)).unwrap();
        assert_eq!(public.limit, Some(0));
        let private = of_kind(Kind::GiftWrap).unwrap();
        // What a sender whose clock is slow has dated earlier is asked for too.
        let from = Some(Timestamp::from_secs(since - MAX_CLOCK_SKEW));
        assert_eq!((private.since, public.since), (from, from));
        taker.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_withdrawal_forgets_only_the_offers_it_named() {
        let relay = mock_relay().await;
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
        let relay = mock_relay().await;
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

    /// A relay that takes connections and never says a word. It lasts as long as the listener.
    async fn silent_relay() -> (tokio::net::TcpListener, String) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        (listener, url)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_that_does_not_answer_holds_up_no_line() {
        let secp = Secp256k1::new();
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let (mut maker, taker) = pair(&url).await;
        let line = sign_line(
            &secp,
            taker.keys().secret(),
            maker.keys().nick(),
            "fill",
            "0 1000000 ab P00",
            NOSTR_HOSTID,
        )
        .unwrap();
        let to = maker.keys().nostr().public_key();
        let (_silent, silent) = silent_relay().await;
        // One the relay client cannot use (but a `relay` tag may hold), one that is silent, and one that works.
        let unusable = "ws://relay.example/://".to_string();
        assert!(crate::valid_relay_url(&unusable));
        let relays = [unusable, silent.clone(), url.clone()];
        let soon = Duration::from_secs(5);
        tokio::time::timeout(soon, taker.send_line(&to, &relays, &line))
            .await
            .expect("held up by the silent relay")
            .unwrap();
        assert!(matches!(
            maker.next(WAIT).await,
            Some(Incoming::Private(..))
        ));

        // A line to someone who reads only on the silent one waits there; a line to anyone else does not.
        let stranger = NickKeys::generate().nostr().public_key();
        let (only_silent, only_live) = ([silent], [url]);
        tokio::select! {
            biased;
            sent = taker.send_line(&stranger, &only_silent, &line) => {
                panic!("the silent relay answered first: {sent:?}")
            }
            sent = taker.send_line(&to, &only_live, &line) => sent.unwrap(),
        }
        assert!(matches!(
            maker.next(WAIT).await,
            Some(Incoming::Private(..))
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stranger_does_not_choose_a_relay_on_our_own_network() {
        let relay = mock_relay().await;
        let own = relay.url().await.to_string();
        let client = |network: &'static str| {
            let relays = vec![own.clone()];
            async move {
                NickClient::connect(NickKeys::generate(), network, &relays, None, WAIT)
                    .await
                    .unwrap()
            }
        };
        let advertised = [
            "ws://192.168.1.1",
            "ws://localhost:8080/admin",
            own.as_str(),
            "wss://relay.example",
            "wss://relay.example",
            "ws://relay.example/://",
        ]
        .map(String::from);
        let names = |targets: Vec<RelayUrl>| -> Vec<String> {
            targets.iter().map(RelayUrl::to_string).collect()
        };
        // Our own relay may be local: we chose it.
        let signet = client("signet").await;
        assert_eq!(
            names(signet.targets(&advertised, AskedBy::Round)),
            [own.as_str(), "wss://relay.example"]
        );
        // Regtest's are.
        let regtest = client("regtest").await;
        assert_eq!(
            names(regtest.targets(&advertised, AskedBy::Round)),
            [
                own.as_str(),
                "ws://192.168.1.1",
                "ws://localhost:8080/admin",
                "wss://relay.example"
            ]
        );
        // The first that can be used, and no more than we send to. One we use too comes before them, wherever it is
        // named.
        let mut many: Vec<String> = (0..8).map(|n| format!("wss://r{n}.example")).collect();
        assert_eq!(names(signet.targets(&many, AskedBy::Round)), many[..4]);
        many.push(own.clone());
        let mut ours_first = vec![own.clone()];
        ours_first.extend_from_slice(&many[..3]);
        assert_eq!(names(signet.targets(&many, AskedBy::Round)), ours_first);
        // What anybody can ask for goes to two of the others, not always the same ones, and to ours as well.
        let mut drawn = std::collections::HashSet::new();
        for _ in 0..200 {
            let targets = names(signet.targets(&many, AskedBy::Anyone));
            assert!(targets.len() == 3 && targets[0] == own, "{targets:?}");
            assert_ne!(targets[1], targets[2]);
            drawn.extend(targets);
        }
        assert_eq!(drawn.len(), many.len());
        // A line for someone with none of those is refused, not sent.
        let to = NickKeys::generate().nostr().public_key();
        assert!(matches!(
            signet.send_line(&to, &advertised[..2], "x").await,
            Err(ChannelError::Invalid(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_line_goes_to_onions_only_through_tor_and_not_to_them_alone() {
        let relay = mock_relay().await;
        let own = vec![relay.url().await.to_string()];
        let proxy = AuthSocks::start().await.unwrap();
        let client = async |proxy: Option<SocketAddr>| {
            NickClient::connect(NickKeys::generate(), "signet", &own, proxy, WAIT)
                .await
                .unwrap()
        };
        let clear = "wss://relay.example";
        let mut advertised: Vec<String> = (0..6).map(|n| format!("ws://{n:a>56}.onion")).collect();
        let without = client(None).await;
        for asked_by in [AskedBy::Anyone, AskedBy::Round] {
            assert!(without.targets(&advertised, asked_by).is_empty());
        }
        let through_tor = client(Some(proxy.addr())).await;
        let targets = through_tor.targets(&advertised, AskedBy::Anyone);
        assert_eq!(targets.len(), MAX_FREE_STRANGERS);
        advertised.insert(3, clear.to_string());
        let clear = RelayUrl::parse(clear).unwrap();
        for asked_by in [AskedBy::Anyone, AskedBy::Round] {
            assert_eq!(
                without.targets(&advertised, asked_by),
                std::slice::from_ref(&clear)
            );
        }
        for _ in 0..100 {
            let targets = through_tor.targets(&advertised, AskedBy::Anyone);
            assert_eq!(targets.len(), MAX_FREE_STRANGERS);
            assert!(targets.contains(&clear), "{targets:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_anybody_can_ask_for_goes_to_fewer_relays() {
        let relay = mock_relay().await;
        let own = vec![relay.url().await.to_string()];
        let client = NickClient::connect(NickKeys::generate(), "regtest", &own, None, WAIT)
            .await
            .unwrap();
        let to = NickKeys::generate().nostr().public_key();
        for (asked_by, relays) in [(AskedBy::Anyone, 2), (AskedBy::Round, 4)] {
            // One that goes by many names.
            let (silent, url) = silent_relay().await;
            let named: Vec<String> = (0..6).map(|n| format!("{url}/{n}")).collect();
            client
                .send_on_the_side(&to, &named, "x", asked_by, WAIT)
                .unwrap();
            let mut calls = Vec::new();
            for _ in 0..relays {
                let call = tokio::time::timeout(WAIT, silent.accept()).await;
                calls.push(call.expect("too few").unwrap());
            }
            let more = tokio::time::timeout(Duration::from_millis(500), silent.accept()).await;
            assert!(more.is_err(), "too many for {asked_by:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_strangers_relay_is_judged_by_where_its_name_leads_too() {
        let relay = mock_relay().await;
        let own = vec![relay.url().await.to_string()];
        let to = NickKeys::generate().nostr().public_key();
        for (network, reached) in [("regtest", true), ("signet", false)] {
            let client = NickClient::connect(NickKeys::generate(), network, &own, None, WAIT)
                .await
                .unwrap();
            // As if its name had said nothing about where it is.
            let (silent, url) = silent_relay().await;
            let mut parcel = client.parcel(&to, &own, "x", AskedBy::Round).unwrap();
            parcel.relays = vec![RelayUrl::parse(&url).unwrap()];
            let wait = if reached {
                WAIT
            } else {
                Duration::from_millis(500)
            };
            for asked_by in [AskedBy::Anyone, AskedBy::Round] {
                client.lines.send(&parcel, asked_by, WAIT).unwrap();
                let called = tokio::time::timeout(wait, silent.accept()).await.is_ok();
                assert_eq!(called, reached, "{network}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_live_message_from_another_time_is_not_acted_on() {
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let (mut maker, taker) = pair(&url).await;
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
        let to = maker.keys().nostr().public_key();
        let relays = author_relays(&url);
        let now = unix_now();
        // Half a minute inside the limit, and past it, either way.
        for (at, heard) in [
            (now, true),
            (now - MAX_CLOCK_SKEW + 30, true),
            (now + MAX_CLOCK_SKEW - 30, true),
            (now - MAX_CLOCK_SKEW - 30, false),
            (now + MAX_CLOCK_SKEW + 30, false),
        ] {
            let wraps = wrap_line(taker.keys(), &to, &line, &relays, at).unwrap();
            assert_eq!(maker.check(&wraps[0]).is_some(), heard, "a wrap at {at}");
            let public =
                public_event(taker.keys(), "regtest", "!orderbook", &[url.as_str()], at).unwrap();
            assert_eq!(maker.check(&public).is_some(), heard, "a message at {at}");
        }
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
        let relay = mock_relay().await;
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
