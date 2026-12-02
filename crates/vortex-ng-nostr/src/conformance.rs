//! The draft's relay conformance check (`docs/jmp/jmp-draft-nostr-message-channel.md`, "Relay conformance
//! check"): what a relay must do to carry this channel, tried against it from fresh keys, each step on a
//! connection of its own (and, through an isolating proxy, a circuit of its own).
//!
//! Everything published lives at most [`Timing::expiry`] seconds and names the network
//! [`CHECK_NETWORK`], which no client trades on. Offers are deleted again by the check itself.

use std::collections::BTreeSet;
use std::time::Duration;

use futures::StreamExt;
use futures::future::join_all;
use nostr::prelude::{
    Event, EventBuilder, Filter, FinalizeEvent, Keys, Kind, RelayMessage, SingleLetterTag, Tag,
};
use nostr::types::Timestamp;
use nostr_sdk::prelude::{Client, ClientNotification, RelayStatus};
use vortex_ng_core::offer::{Offer, Pit};

use crate::client::{relay_client, unix_now};
use crate::event::{MAX_OFFER_TTL, network_hashtag, offer_deletion, offer_event, public_event};
use crate::keys::NickKeys;
use crate::private::{MAX_EVENT_CONTENT, MAX_EVENT_MESSAGE, largest_wrap};
use crate::socks::{NickPath, Outbound};
use crate::{KIND_OFFER, KIND_PUBLIC, nip11};

/// The network the check's events name: no client trades on it, so no taker or maker reads them as real.
pub const CHECK_NETWORK: &str = "relay-check";
/// Events published in one burst (the draft: at least 60 in 10 seconds from one connection).
pub const BURST: usize = 60;
/// How long the burst may take.
pub const BURST_WINDOW: Duration = Duration::from_secs(10);
/// Connections opened at once from one address.
pub const CONNECTIONS: usize = 8;

/// How long the check lets things take.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Seconds until the check's events expire (the draft: 120).
    pub expiry: u64,
    /// How long one connection, publication or read may take.
    pub wait: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            expiry: 120,
            wait: Duration::from_secs(20),
        }
    }
}

/// What one check found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The relay does what the draft asks.
    Pass,
    /// It does not: the channel cannot rely on it for this.
    Fail(String),
    /// Something to know that the draft allows either way.
    Note(String),
}

/// One check and its outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// What was checked.
    pub check: &'static str,
    /// What came of it.
    pub outcome: Outcome,
}

fn pass(check: &'static str) -> Finding {
    Finding {
        check,
        outcome: Outcome::Pass,
    }
}

fn fail(check: &'static str, why: impl Into<String>) -> Finding {
    Finding {
        check,
        outcome: Outcome::Fail(why.into()),
    }
}

fn note(check: &'static str, what: impl Into<String>) -> Finding {
    Finding {
        check,
        outcome: Outcome::Note(what.into()),
    }
}

/// Why an event was not taken: the relay said no, or no answer came that could say.
#[derive(Clone, Debug, PartialEq, Eq)]
enum NotTaken {
    /// The relay refused it, with its reason.
    Refused(String),
    /// No connection, or no answer in time.
    Lost(String),
}

impl std::fmt::Display for NotTaken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotTaken::Refused(why) | NotTaken::Lost(why) => f.write_str(why),
        }
    }
}

impl From<NotTaken> for String {
    fn from(not_taken: NotTaken) -> String {
        not_taken.to_string()
    }
}

/// Why a read gave no answer: the relay refused the reader, or the read never completed.
#[derive(Clone, Debug, PartialEq, Eq)]
enum NotRead {
    /// The relay closed the subscription with `restricted:` or `auth-required:`: its own refusal.
    Refused(String),
    /// No connection, no `EOSE` in time, or any other close.
    Failed(String),
}

impl std::fmt::Display for NotRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotRead::Refused(why) | NotRead::Failed(why) => write!(f, "{why}"),
        }
    }
}

impl From<String> for NotRead {
    fn from(why: String) -> NotRead {
        NotRead::Failed(why)
    }
}

impl From<NotRead> for String {
    fn from(not_read: NotRead) -> String {
        not_read.to_string()
    }
}

/// The `CLOSED` prefixes that refuse the reader rather than report a failure (NIP-01).
const READ_REFUSALS: [&str; 2] = ["restricted:", "auth-required:"];

/// What a relay's `CLOSED` with `message` says about the read: a refusal only by its machine-readable prefix.
fn closed(message: &str) -> NotRead {
    let why = format!("closed: {message}");
    if READ_REFUSALS.iter().any(|p| message.starts_with(p)) {
        NotRead::Refused(why)
    } else {
        NotRead::Failed(why)
    }
}

/// A read that came back without an offer only after the offer expired: inconclusive.
const EXPIRED_UNREAD: &str = "could not tell: the offer expired before it was read";

/// The machine-readable prefixes of a relay's `OK false` message (NIP-01).
const REFUSALS: [&str; 8] = [
    "duplicate:",
    "pow:",
    "blocked:",
    "rate-limited:",
    "invalid:",
    "restricted:",
    "auth-required:",
    "error:",
];

/// A connection to the relay on a path of its own, answering AUTH with `auth` when given.
struct Connection {
    client: Client,
    _path: NickPath,
    /// Whether it answers AUTH.
    authenticates: bool,
}

impl Connection {
    async fn open(
        url: &str,
        path: NickPath,
        auth: Option<&nostr::key::Keys>,
        wait: Duration,
    ) -> Result<Connection, String> {
        let client = relay_client(&path, auth);
        client
            .add_relay(url)
            .await
            .map_err(|e| format!("relay URL: {e}"))?;
        client.connect().and_wait(wait).await;
        let connected = match client.relay(url).await {
            Ok(Some(relay)) => relay.status() == RelayStatus::Connected,
            _ => false,
        };
        if !connected {
            client.shutdown().await;
            return Err("no connection".to_string());
        }
        Ok(Connection {
            client,
            _path: path,
            authenticates: auth.is_some(),
        })
    }

    /// Publish `event`: `Err` with the relay's reason when it refused it, or with what went wrong when no
    /// answer came.
    async fn publish(&self, event: &Event, wait: Duration) -> Result<(), NotTaken> {
        let sent = tokio::time::timeout(wait, self.client.send_event(event))
            .await
            .map_err(|_| NotTaken::Lost("no answer in time".into()))?
            .map_err(|e| NotTaken::Lost(e.to_string()))?;
        if sent.success.is_empty() {
            return Err(match sent.failed.into_values().next() {
                Some(why) if REFUSALS.iter().any(|p| why.starts_with(p)) => NotTaken::Refused(why),
                Some(why) => NotTaken::Lost(why),
                None => NotTaken::Lost("no answer".into()),
            });
        }
        Ok(())
    }

    /// The events matching `filter` that the relay has stored: complete only at its `EOSE`, so an empty answer
    /// means none. No `EOSE` in time, a `CLOSED` or a dropped connection is an `Err`.
    async fn query(&self, filter: Filter, wait: Duration) -> Result<Vec<Event>, NotRead> {
        let mut notifications = self.client.notifications();
        let id = self
            .client
            .subscribe(filter)
            .await
            .map_err(|e| NotRead::Failed(e.to_string()))?
            .id()
            .clone();
        let answer = tokio::time::timeout(wait, async {
            let mut events = Vec::new();
            while let Some(notification) = notifications.next().await {
                let ClientNotification::Message { message, .. } = notification else {
                    if matches!(notification, ClientNotification::Shutdown) {
                        break;
                    }
                    continue;
                };
                match message.as_ref() {
                    RelayMessage::Event {
                        subscription_id,
                        event,
                    } if subscription_id.as_ref() == &id => events.push(event.as_ref().clone()),
                    RelayMessage::EndOfStoredEvents(sub) if sub.as_ref() == &id => {
                        return Ok(events);
                    }
                    // A connection that answers AUTH gets the subscription again once it has, so an
                    // `auth-required` close is waited past there.
                    RelayMessage::Closed {
                        subscription_id,
                        message,
                    } if subscription_id.as_ref() == &id
                        && !(self.authenticates && message.starts_with("auth-required:")) =>
                    {
                        return Err(closed(message));
                    }
                    _ => {}
                }
            }
            Err(NotRead::Failed("the connection ended".to_string()))
        })
        .await
        .unwrap_or_else(|_| Err(NotRead::Failed("no EOSE in time".to_string())));
        let _ = self.client.unsubscribe(&id).await;
        answer
    }

    /// Make an event with the time now, once the connection is up so that it cannot expire on the way, and
    /// publish it: the event and the time it was made with.
    async fn publish_made(
        &self,
        make: impl FnOnce(u64) -> Result<Event, String>,
        wait: Duration,
    ) -> Result<(Event, u64), NotTaken> {
        let at = unix_now();
        let event =
            make(at).map_err(|why| NotTaken::Lost(format!("could not make the event: {why}")))?;
        self.publish(&event, wait).await.map(|()| (event, at))
    }

    async fn close(self) {
        self.client.shutdown().await;
    }
}

/// [`Connection::publish_made`] on a connection of its own.
async fn publish_fresh<F, Fut>(
    open: &F,
    make: impl FnOnce(u64) -> Result<Event, String>,
    wait: Duration,
) -> Result<(Event, u64), NotTaken>
where
    F: Fn(Option<nostr::key::Keys>) -> Fut,
    Fut: std::future::Future<Output = Result<Connection, String>>,
{
    let conn = open(None).await.map_err(NotTaken::Lost)?;
    let sent = conn.publish_made(make, wait).await;
    conn.close().await;
    sent
}

/// Run every check of the draft against the relay at `url`, reaching it the way `outbound` says: a fresh
/// path for each step. Takes a little over [`Timing::expiry`] seconds, since expiry is waited for.
pub async fn check_relay(url: &str, outbound: &Outbound, timing: Timing) -> Vec<Finding> {
    let mut findings = Vec::new();
    let open = |auth: Option<nostr::key::Keys>| async move {
        let path = outbound.path().await.map_err(|e| e.to_string())?;
        Connection::open(url, path, auth.as_ref(), timing.wait).await
    };

    // 1. NIP-11.
    match nip11::check(url, &outbound.connector(), timing.wait).await {
        Ok(_) => findings.push(pass("NIP-11 document matches the profile")),
        Err(why) => findings.push(fail("NIP-11 document matches the profile", why)),
    }

    if timing.expiry == 0 || timing.expiry > MAX_OFFER_TTL {
        findings.push(fail("timing", "expiry must be 1 to 3600 seconds"));
        return findings;
    }
    let relays = [url];
    let Some(offer) = Offer::parse("sw0absoffer", "0 50000 1000000 0 0") else {
        return findings;
    };
    // Every fixture is made once its connection is up and expires `timing.expiry` after it was made.
    let offer_by = |maker: &NickKeys, at: u64| {
        offer_event(
            maker,
            CHECK_NETWORK,
            Pit::Sw0,
            std::slice::from_ref(&offer),
            &[],
            &relays,
            at,
            timing.expiry,
        )
        .map_err(|e| e.to_string())
    };

    // 2. Offers: indexed, replaced, deleted only by their author.
    let maker = NickKeys::generate();
    findings.extend(offers(&open, &maker, &|at| offer_by(&maker, at), timing).await);
    // An offer of another maker, left to expire (step 5). Expiry is judged only for an offer the relay took and
    // served before it expired.
    let lasting = NickKeys::generate();
    let mut lasting_offer = None;
    let check = "offer left to expire accepted and served";
    match open(None).await {
        Ok(conn) => {
            match conn
                .publish_made(|at| offer_by(&lasting, at), timing.wait)
                .await
            {
                Ok((event, at)) => {
                    match conn.query(Filter::new().id(event.id), timing.wait).await {
                        Ok(found) if found.iter().any(|e| e.id == event.id) => {
                            lasting_offer = Some((event, at))
                        }
                        Ok(_) if unix_now() >= at.saturating_add(timing.expiry) => {
                            findings.push(fail(check, EXPIRED_UNREAD))
                        }
                        Ok(_) => findings.push(fail(check, "taken but not served")),
                        Err(why) => findings.push(fail(check, why)),
                    }
                }
                Err(why) => findings.push(fail(check, why)),
            }
            conn.close().await;
        }
        Err(why) => findings.push(fail(check, why)),
    }

    // 3. Ephemeral public messages.
    findings.extend(ephemeral(&open, &relays, timing).await);

    // 4. The largest gift wrap.
    let recipient = NickKeys::generate();
    let (found, wrap) = gift_wrap(&open, &recipient, timing).await;
    findings.extend(found);
    findings.push(required_size(&open, timing).await);

    // 6. Bursts and many connections from one address (before waiting for expiry).
    findings.extend(burst(&open, &relays).await);
    findings.extend(connections(url, outbound, timing).await);

    // 5. Expiry: past the later of the fixtures still to be judged.
    let made = [
        lasting_offer.as_ref().map(|(_, at)| *at),
        wrap.as_ref().map(|read| read.made_at),
    ];
    if let Some(last) = made.into_iter().flatten().max() {
        let after = last + timing.expiry + 2;
        let now = unix_now();
        if after > now {
            tokio::time::sleep(Duration::from_secs(after - now)).await;
        }
    }
    // Only what the relay took can show whether it lets it go.
    if let Some((event, _)) = &lasting_offer {
        let check = "expired offer not served";
        match open(None).await {
            Ok(conn) => {
                match conn.query(Filter::new().id(event.id), timing.wait).await {
                    Ok(found) if found.is_empty() => findings.push(pass(check)),
                    Ok(_) => findings.push(fail(check, "still served after its expiration")),
                    Err(why) => findings.push(fail(check, why)),
                }
                conn.close().await;
            }
            Err(why) => findings.push(fail(check, why)),
        }
    }
    if let Some(WrapRead {
        wrap, auth, filter, ..
    }) = wrap
    {
        let check = "expired gift wrap not served";
        match open(auth).await {
            Ok(conn) => {
                // The read that served it before.
                match conn.query(filter, timing.wait).await {
                    Ok(found) if !found.iter().any(|e| e.id == wrap.id) => {
                        findings.push(pass(check))
                    }
                    Ok(_) => findings.push(fail(check, "still served after its expiration")),
                    Err(why) => findings.push(fail(check, why)),
                }
                conn.close().await;
            }
            Err(why) => findings.push(fail(check, why)),
        }
    }
    findings
}

/// [`check_relay`] for each of `relays` at once.
pub async fn check_relays(
    relays: &[String],
    outbound: &Outbound,
    timing: Timing,
) -> Vec<Vec<Finding>> {
    join_all(
        relays
            .iter()
            .map(|relay| check_relay(relay, outbound, timing)),
    )
    .await
}

/// Step 2, with offers of `maker` that `build` makes for a given time.
async fn offers<F, Fut, B>(open: &F, maker: &NickKeys, build: &B, timing: Timing) -> Vec<Finding>
where
    F: Fn(Option<nostr::key::Keys>) -> Fut,
    Fut: std::future::Future<Output = Result<Connection, String>>,
    B: Fn(u64) -> Result<Event, String>,
{
    let mut findings = Vec::new();
    let author = maker.nostr().public_key();
    let mine = || Filter::new().kind(Kind::Custom(KIND_OFFER)).author(author);
    let publish = |event: Event| async move {
        let conn = open(None).await.map_err(NotTaken::Lost)?;
        let sent = conn.publish(&event, timing.wait).await;
        conn.close().await;
        sent
    };
    let read = |filter: Filter| async move {
        let conn = open(None).await?;
        let found = conn.query(filter, timing.wait).await;
        conn.close().await;
        found
    };
    // Past its expiration, a read without the offer says nothing about how the relay handled it.
    let lapsed = |e: &Event| unix_now() >= e.created_at.as_secs().saturating_add(timing.expiry);
    let first = match publish_fresh(open, build, timing.wait).await {
        Ok((event, _)) => event,
        Err(why) => {
            findings.push(fail("offer accepted", why));
            return findings;
        }
    };
    findings.push(pass("offer accepted"));
    let (Ok(f), Ok(d)) = (
        SingleLetterTag::from_char('f'),
        SingleLetterTag::from_char('d'),
    ) else {
        return findings;
    };
    let by = [
        (
            "offer served by #t",
            mine().hashtag(network_hashtag(CHECK_NETWORK)),
        ),
        ("offer served by #f", mine().custom_tag(f, "sw0absoffer")),
        (
            "offer served by #d",
            mine().custom_tag(d, format!("{CHECK_NETWORK}:{}", Pit::Sw0.prefix())),
        ),
    ];
    for (check, filter) in by {
        match read(filter).await {
            Ok(found) if found.iter().any(|e| e.id == first.id) => findings.push(pass(check)),
            Ok(_) if lapsed(&first) => findings.push(fail(check, EXPIRED_UNREAD)),
            Ok(_) => findings.push(fail(check, "not returned")),
            Err(why) => findings.push(fail(check, why)),
        }
    }
    let by_d = || mine().custom_tag(d, format!("{CHECK_NETWORK}:{}", Pit::Sw0.prefix()));
    // Dated at least a second after the first, so that it is the newer.
    let newer = |at: u64| build(at.max(first.created_at.as_secs() + 1));
    let check = "newer offer replaces the older";
    let second = match publish_fresh(open, newer, timing.wait).await {
        Ok((second, _)) => {
            match read(by_d()).await {
                Ok(found) if found.len() == 1 && found[0].id == second.id => {
                    findings.push(pass(check))
                }
                Ok(found) if !found.iter().any(|e| e.id == second.id) && lapsed(&second) => {
                    findings.push(fail(check, EXPIRED_UNREAD))
                }
                Ok(found) => findings.push(fail(
                    check,
                    format!("{} event(s) returned for one d", found.len()),
                )),
                Err(why) => findings.push(fail(check, why)),
            }
            Some(second)
        }
        Err(why) => {
            findings.push(fail(check, why));
            None
        }
    };
    // The offer the relay should now serve.
    let latest = second.as_ref().unwrap_or(&first);
    // Another key's deletion naming this offer, by its `a` coordinate and by its id, must not remove it.
    let stranger = NickKeys::generate();
    let coordinate = format!(
        "{KIND_OFFER}:{}:{CHECK_NETWORK}:{}",
        author.to_hex(),
        Pit::Sw0.prefix()
    );
    let foreign = Tag::parse(["a", coordinate.as_str()]).ok().and_then(|a| {
        EventBuilder::new(Kind::EventDeletion, "")
            .tags([a, Tag::event(latest.id)])
            .custom_created_at(Timestamp::from_secs(unix_now() + 2))
            .finalize(stranger.nostr())
            .ok()
    });
    let check = "another key's deletion is not applied";
    if let Some(foreign) = foreign {
        match publish(foreign).await {
            // Undelivered, the deletion tests nothing.
            Err(NotTaken::Lost(why)) => findings.push(fail(
                check,
                format!("the deletion was not delivered: {why}"),
            )),
            // Taken or refused, the relay had it to judge.
            _ => match read(by_d()).await {
                Ok(found) if found.iter().any(|e| e.id == latest.id) => findings.push(pass(check)),
                Ok(_) if lapsed(latest) => findings.push(fail(check, EXPIRED_UNREAD)),
                Ok(_) => findings.push(fail(check, "the offer was removed")),
                Err(why) => findings.push(fail(check, why)),
            },
        }
    }
    let check = "author's deletion removes the offer";
    let ids: Vec<_> = std::iter::once(&first)
        .chain(second.as_ref())
        .map(|e| e.id)
        .collect();
    match offer_deletion(maker, CHECK_NETWORK, Pit::Sw0, &ids, unix_now() + 2) {
        Ok(deletion) => match publish(deletion).await {
            Ok(()) => match read(by_d()).await {
                // Gone by expiry, it may not have been the deletion.
                Ok(found) if found.is_empty() && lapsed(latest) => {
                    findings.push(fail(check, EXPIRED_UNREAD))
                }
                Ok(found) if found.is_empty() => findings.push(pass(check)),
                Ok(_) => findings.push(fail(check, "the offer is still served")),
                Err(why) => findings.push(fail(check, why)),
            },
            Err(why) => findings.push(fail(check, format!("deletion refused: {why}"))),
        },
        Err(e) => findings.push(fail(check, e.to_string())),
    }
    findings
}

async fn ephemeral<F, Fut>(open: &F, relays: &[&str], timing: Timing) -> Vec<Finding>
where
    F: Fn(Option<nostr::key::Keys>) -> Fut,
    Fut: std::future::Future<Output = Result<Connection, String>>,
{
    let delivered = "public message reaches a live subscriber";
    let stored = "public message kept for later queries";
    let author = NickKeys::generate();
    let filter = Filter::new()
        .kind(Kind::Custom(KIND_PUBLIC))
        .author(author.nostr().public_key());
    let Ok(event) = public_event(&author, CHECK_NETWORK, "!orderbook", relays, unix_now()) else {
        return vec![fail(delivered, "could not build the message")];
    };
    let subscriber = match open(None).await {
        Ok(conn) => conn,
        Err(why) => return vec![fail(delivered, why)],
    };
    let mut notifications = subscriber.client.notifications();
    // Live only (`limit` 0): a relay that keeps public messages replays none, so what arrives was delivered live.
    let subscription = match subscriber.client.subscribe(filter.clone().limit(0)).await {
        Ok(output) => output.id().clone(),
        Err(e) => {
            subscriber.close().await;
            return vec![fail(delivered, e.to_string())];
        }
    };
    // The relay has registered the subscription once it ends its (empty) stored events.
    let registered = tokio::time::timeout(timing.wait, async {
        while let Some(notification) = notifications.next().await {
            if let ClientNotification::Message { message, .. } = notification
                && let RelayMessage::EndOfStoredEvents(id) = message.as_ref()
                && id.as_ref() == &subscription
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    if !registered {
        subscriber.close().await;
        return vec![fail(
            delivered,
            "the subscription was never confirmed (no EOSE)",
        )];
    }
    let mut findings = Vec::new();
    let published = match open(None).await {
        Ok(publisher) => {
            let sent = publisher.publish(&event, timing.wait).await;
            publisher.close().await;
            sent
        }
        Err(why) => Err(NotTaken::Lost(why)),
    };
    if let Err(why) = published {
        subscriber.close().await;
        return vec![fail(delivered, format!("not accepted: {why}"))];
    }
    let got = tokio::time::timeout(timing.wait, async {
        while let Some(notification) = notifications.next().await {
            if let ClientNotification::Event {
                event: seen,
                subscription_id,
                ..
            } = notification
                && subscription_id == subscription
                && seen.id == event.id
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    subscriber.close().await;
    findings.push(if got {
        pass(delivered)
    } else {
        fail(delivered, "not delivered in time")
    });
    match open(None).await {
        Ok(conn) => {
            match conn.query(filter, timing.wait).await {
                Ok(found) if found.is_empty() => findings.push(note(stored, "no")),
                Ok(_) => findings.push(note(stored, "yes: a later query returned it")),
                Err(why) => findings.push(note(stored, format!("could not tell: {why}"))),
            }
            conn.close().await;
        }
        Err(why) => findings.push(note(stored, format!("could not tell: {why}"))),
    }
    findings
}

/// A gift wrap the relay served, and how to read it again.
struct WrapRead {
    wrap: Event,
    /// When it was made: it expires [`Timing::expiry`] later.
    made_at: u64,
    /// The key to answer AUTH with; none when no AUTH is needed.
    auth: Option<nostr::key::Keys>,
    /// The filter that served it.
    filter: Filter,
}

/// Publish the largest wrap to `recipient` and read it back: also how to read it later, if it could be read at all.
async fn gift_wrap<F, Fut>(
    open: &F,
    recipient: &NickKeys,
    timing: Timing,
) -> (Vec<Finding>, Option<WrapRead>)
where
    F: Fn(Option<nostr::key::Keys>) -> Fut,
    Fut: std::future::Future<Output = Result<Connection, String>>,
{
    let accepted = "largest gift wrap accepted (38,775-byte EVENT)";
    let served = "gift wrap served by #p and since";
    let auth_needed = "gift wrap reads need AUTH";
    let kept = "gift wrap kept from other keys";
    let make = |at| {
        largest_wrap(&recipient.nostr().public_key(), at, timing.expiry).map_err(|e| e.to_string())
    };
    let (wrap, made_at) = match publish_fresh(open, make, timing.wait).await {
        Ok(sent) => sent,
        Err(why) => return (vec![fail(accepted, why)], None),
    };
    let wrap = &wrap;
    let expires = made_at + timing.expiry;
    let mut findings = vec![pass(accepted)];
    let filter = Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(recipient.nostr().public_key())
        .since(Timestamp::from_secs(made_at.saturating_sub(5)));
    let read = |auth: Option<nostr::key::Keys>| {
        let filter = filter.clone();
        async move {
            let conn = open(auth).await?;
            let found = conn.query(filter, timing.wait).await;
            conn.close().await;
            found.map(|events| events.iter().any(|e| e.id == wrap.id))
        }
    };
    let anonymous = read(None).await;
    let anyone = matches!(anonymous, Ok(true));
    let read_with = if anyone {
        findings.push(pass(served));
        findings.push(note(auth_needed, "no: anyone can read gift wraps by #p"));
        Some(None)
    } else {
        match read(Some(recipient.nostr().clone())).await {
            Ok(true) => {
                findings.push(pass(served));
                // Only a read that happened, or the relay's own refusal of it, says AUTH was needed.
                findings.push(note(
                    auth_needed,
                    match &anonymous {
                        Err(NotRead::Failed(why)) => {
                            format!("could not tell: the anonymous read failed ({why})")
                        }
                        Ok(_) | Err(NotRead::Refused(_)) => {
                            "yes: served after AUTH by the recipient".to_string()
                        }
                    },
                ));
                Some(Some(recipient.nostr().clone()))
            }
            Ok(false) if unix_now() >= expires => {
                findings.push(fail(
                    served,
                    "could not tell: the wrap expired before it was read",
                ));
                None
            }
            Ok(false) => {
                findings.push(fail(served, "not returned, with or without AUTH"));
                None
            }
            Err(why) => {
                findings.push(fail(served, why));
                None
            }
        }
    };
    // Another key, after its own AUTH, whatever an anonymous read showed.
    if read_with.is_some() {
        let other = NickKeys::generate();
        findings.push(match read(Some(other.nostr().clone())).await {
            // The draft says SHOULD NOT: an observation where anyone can read anyway.
            Ok(true) if anyone => note(kept, "no: served to anyone"),
            Ok(true) => fail(kept, "served to another key after its AUTH"),
            Ok(false) if unix_now() >= expires => {
                fail(kept, "could not tell: the wrap expired during the read")
            }
            Ok(false) => pass(kept),
            // A relay's own refusal of the read is the answer; a read that never happened is not.
            Err(NotRead::Refused(_)) => pass(kept),
            Err(NotRead::Failed(why)) => fail(kept, format!("could not tell: {why}")),
        });
    }
    let again = read_with.map(|auth| WrapRead {
        wrap: wrap.clone(),
        made_at,
        auth,
        filter,
    });
    (findings, again)
}

/// The largest event the draft requires a relay to take: an `EVENT` message of exactly [`MAX_EVENT_MESSAGE`]
/// bytes whose `content` is [`MAX_EVENT_CONTENT`] characters (a gift wrap to a fresh key, made up to size with a
/// `padding` tag), expiring `ttl` seconds after `now`.
fn required_size_event(now: u64, ttl: u64) -> Result<Event, String> {
    let author = Keys::generate();
    let recipient = Keys::generate().public_key();
    let expires = now.checked_add(ttl).ok_or("expiration out of range")?;
    let content = "A".repeat(MAX_EVENT_CONTENT);
    let build = |pad: usize| -> Result<Event, String> {
        let padding = "0".repeat(pad);
        let tags = [
            Tag::public_key(recipient),
            Tag::expiration(Timestamp::from_secs(expires)),
            Tag::parse(["padding", padding.as_str()]).map_err(|e| e.to_string())?,
        ];
        EventBuilder::new(Kind::GiftWrap, content.clone())
            .tags(tags)
            .custom_created_at(Timestamp::from_secs(now))
            .finalize(&author)
            .map_err(|e| e.to_string())
    };
    // The message grows one byte per padding byte; two passes reach the size.
    let mut pad = 0;
    for _ in 0..3 {
        let event = build(pad)?;
        let len = r#"["EVENT",]"#.len() + event.as_json().len();
        if len == MAX_EVENT_MESSAGE {
            return Ok(event);
        }
        pad = (pad + MAX_EVENT_MESSAGE)
            .checked_sub(len)
            .ok_or("the event is larger than required without padding")?;
    }
    Err("could not make the event the required size".into())
}

/// Publish [`required_size_event`], made when it is published.
async fn required_size<F, Fut>(open: &F, timing: Timing) -> Finding
where
    F: Fn(Option<nostr::key::Keys>) -> Fut,
    Fut: std::future::Future<Output = Result<Connection, String>>,
{
    let check = "required-size event accepted (40,000-byte EVENT, 39,000-char content)";
    let make = |at| required_size_event(at, timing.expiry);
    match publish_fresh(open, make, timing.wait).await {
        Ok(_) => pass(check),
        Err(why) => fail(check, why),
    }
}

async fn burst<F, Fut>(open: &F, relays: &[&str]) -> Vec<Finding>
where
    F: Fn(Option<nostr::key::Keys>) -> Fut,
    Fut: std::future::Future<Output = Result<Connection, String>>,
{
    let check = "60 events in 10 s on one connection";
    let author = NickKeys::generate();
    let now = unix_now();
    // Distinct messages, so that none is a duplicate of another.
    let events: Vec<Event> = (0..BURST)
        .filter_map(|i| {
            public_event(&author, CHECK_NETWORK, &format!("!cancel {i}"), relays, now).ok()
        })
        .collect();
    let conn = match open(None).await {
        Ok(conn) => conn,
        Err(why) => return vec![fail(check, why)],
    };
    let started = std::time::Instant::now();
    let results = join_all(events.iter().map(|e| conn.publish(e, BURST_WINDOW))).await;
    let took = started.elapsed();
    conn.close().await;
    let refused: BTreeSet<String> = results
        .iter()
        .filter_map(|r| r.as_ref().err().map(ToString::to_string))
        .collect();
    let taken = results.iter().filter(|r| r.is_ok()).count();
    vec![if taken == BURST && took <= BURST_WINDOW {
        pass(check)
    } else {
        fail(
            check,
            format!(
                "{taken} of {BURST} taken in {:.1} s{}",
                took.as_secs_f64(),
                refused
                    .iter()
                    .next()
                    .map(|why| format!(" ({why})"))
                    .unwrap_or_default()
            ),
        )
    }]
}

async fn connections(url: &str, outbound: &Outbound, timing: Timing) -> Vec<Finding> {
    let check = "8 connections from one address";
    // One path for all of them: through Tor, one circuit, so one exit address.
    let path = match outbound.path().await {
        Ok(path) => path,
        Err(e) => return vec![fail(check, e.to_string())],
    };
    let clients: Vec<Client> = (0..CONNECTIONS)
        .map(|_| relay_client(&path, None))
        .collect();
    join_all(clients.iter().map(|client| async move {
        if client.add_relay(url).await.is_ok() {
            client.connect().and_wait(timing.wait).await;
        }
    }))
    .await;
    // Counted once every handshake is done: all eight open at the same time, none dropped for a newer one.
    let open_now = join_all(clients.iter().map(|client| async move {
        matches!(client.relay(url).await, Ok(Some(relay)) if relay.status() == RelayStatus::Connected)
    }))
    .await;
    for client in &clients {
        client.shutdown().await;
    }
    let up = open_now.iter().filter(|ok| **ok).count();
    vec![if up == CONNECTIONS {
        pass(check)
    } else {
        fail(check, format!("{up} of {CONNECTIONS} connected"))
    }]
}

#[cfg(test)]
mod tests {
    use nostr_sdk::prelude::MockRelay;

    use super::*;

    #[test]
    fn only_a_refusal_prefix_makes_a_close_a_refusal() {
        for refusal in ["restricted: members only", "auth-required: log in first"] {
            assert_eq!(
                closed(refusal),
                NotRead::Refused(format!("closed: {refusal}"))
            );
        }
        for failure in [
            "error: unrestricted service unavailable",
            "error: auth-required: by upstream",
            "rate-limited: slow down",
            "",
        ] {
            assert_eq!(
                closed(failure),
                NotRead::Failed(format!("closed: {failure}"))
            );
        }
    }

    #[test]
    fn the_required_size_event_is_exactly_the_floor() {
        let event = required_size_event(1_800_000_000, 120).unwrap();
        event.verify().unwrap();
        assert_eq!(event.content.chars().count(), MAX_EVENT_CONTENT);
        assert_eq!(
            r#"["EVENT",]"#.len() + event.as_json().len(),
            MAX_EVENT_MESSAGE
        );
        assert!(required_size_event(u64::MAX, 120).is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_mock_relay_passes_what_it_models() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await.to_string();
        // Short, so that the test can wait for expiry. Step 2 normally ends long before its offers expire.
        let timing = Timing {
            expiry: 6,
            wait: Duration::from_secs(5),
        };
        let findings = check_relay(&url, &Outbound::Direct, timing).await;
        let outcome = |check: &str| {
            findings
                .iter()
                .find(|f| f.check == check)
                .map(|f| f.outcome.clone())
                .unwrap_or_else(|| panic!("no finding for {check:?}: {findings:#?}"))
        };
        // The mock relay serves no NIP-11 document.
        assert!(matches!(
            outcome("NIP-11 document matches the profile"),
            Outcome::Fail(_)
        ));
        // Step 2's reads need live offers. On a run slow enough that they expire first, a check may only say it
        // could not tell, never that the relay failed.
        let expired = Outcome::Fail(EXPIRED_UNREAD.into());
        for check in [
            "offer served by #t",
            "offer served by #f",
            "offer served by #d",
            "newer offer replaces the older",
            "another key's deletion is not applied",
            "author's deletion removes the offer",
        ] {
            let found = outcome(check);
            assert!(
                found == Outcome::Pass || found == expired,
                "{check}: {findings:#?}"
            );
        }
        for check in [
            "offer accepted",
            "public message reaches a live subscriber",
            "largest gift wrap accepted (38,775-byte EVENT)",
            "required-size event accepted (40,000-byte EVENT, 39,000-char content)",
            "gift wrap served by #p and since",
            "60 events in 10 s on one connection",
            "8 connections from one address",
        ] {
            assert_eq!(outcome(check), Outcome::Pass, "{check}: {findings:#?}");
        }
        for check in [
            "gift wrap reads need AUTH",
            "gift wrap kept from other keys",
            "public message kept for later queries",
        ] {
            assert!(matches!(outcome(check), Outcome::Note(_)), "{check}");
        }
        // The mock relay is built on rust-nostr, whose coordinate parser (0.45) misreads the offer's `a` (its `d`
        // holds a `:`): the deletion goes through on the `e` tags that name the offer events.
        // Expiry is reported either way; whether this relay honours it is what the check is for.
        for check in ["expired offer not served", "expired gift wrap not served"] {
            assert!(
                matches!(outcome(check), Outcome::Pass | Outcome::Fail(_)),
                "{check}"
            );
        }
    }
}
