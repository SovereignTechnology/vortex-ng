//! What both ends of a tunnel share: frames in gift wraps, putting them back in order, joining split lines,
//! reading and writing onion-channel lines, and rate limits.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nostr::prelude::{
    Event, EventBuilder, FinalizeUnsignedEvent, Keys, Kind, Tag, Timestamp, UnsignedEvent,
};
use nostr_sdk::prelude::{Client, ErrorKind, Relay};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;
use vortex_ng_core::bitcoin::hex::DisplayHex;
use vortex_ng_onion::wire;

use crate::frame::{Close, Frame, KIND_FRAME};

/// How long a frame's gift wrap stays on relays, seconds (NIP-40).
pub const FRAME_TTL: u64 = 600;
/// Most frames held back waiting for a missing one.
pub const MAX_HELD: usize = 64;
/// How far ahead of the next expected frame a sequence number may be: no further than the frames held.
const MAX_AHEAD: u64 = MAX_HELD as u64;
/// Longest line put together from pieces, bytes: what a directory forwards at most.
pub const MAX_JOINED: usize = wire::MAX_RECEIVE_LINE;

/// How long one relay may take over one frame.
const OFFER_WAIT: Duration = Duration::from_secs(30);
/// How long a frame waits for a relay whose connection went: the relay client tries again 7 to 13 seconds after.
const BACK_WAIT: Duration = Duration::from_secs(20);
/// How often it looks whether the relay is back.
const BACK_STEP: Duration = Duration::from_millis(100);

/// `len` random bytes, hex (the operating system's randomness, through a fresh secp256k1 key).
pub fn random_hex(len: usize) -> String {
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        bytes.extend_from_slice(&vortex_ng_core::nick::random_nick_key().secret_bytes());
    }
    bytes.truncate(len);
    bytes.to_lower_hex_string()
}

/// The rumor carrying `frame` from `author` to `recipient`, dated `now`.
pub fn frame_rumor(
    author: &Keys,
    recipient: &nostr::key::PublicKey,
    frame: &Frame,
    now: u64,
) -> UnsignedEvent {
    EventBuilder::new(Kind::Custom(KIND_FRAME), frame.encode())
        .tag(Tag::public_key(*recipient))
        .custom_created_at(Timestamp::from_secs(now))
        .finalize_unsigned(author.public_key())
}

/// `rumor` sealed by `author` and gift-wrapped for `recipient`.
pub fn wrap_frame(
    author: &Keys,
    recipient: &nostr::key::PublicKey,
    rumor: &UnsignedEvent,
    now: u64,
) -> Result<Event, String> {
    let wrap = vortex_ng_nostr::private::wrap_rumor(author, recipient, rumor, now, FRAME_TTL)
        .map_err(|e| e.to_string())?;
    if r#"["EVENT",]"#.len() + wrap.as_json().len() > vortex_ng_nostr::private::MAX_EVENT_MESSAGE {
        return Err("a frame too large for relays".into());
    }
    Ok(wrap)
}

/// Why a frame was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unsent {
    /// It surely did not get out: it could not be made, or every relay refused it or stayed away.
    Nowhere,
    /// No relay said it took it, and one that had it did not refuse it either: it may have got out.
    Unknown,
}

/// Offer `wrap` to each of `relays`, and go on as soon as one takes it. The others have it offered on the side, so that
/// a relay which never answers does not hold up a session that the others can carry; whichever relay brings a frame
/// first, the receiver puts them in order. An offer left on the side ends within [`OFFER_WAIT`]. All of it takes at
/// most [`BACK_WAIT`] and [`OFFER_WAIT`] together.
pub(crate) async fn offer(client: &Client, relays: &[String], wrap: Event) -> Result<(), Unsent> {
    let wrap = Arc::new(wrap);
    let taken = Arc::new(AtomicBool::new(false));
    let mut offers = JoinSet::new();
    for relay in relays {
        // Only a relay the client was given: it has all of `relays`.
        let Ok(Some(relay)) = client.relay(relay.as_str()).await else {
            continue;
        };
        let (wrap, taken) = (Arc::clone(&wrap), Arc::clone(&taken));
        offers.spawn(async move { offer_to(&relay, &wrap, &taken).await });
    }
    let mut unsent = Unsent::Nowhere;
    while let Some(offered) = offers.join_next().await {
        match offered {
            Ok(Ok(())) => {
                taken.store(true, Ordering::SeqCst);
                offers.detach_all();
                return Ok(());
            }
            Ok(Err(Unsent::Nowhere)) => {}
            Ok(Err(Unsent::Unknown)) | Err(_) => unsent = Unsent::Unknown,
        }
    }
    Err(unsent)
}

/// Offer `wrap` to one relay and wait for its answer. A relay whose connection went, before or meanwhile, is offered it
/// when it is back, unless another relay has `taken` it by then. A receiver drops the second copy.
async fn offer_to(relay: &Relay, wrap: &Event, taken: &AtomicBool) -> Result<(), Unsent> {
    let end = Instant::now() + BACK_WAIT + OFFER_WAIT;
    let mut unsent = Unsent::Nowhere;
    loop {
        // The relay client would keep a frame for a relay that is away and send it whenever that is back. It gets
        // none to keep, so a frame that was never offered surely did not get out.
        let until = end.min(Instant::now() + BACK_WAIT);
        while !relay.status().is_connected() {
            if taken.load(Ordering::SeqCst) || Instant::now() >= until {
                return Err(unsent);
            }
            tokio::time::sleep(BACK_STEP).await;
        }
        let left = end.saturating_duration_since(Instant::now());
        match tokio::time::timeout(OFFER_WAIT.min(left), relay.send_event(wrap)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) if e.kind() == ErrorKind::Rejected => return Err(unsent),
            // The connection went while the answer was awaited: the relay may have it.
            Ok(Err(e)) if e.kind() == ErrorKind::State => unsent = Unsent::Unknown,
            // No answer in time.
            Ok(Err(_)) | Err(_) => return Err(Unsent::Unknown),
        }
        tokio::time::sleep(BACK_STEP).await;
    }
}

/// A frame received: who sealed it, what it says, and its rumor (whose id carries the proof of work).
#[derive(Debug)]
pub struct Received {
    /// The seal's signer, who also wrote the rumor.
    pub sender: nostr::key::PublicKey,
    /// The frame.
    pub frame: Frame,
    /// The rumor.
    pub rumor: UnsignedEvent,
}

/// Open a gift wrap addressed to `recipient` and read its frame: a rumor of kind 21404 for `recipient` only.
pub fn open_frame(recipient: &Keys, wrap: &Event) -> Result<Received, Close> {
    let (sender, rumor) =
        vortex_ng_nostr::private::unwrap_rumor(recipient, wrap).map_err(|_| Close::Invalid)?;
    if rumor.kind != Kind::Custom(KIND_FRAME) {
        return Err(Close::Invalid);
    }
    let me = recipient.public_key().to_hex();
    let mut to = rumor
        .tags
        .iter()
        .filter(|t| t.kind() == "p")
        .filter_map(|t| t.content());
    if to.next() != Some(me.as_str()) || to.next().is_some() {
        return Err(Close::Invalid);
    }
    let frame = Frame::decode(&rumor.content)?;
    Ok(Received {
        sender,
        frame,
        rumor,
    })
}

/// Puts one direction's frames back in order, drops their copies, and notices a frame that stays missing.
#[derive(Debug)]
pub struct Reorder {
    next: u64,
    /// Frames ahead of `next`, with when each came.
    held: BTreeMap<u64, (Frame, Instant)>,
}

impl Reorder {
    /// Expecting frame `next` first.
    pub fn new(next: u64) -> Reorder {
        Reorder {
            next,
            held: BTreeMap::new(),
        }
    }

    /// Take in `frame`; returns the frames now in order (none for a copy or one that must wait). Too many
    /// held, or a number too far ahead, is [`Close::Gap`].
    pub fn push(&mut self, frame: Frame) -> Result<Vec<Frame>, Close> {
        if frame.n < self.next || self.held.contains_key(&frame.n) {
            return Ok(Vec::new());
        }
        if frame.n > self.next {
            if self.held.len() >= MAX_HELD || frame.n - self.next > MAX_AHEAD {
                return Err(Close::Gap);
            }
            self.held.insert(frame.n, (frame, Instant::now()));
            return Ok(Vec::new());
        }
        let mut ready = vec![frame];
        self.next += 1;
        while let Some((frame, _)) = self.held.remove(&self.next) {
            ready.push(frame);
            self.next += 1;
        }
        Ok(ready)
    }

    /// Whether a frame has been held for longer than `limit`: a frame before it stayed missing that long,
    /// whatever came in order meanwhile.
    pub fn stalled(&self, limit: Duration) -> bool {
        self.held.values().any(|(_, came)| came.elapsed() > limit)
    }
}

/// Joins the pieces of a split line.
#[derive(Debug, Default)]
pub struct Joiner {
    pending: Option<(u64, String)>,
}

impl Joiner {
    /// Take in a piece; returns the whole line once its last piece is in. A piece of another type than the
    /// line it continues, or a line past [`MAX_JOINED`], is [`Close::Invalid`].
    pub fn push(
        &mut self,
        kind: u64,
        piece: &str,
        more: bool,
    ) -> Result<Option<(u64, String)>, Close> {
        let (line_kind, mut line) = self.pending.take().unwrap_or((kind, String::new()));
        if line_kind != kind || line.len() + piece.len() > MAX_JOINED {
            return Err(Close::Invalid);
        }
        line.push_str(piece);
        if more {
            self.pending = Some((kind, line));
            Ok(None)
        } else {
            Ok(Some((kind, line)))
        }
    }
}

/// Read one onion-channel line: bounded, its terminator removed, decoded. Not cancel-safe: read from a task of
/// its own.
pub async fn read_wire_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<(u64, String), String> {
    let mut buf = Vec::new();
    let limit = wire::MAX_RECEIVE_LINE as u64 + 2;
    let read = (&mut *reader)
        .take(limit)
        .read_until(b'\n', &mut buf)
        .await
        .map_err(|e| e.to_string())?;
    if read == 0 {
        return Err("closed".into());
    }
    if buf.last() != Some(&b'\n') {
        return Err("a line too long, or cut short".into());
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let text = String::from_utf8(buf).map_err(|_| "a line that is not UTF-8".to_string())?;
    wire::decode(&text).map_err(|e| e.to_string())
}

/// Write one onion-channel line. A line too long for the channel is refused, not cut.
pub async fn write_wire_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u64,
    line: &str,
) -> Result<(), String> {
    let encoded = wire::encode(kind, line).map_err(|e| e.to_string())?;
    writer
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())
}

/// A token bucket: `rate` per minute, bursts up to twice that.
#[derive(Debug)]
pub struct Bucket {
    tokens: f64,
    capacity: f64,
    per_second: f64,
    last: Instant,
}

impl Bucket {
    /// A full bucket for `per_minute`.
    pub fn new(per_minute: u32) -> Bucket {
        let capacity = f64::from(per_minute) * 2.0;
        Bucket {
            tokens: capacity,
            capacity,
            per_second: f64::from(per_minute) / 60.0,
            last: Instant::now(),
        }
    }

    /// Take `amount`; false (taking nothing) if the bucket does not hold it.
    pub fn take(&mut self, amount: f64) -> bool {
        self.take_keeping(amount, 0.0)
    }

    /// Take `amount` only if `keep` (a share of the capacity, 0 to 1) is left after it: what can wait is
    /// dropped first.
    pub fn take_keeping(&mut self, amount: f64, keep: f64) -> bool {
        if !self.can_take(amount, keep) {
            return false;
        }
        self.tokens -= amount;
        true
    }

    /// Whether [`Bucket::take_keeping`] would take `amount`, taking nothing: to check several budgets before
    /// spending any.
    pub fn can_take(&mut self, amount: f64, keep: f64) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.per_second)
            .min(self.capacity);
        self.last = now;
        self.tokens - amount >= self.capacity * keep
    }
}
