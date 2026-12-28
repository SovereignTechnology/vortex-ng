//! A Lightning channel funded by a CoinJoin: the taker's own equal-amount output is the channel's funding
//! output (ADR 0004, `docs/jmp/jmp-draft-channel-funding-outputs.md`, issue #65).
//!
//! The order the draft requires: open the pending channel and learn its funding script before the round;
//! after every maker's `!sig`, hand the node the unsigned transaction and wait for the peer's
//! `funding_signed`; only then sign the taker's inputs. A round that fails before that cancels the open;
//! one that fails after it, with the transaction surely never broadcast, abandons the pending channel. A
//! broadcast that may have gone out is never abandoned: the node then keeps waiting for the transaction.
//!
//! LND (measured on v0.21.8, ADR 0004 addendum): `OpenChannel` with `funding_shim.psbt_shim{no_publish}` over
//! the streaming REST call, `FundingStateStep.psbt_verify{skip_finalize}` with an unsigned PSBT,
//! `FundingStateStep.shim_cancel` before it, `AbandonChannel{i_know_what_i_am_doing}` after it. Taproot
//! channels are private only; an announced channel is an anchors channel. The macaroon needs, by `uri:`,
//! `/lnrpc.Lightning/GetInfo` (the network check), `/lnrpc.Lightning/OpenChannel`,
//! `/lnrpc.Lightning/FundingStateStep`, `/lnrpc.Lightning/AbandonChannel` and `/lnrpc.Lightning/ConnectPeer`,
//! and `/lnrpc.Lightning/WalletBalance` for an announced channel. LND cannot narrow `OpenChannel` to the shim:
//! that macaroon can also open channels with the node's own coins, and `AbandonChannel` can drop its channels.
//!
//! Two LND behaviours shape the rest (lnd `lnwallet/wallet.go`, `PsbtFundingVerify`):
//! - For an announced anchors channel, the node's own wallet must keep 10,000 sat per announced anchors
//!   channel, this one included (at most 100,000), to fee-bump their closes. A private channel needs none.
//!   The open is refused before the round when the wallet holds less, rather than at `psbt_verify`, after
//!   every maker has signed.
//! - `psbt_verify` lets the open go on before it checks that reserve, so a refused (or unanswered) verify
//!   may still end in a pending channel, and a `shim_cancel` sent meanwhile does not stop it. From the
//!   moment the verify is sent, letting the open go watches the node's stream and then asks the node to
//!   abandon the channel, whatever the stream said (a node that shuts down also ends it with an error). That
//!   is safe because the taker never signed and the transaction cannot go out.
//!
//! LND opens no channel, and accepts none, while its wallet takes in a new block. A round may well start right after
//! one (its coins have just confirmed), so an open refused for that is asked for again, for a while.

use std::io::{ErrorKind, Read};
use std::net::{Shutdown, TcpStream};
use std::str::FromStr;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use vortex_ng_core::bitcoin::base64::Engine;
use vortex_ng_core::bitcoin::base64::engine::general_purpose::STANDARD;
use vortex_ng_core::bitcoin::hashes::Hash;
use vortex_ng_core::bitcoin::hex::DisplayHex;
use vortex_ng_core::bitcoin::psbt::Psbt;
use vortex_ng_core::bitcoin::secp256k1::PublicKey;
use vortex_ng_core::bitcoin::{
    Address, Network, OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid,
};
use vortex_ng_core::tx::random_bytes;

use crate::lnd::{Lnd, LndError, error_text, parse_http};

/// From the peer's `accept_channel` to its `funding_signed`: the draft's bound (a peer that runs LND drops a stalled
/// open at 10 minutes).
pub const FUNDING_WINDOW: Duration = Duration::from_secs(8 * 60);
/// How long the node has to answer the open with the funding output to pay.
const OPEN_ANSWER: Duration = Duration::from_secs(60);
/// What LND answers to an open while its wallet is behind the chain, and how long the open is asked for again.
const BEHIND: &str = "before the wallet is fully synced";
const CATCH_UP: Duration = Duration::from_secs(60);
/// What an LND peer sends when its own wallet is behind. It says the same of many other failures, so the open is asked
/// for again only this long after this node was last behind itself: both hear of a block at about the same time.
const PEER_FAILED: &str = "funding failed due to internal error";
const PEER_CATCH_UP: Duration = Duration::from_secs(15);
/// How often it is asked for again.
const CATCH_UP_POLL: Duration = Duration::from_secs(2);
/// The most a stream of updates may hold unread: far more than LND's updates for one open.
const MAX_PENDING_BYTES: usize = 1024 * 1024;
/// After a `psbt_verify` that failed or went unanswered, how long the node has to say whether the open went
/// on regardless: the peer's `funding_signed` is one round trip away. Then, how long it is asked to abandon the channel.
const SETTLE_WINDOW: Duration = Duration::from_secs(60);
/// How often it is asked again to abandon a channel it does not hold (yet), or while it does not answer.
const SETTLE_POLL: Duration = Duration::from_secs(2);
/// What LND answers when it is told to abandon a channel it does not hold (`channeldb.ErrClosedChannelNotFound`).
const NO_SUCH_CHANNEL: &str = "unable to find closed channel summary";
/// What LND keeps in its own wallet for each announced anchors channel, and the most it keeps (lnd
/// `lnwallet.AnchorChanReservedValue`, `MaxAnchorChanReservedValue`).
const ANCHOR_RESERVE_PER_CHANNEL_SAT: u64 = 10_000;
const ANCHOR_RESERVE_MAX_SAT: u64 = 100_000;

/// Why a channel could not be funded or let go. Holds no macaroon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundingError(pub String);

impl std::fmt::Display for FundingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "channel funding: {}", self.0)
    }
}

impl std::error::Error for FundingError {}

impl From<LndError> for FundingError {
    fn from(e: LndError) -> FundingError {
        FundingError(e.to_string())
    }
}

fn funding_fail(why: impl std::fmt::Display) -> FundingError {
    FundingError(why.to_string())
}

/// What kind of channel: a simple taproot channel (private only, in `tr0`) or an anchors channel with the
/// BOLT 3 funding script (in `wsh0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelKind {
    /// LND's production taproot channels (`TAPROOT`).
    Taproot,
    /// Anchor outputs on the regular P2WSH funding script.
    Anchors,
}

impl ChannelKind {
    /// Whether `script` is the funding output this kind of channel pays.
    pub fn funds(self, script: &Script) -> bool {
        match self {
            ChannelKind::Taproot => script.is_p2tr(),
            ChannelKind::Anchors => script.is_p2wsh(),
        }
    }
}

/// The channel to open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenRequest {
    /// The peer's node key.
    pub peer: PublicKey,
    /// Where to reach it (`host:port`), when the node is not connected to it already.
    pub peer_address: Option<String>,
    /// The capacity: the round's amount.
    pub capacity_sat: u64,
    /// Whether the channel is announced. A taproot channel cannot be.
    pub announce: bool,
    /// The kind of channel.
    pub kind: ChannelKind,
}

/// A node that can open a channel whose funding transaction someone else builds.
pub trait ChannelFunder {
    /// Start the open: the node negotiates with the peer and answers with the funding output to pay.
    fn open_pending(
        &self,
        request: &OpenRequest,
        network: Network,
    ) -> Result<Box<dyn PendingChannel>, FundingError>;
}

/// An open waiting for its funding transaction.
pub trait PendingChannel: Send {
    /// The funding output's script: the taker's equal-amount output pays exactly this.
    fn funding_script(&self) -> &Script;
    /// The capacity the node expects that output to hold.
    fn capacity_sat(&self) -> u64;
    /// An error when the node has given the open up meanwhile (its peer went away, say), or the peer will have by
    /// now. Before [`PendingChannel::verify`] only.
    fn still_open(&mut self) -> Result<(), FundingError>;
    /// Hand the node the unsigned transaction and the outputs its inputs spend; returns once the peer has
    /// signed the first commitment (`funding_signed`) for the output this transaction pays. Only then may the
    /// taker sign.
    fn verify(&mut self, unsigned: &Transaction, prevouts: &[TxOut]) -> Result<(), FundingError>;
    /// The channel's funding output, once [`PendingChannel::verify`] has succeeded.
    fn funding(&self) -> Option<OutPoint>;
    /// When `verify` has not succeeded, so the taker never signed: let the open go. After a `verify` that
    /// failed, the node may have gone on with the open regardless; a channel it then holds pending is
    /// abandoned, and its funding outpoint returned.
    fn cancel(self: Box<Self>) -> Result<Option<OutPoint>, FundingError>;
    /// After `verify`, when the transaction surely never went out: drop the pending channel. The peer keeps
    /// its side until its own timeout.
    fn abandon(self: Box<Self>) -> Result<(), FundingError>;
}

/// Decodes a chunked HTTP body of newline-separated JSON messages, as LND's REST gateway streams them:
/// bytes in, whole messages out, whatever the chunk and line boundaries.
#[derive(Default, Debug)]
pub(crate) struct UpdateDecoder {
    raw: Vec<u8>,
    text: Vec<u8>,
    ended: bool,
}

impl UpdateDecoder {
    /// Feed `bytes`; returns the messages they complete.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<Vec<Value>, String> {
        self.raw.extend_from_slice(bytes);
        if self.raw.len() + self.text.len() > MAX_PENDING_BYTES {
            return Err("the node's stream holds too much unread".into());
        }
        loop {
            if self.ended {
                break;
            }
            let Some(end) = self.raw.windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let line =
                std::str::from_utf8(&self.raw[..end]).map_err(|_| "a malformed chunk size")?;
            let size = line.split(';').next().unwrap_or_default().trim();
            let size = usize::from_str_radix(size, 16).map_err(|_| "a malformed chunk size")?;
            if size == 0 {
                self.ended = true;
                self.raw.clear();
                break;
            }
            let total = end
                .checked_add(2)
                .and_then(|n| n.checked_add(size))
                .and_then(|n| n.checked_add(2))
                .ok_or("a malformed chunk size")?;
            if self.raw.len() < total {
                break;
            }
            if &self.raw[total - 2..total] != b"\r\n" {
                return Err("a malformed chunk".into());
            }
            self.text.extend_from_slice(&self.raw[end + 2..total - 2]);
            self.raw.drain(..total);
        }
        let mut messages = Vec::new();
        while let Some(newline) = self.text.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.text.drain(..=newline).collect();
            let line = &line[..line.len() - 1];
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            messages.push(
                serde_json::from_slice(line).map_err(|_| "a stream message that is not JSON")?,
            );
        }
        Ok(messages)
    }

    /// Whether the body's last chunk has come.
    pub(crate) fn ended(&self) -> bool {
        self.ended
    }
}

/// How an open's stream ended.
#[derive(Clone, Debug, PartialEq, Eq)]
enum StreamEnd {
    /// The node said the open failed.
    Refused(String),
    /// The stream ended or broke without the node saying so: the open may still be going on.
    Lost(String),
}

impl std::fmt::Display for StreamEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamEnd::Refused(why) | StreamEnd::Lost(why) => f.write_str(why),
        }
    }
}

/// One stream message as the update it carries, or the node's error.
fn update(message: Value) -> Result<Value, StreamEnd> {
    if message.get("error").is_some() {
        return Err(StreamEnd::Refused(
            error_text(&message).unwrap_or_else(|| "no message".into()),
        ));
    }
    message.get("result").cloned().ok_or_else(|| {
        StreamEnd::Lost("a stream message with neither result nor error".to_string())
    })
}

/// The outpoint of the pending channel a `chan_pending` update names; `None` for another update. Its txid is in
/// the transaction's own byte order, not the reversed one txids are written in.
fn pending_at(update: &Value) -> Option<Result<OutPoint, FundingError>> {
    let pending = update.get("chan_pending")?;
    let txid = pending
        .get("txid")
        .and_then(Value::as_str)
        .and_then(|text| STANDARD.decode(text).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Txid::from_byte_array);
    let vout = match pending.get("output_index") {
        None => Some(0),
        index => crate::lnd::int(index).and_then(|index| u32::try_from(index).ok()),
    };
    Some(match (txid, vout) {
        (Some(txid), Some(vout)) => Ok(OutPoint { txid, vout }),
        _ => Err(funding_fail(
            "the node does not say which output its pending channel is at",
        )),
    })
}

/// What became of an open after a `psbt_verify` that failed or went unanswered.
#[derive(Debug, PartialEq, Eq)]
enum Settled {
    /// The peer signed: the node holds the channel pending, at this output when it says so.
    Pending(Option<OutPoint>),
    /// The node said the open failed: nothing is left pending.
    Refused,
    /// The node said neither before `until`, or the stream broke.
    Unknown,
}

/// Read the open's stream until it says whether the open went on, or until `until`.
fn settle(updates: &Receiver<Result<Value, StreamEnd>>, until: Instant) -> Settled {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        match updates.recv_timeout(left) {
            Ok(Ok(update)) => match pending_at(&update) {
                Some(at) => return Settled::Pending(at.ok()),
                None => continue,
            },
            Ok(Err(StreamEnd::Refused(_))) => return Settled::Refused,
            Ok(Err(StreamEnd::Lost(_))) | Err(_) => return Settled::Unknown,
        }
    }
}

/// Have the node drop the channel it may hold pending at `at`, whose transaction never went out: the outpoint when
/// it did, `None` when it holds none. With `settled` the node has said how the open ended, so holding none is its last
/// word; otherwise the channel may still turn up, and it is asked again every `poll` until `by`. A call that fails is
/// tried again until then too. The error is why the last try did not settle it.
fn drop_if_pending(
    at: OutPoint,
    settled: bool,
    by: Instant,
    poll: Duration,
    mut abandon: impl FnMut(OutPoint) -> Result<bool, FundingError>,
) -> Result<Option<OutPoint>, FundingError> {
    loop {
        let unsure = match abandon(at) {
            Ok(true) => return Ok(Some(at)),
            Ok(false) if settled => return Ok(None),
            Ok(false) => funding_fail("it holds none so far"),
            Err(e) => e,
        };
        if Instant::now() >= by {
            return Err(unsure);
        }
        std::thread::sleep(poll);
    }
}

/// Let an open go whose verify was sent but did not succeed: the node may have gone on with it whatever it answered,
/// so its stream (or how that `ended`) says whether it did, and the node is then asked to drop the channel paid at
/// `funding`. The taker has not signed, so the transaction cannot go out, and a pending channel is safe to abandon.
/// The stream and the node have `window` each: a stream that stayed silent leaves the asking its whole time.
fn let_go(
    funding: OutPoint,
    updates: &Receiver<Result<Value, StreamEnd>>,
    ended: Option<&StreamEnd>,
    (window, poll): (Duration, Duration),
    shim_cancel: impl FnOnce(),
    abandon: impl FnMut(OutPoint) -> Result<bool, FundingError>,
) -> Result<Option<OutPoint>, FundingError> {
    let settled = match ended {
        Some(StreamEnd::Refused(_)) => Settled::Refused,
        Some(StreamEnd::Lost(_)) => Settled::Unknown,
        None => settle(updates, Instant::now() + window),
    };
    if settled == Settled::Unknown {
        // If the peer has not signed yet, this ends the open. If it has, the channel turns up below.
        shim_cancel();
    }
    let at = match settled {
        Settled::Pending(Some(at)) => at,
        _ => funding,
    };
    let by = Instant::now() + window;
    drop_if_pending(at, settled != Settled::Unknown, by, poll, abandon).map_err(|e| {
        funding_fail(format!(
            "the node did not say whether the open went on ({e}): if it lists a pending channel at {at}, \
             abandon it; its transaction was never signed"
        ))
    })
}

/// What the node's wallet must hold once one more announced anchors channel is open, and what it holds,
/// when it holds less; from a `/v1/balance/blockchain` answer. Unconfirmed coins count, as in LND's check,
/// and only the default account's (the one LND signs for at any time), when the answer breaks it out.
fn reserve_shortfall(balance: &Value) -> Result<Option<(u64, u64)>, FundingError> {
    let reserved =
        crate::lnd::int(balance.get("reserved_balance_anchor_chan")).ok_or_else(|| {
            funding_fail("the node does not say what it keeps for its anchor channels")
        })?;
    let account = balance
        .get("account_balance")
        .and_then(|accounts| accounts.get("default"))
        .unwrap_or(balance);
    let held = |field| crate::lnd::int(account.get(field)).unwrap_or(0);
    let have = held("confirmed_balance").saturating_add(held("unconfirmed_balance"));
    let need = reserved.max(
        reserved
            .saturating_add(ANCHOR_RESERVE_PER_CHANNEL_SAT)
            .min(ANCHOR_RESERVE_MAX_SAT),
    );
    Ok((have < need).then_some((need, have)))
}

/// The HTTP status and the header's length, once the whole header is in `raw`.
fn stream_head(raw: &[u8]) -> Result<Option<(u16, usize, bool)>, String> {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| "the HTTP header is not text")?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| {
            let mut parts = line.split(' ');
            parts.next()?.starts_with("HTTP/1.").then(|| parts.next())?
        })
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("not an HTTP status line")?;
    let chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    });
    Ok(Some((status, split + 4, chunked)))
}

/// What an answer that is not a stream says went wrong. `raw` is what has come of it, its header included; the rest is
/// read here.
fn refusal(mut reader: impl Read, mut raw: Vec<u8>, status: u16) -> String {
    let unnamed = || format!("status {status}");
    let mut buf = [0u8; 8 * 1024];
    let mut closed = false;
    loop {
        // Whole by its framing, or else by the end of the connection: what is cut short does not parse below.
        match parse_http(&raw, closed) {
            Ok((_, body)) => {
                return serde_json::from_slice(&body)
                    .ok()
                    .and_then(|answer| error_text(&answer))
                    .unwrap_or_else(unnamed);
            }
            Err(_) if closed || raw.len() > MAX_PENDING_BYTES => return unnamed(),
            Err(_) => {}
        }
        match reader.read(&mut buf) {
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Ok(0) | Err(_) => closed = true,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
}

/// Ask for the open, again every `poll` while a node is still taking in a new block: until `own` from now while it is
/// this one, and until `peers` after that when the peer may be the one.
fn ask_until_caught_up<T>(
    own: Duration,
    peers: Duration,
    poll: Duration,
    mut ask: impl FnMut() -> Result<T, FundingError>,
) -> Result<T, FundingError> {
    let until = Instant::now() + own;
    let mut peer_until = Instant::now() + peers;
    loop {
        let refused = match ask() {
            Ok(open) => return Ok(open),
            Err(e) => e,
        };
        let now = Instant::now();
        let again = if refused.0.contains(BEHIND) {
            peer_until = now + peers;
            now < until
        } else {
            refused.0.contains(PEER_FAILED) && now < peer_until
        };
        if !again {
            return Err(refused);
        }
        std::thread::sleep(poll);
    }
}

/// Read the stream on `reader` until it ends, sending each update (or the node's error) on `to`.
fn read_updates(mut reader: impl Read, to: Sender<Result<Value, StreamEnd>>) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8 * 1024];
    let mut decoder: Option<UpdateDecoder> = None;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let messages = match &mut decoder {
            Some(decoder) => decoder.push(&buf[..n]).map_err(StreamEnd::Lost),
            None => {
                raw.extend_from_slice(&buf[..n]);
                match stream_head(&raw) {
                    Ok(None) if raw.len() > MAX_PENDING_BYTES => Err(StreamEnd::Lost(
                        "the node's answer has no end to its header".to_string(),
                    )),
                    Ok(None) => continue,
                    Ok(Some((status, body, chunked))) => {
                        if status != 200 || !chunked {
                            let why = refusal(reader, raw, status);
                            let _ = to.send(Err(StreamEnd::Refused(why)));
                            return;
                        }
                        let mut fresh = UpdateDecoder::default();
                        let out = fresh.push(&raw[body..]).map_err(StreamEnd::Lost);
                        decoder = Some(fresh);
                        out
                    }
                    Err(e) => Err(StreamEnd::Lost(e)),
                }
            }
        };
        match messages {
            Ok(messages) => {
                for message in messages {
                    if to.send(update(message)).is_err() {
                        return;
                    }
                }
            }
            Err(e) => {
                let _ = to.send(Err(e));
                return;
            }
        }
        if decoder.as_ref().is_some_and(UpdateDecoder::ended) {
            break;
        }
    }
    let _ = to.send(Err(StreamEnd::Lost(
        "the node ended the open's stream".into(),
    )));
}

impl Lnd {
    /// Drop the channel that waits at `funding` for its funding transaction, once that transaction can never confirm:
    /// `false` when none waits there. The caller knows that it cannot: it never went out and nobody is left who could
    /// send it (the program that opened the channel was stopped first), or another transaction that spends one of its
    /// inputs is buried deep enough. A channel that is open, or closing, is never dropped: that would lose its coins.
    ///
    /// LND lists a channel only once its peer has signed. So `false` is not the last word on an open whose peer was
    /// asked and not seen to sign: the channel can still turn up. LND does not give such an open up by itself. It ends
    /// when the peer signs or refuses, when the connection to the peer is lost, or when LND restarts. A peer that signs
    /// at all does so within seconds: go on asking, and keep what that takes, until [`FUNDING_WINDOW`] after it was
    /// asked. A channel that turns up even later holds no coins, and can be dropped the same way.
    ///
    /// The macaroon has to allow `uri:/lnrpc.Lightning/PendingChannels` besides `AbandonChannel`. The one the README
    /// bakes for `coinjoin --open-channel` does not, as that command never calls this.
    pub fn abandon_waiting(&self, funding: OutPoint) -> Result<bool, FundingError> {
        let pending = self.call("GET", "/v1/channels/pending", None)?;
        if !waits_to_open(&pending, funding)? {
            return Ok(false);
        }
        self.abandon_at(funding)
    }

    /// Ask the node for the list that [`Lnd::abandon_waiting`] goes by, and nothing more. For the start of a program
    /// that will call that when something has gone wrong: a macaroon that does not allow it shows now, not then.
    pub fn may_list_waiting(&self) -> Result<(), FundingError> {
        let pending = self.call("GET", "/v1/channels/pending", None)?;
        waits_to_open(&pending, OutPoint::null()).map(|_| ())
    }

    /// Drop the node's pending channel at `funding`, whose transaction never went out: `false` when the node holds
    /// none there.
    fn abandon_at(&self, funding: OutPoint) -> Result<bool, FundingError> {
        let dropped = self.call(
            "DELETE",
            &format!(
                "/v1/channels/abandon/{}/{}?i_know_what_i_am_doing=true",
                funding.txid, funding.vout
            ),
            None,
        );
        match dropped {
            Ok(_) => Ok(true),
            Err(e) if e.0.contains(NO_SUCH_CHANNEL) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// Whether `pending`, LND's list of pending channels, has one at `funding` that waits for its funding transaction.
fn waits_to_open(pending: &Value, funding: OutPoint) -> Result<bool, FundingError> {
    let opening = pending
        .get("pending_open_channels")
        .and_then(Value::as_array)
        .ok_or_else(|| funding_fail("the node's list of pending channels has no list of opens"))?;
    for open in opening {
        let point: OutPoint = open
            .pointer("/channel/channel_point")
            .and_then(Value::as_str)
            .and_then(|point| point.parse().ok())
            .ok_or_else(|| {
                funding_fail(
                    "the node lists a pending channel without an outpoint that can be read",
                )
            })?;
        if point == funding {
            return Ok(true);
        }
    }
    Ok(false)
}

/// An open on an LND node, waiting for its funding transaction.
pub struct LndPending {
    lnd: Lnd,
    pending_id: [u8; 32],
    script: ScriptBuf,
    capacity_sat: u64,
    updates: Receiver<Result<Value, StreamEnd>>,
    socket: TcpStream,
    reader: Option<JoinHandle<()>>,
    deadline: Instant,
    verified: bool,
    /// The funding outpoint, once `psbt_verify` has been sent: from then on the node may go on with the open
    /// whatever the call answered.
    handed: Option<OutPoint>,
    /// Where the node says it holds the channel pending, when that is not `handed`: the open to let go.
    elsewhere: Option<OutPoint>,
    /// How the open's stream ended, once it has: nothing more comes on it.
    ended: Option<StreamEnd>,
}

impl std::fmt::Debug for LndPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LndPending")
            .field("capacity_sat", &self.capacity_sat)
            .field("verified", &self.verified)
            .finish_non_exhaustive()
    }
}

impl Drop for LndPending {
    fn drop(&mut self) {
        // Ends the stream; the reader thread then finishes on its own.
        let _ = self.socket.shutdown(Shutdown::Both);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

impl LndPending {
    fn id(&self) -> String {
        STANDARD.encode(self.pending_id)
    }

    /// Drop the channel the node said is pending at `at`, tried again for a while when the node is away for a moment.
    fn abandon_pending(&self, at: OutPoint) -> Result<Option<OutPoint>, FundingError> {
        let by = Instant::now() + SETTLE_WINDOW;
        drop_if_pending(at, true, by, SETTLE_POLL, |at| self.lnd.abandon_at(at))
    }

    /// The next update, or an error once `until` has passed.
    fn next_update(&mut self, until: Instant) -> Result<Value, FundingError> {
        let left = until.saturating_duration_since(Instant::now());
        match self.updates.recv_timeout(left) {
            Ok(Ok(update)) => Ok(update),
            Ok(Err(end)) => {
                let why = funding_fail(format!("the node: {end}"));
                self.ended = Some(end);
                Err(why)
            }
            Err(RecvTimeoutError::Timeout) => Err(funding_fail("the node did not answer in time")),
            Err(RecvTimeoutError::Disconnected) => Err(funding_fail("the node's stream is gone")),
        }
    }
}

/// The PSBT the node verifies: the unsigned transaction with every input's spent output, nothing signed.
pub fn unsigned_psbt(unsigned: &Transaction, prevouts: &[TxOut]) -> Result<Psbt, FundingError> {
    if prevouts.len() != unsigned.input.len() {
        return Err(funding_fail("an output spent is missing for an input"));
    }
    // A txid that a signature could change would make the channel's commitment worthless.
    if !prevouts
        .iter()
        .all(|out| out.script_pubkey.is_witness_program())
    {
        return Err(funding_fail("every input must be segwit"));
    }
    let mut psbt = Psbt::from_unsigned_tx(unsigned.clone())
        .map_err(|e| funding_fail(format!("not an unsigned transaction: {e}")))?;
    for (input, prevout) in psbt.inputs.iter_mut().zip(prevouts) {
        input.witness_utxo = Some(prevout.clone());
    }
    Ok(psbt)
}

impl PendingChannel for LndPending {
    fn funding_script(&self) -> &Script {
        &self.script
    }

    fn capacity_sat(&self) -> u64 {
        self.capacity_sat
    }

    fn still_open(&mut self) -> Result<(), FundingError> {
        if Instant::now() >= self.deadline {
            return Err(funding_fail(
                "too late: the peer will have given up the open",
            ));
        }
        loop {
            match self.updates.try_recv() {
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => {
                    return Err(funding_fail("the node's stream is gone"));
                }
                Ok(Err(end)) => {
                    let why = funding_fail(format!("the node gave the open up: {end}"));
                    self.ended = Some(end);
                    return Err(why);
                }
                // The node has no transaction yet: whatever else it says, the channel is not pending.
                Ok(Ok(_)) => {}
            }
        }
    }

    fn verify(&mut self, unsigned: &Transaction, prevouts: &[TxOut]) -> Result<(), FundingError> {
        if self.verified {
            return Err(funding_fail("already verified"));
        }
        let paying = unsigned
            .output
            .iter()
            .filter(|out| out.script_pubkey == self.script)
            .collect::<Vec<_>>();
        if paying.len() != 1 || paying[0].value.to_sat() != self.capacity_sat {
            return Err(funding_fail(
                "the transaction must pay the funding output exactly once, with the capacity",
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(funding_fail(
                "too late: the peer will have given up the open",
            ));
        }
        let psbt = unsigned_psbt(unsigned, prevouts)?;
        // Every input is segwit (above), so this is the txid the signed transaction will have.
        let vout = unsigned
            .output
            .iter()
            .position(|out| out.script_pubkey == self.script)
            .ok_or_else(|| funding_fail("the transaction does not pay the funding output"))?;
        self.handed = Some(OutPoint {
            txid: unsigned.compute_txid(),
            vout: u32::try_from(vout).map_err(|_| funding_fail("too many outputs"))?,
        });
        self.lnd.call(
            "POST",
            "/v1/funding/step",
            Some(&json!({"psbt_verify": {
                "pending_chan_id": self.id(),
                "funded_psbt": STANDARD.encode(psbt.serialize()),
                "skip_finalize": true,
            }})),
        )?;
        // The peer's signature on the first commitment is in when the node calls the channel pending. That
        // signature is only worth something for the output the round pays, so the node must name the same one.
        loop {
            let update = self.next_update(self.deadline)?;
            match pending_at(&update) {
                None => {}
                Some(Ok(at)) if Some(at) == self.handed => {
                    self.verified = true;
                    return Ok(());
                }
                Some(Ok(at)) => {
                    self.elsewhere = Some(at);
                    return Err(funding_fail(format!(
                        "the node holds the channel pending at {at}, not at the output this round pays"
                    )));
                }
                Some(Err(e)) => {
                    // It is pending somewhere: where the transaction handed over pays, as far as is known.
                    self.elsewhere = self.handed;
                    return Err(e);
                }
            }
        }
    }

    fn funding(&self) -> Option<OutPoint> {
        self.handed.filter(|_| self.verified)
    }

    fn cancel(self: Box<Self>) -> Result<Option<OutPoint>, FundingError> {
        if self.verified {
            return Err(funding_fail(
                "the peer has signed: abandon the channel instead",
            ));
        }
        let shim_cancel = || {
            self.lnd.call(
                "POST",
                "/v1/funding/step",
                Some(&json!({"shim_cancel": {"pending_chan_id": self.id()}})),
            )
        };
        // The node already said that the channel is pending, though not where it had to be.
        if let Some(at) = self.elsewhere {
            return self.abandon_pending(at).map_err(|e| {
                funding_fail(format!(
                    "the node holds a pending channel at {at} and did not abandon it ({e}): abandon it; its \
                     transaction was never signed"
                ))
            });
        }
        let Some(funding) = self.handed else {
            // An open the node has given up itself leaves nothing to cancel.
            if !matches!(self.ended, Some(StreamEnd::Refused(_))) {
                shim_cancel()?;
            }
            return Ok(None);
        };
        let_go(
            funding,
            &self.updates,
            self.ended.as_ref(),
            (SETTLE_WINDOW, SETTLE_POLL),
            || {
                let _ = shim_cancel();
            },
            |at| self.lnd.abandon_at(at),
        )
    }

    fn abandon(self: Box<Self>) -> Result<(), FundingError> {
        let funding = self
            .funding()
            .ok_or_else(|| funding_fail("not verified: cancel the open instead"))?;
        // A channel the node no longer holds is let go already.
        self.abandon_pending(funding).map(|_| ())
    }
}

impl ChannelFunder for Lnd {
    fn open_pending(
        &self,
        request: &OpenRequest,
        network: Network,
    ) -> Result<Box<dyn PendingChannel>, FundingError> {
        if request.announce && request.kind == ChannelKind::Taproot {
            return Err(funding_fail(
                "a taproot channel cannot be announced: an announced channel is an anchors channel",
            ));
        }
        let peer = request.peer.serialize();
        if let Some(address) = &request.peer_address {
            let connected = self.call(
                "POST",
                "/v1/peers",
                Some(
                    &json!({"addr": {"pubkey": peer.to_lower_hex_string(), "host": address},
                             "perm": false, "timeout": "30"}),
                ),
            );
            if let Err(e) = connected
                && !e.0.contains("already connected")
            {
                return Err(e.into());
            }
        }
        if request.announce {
            let balance = self.call("GET", "/v1/balance/blockchain", None)?;
            if let Some((need, have)) = reserve_shortfall(&balance)? {
                return Err(funding_fail(format!(
                    "an announced anchors channel needs {need} sat in the node's own wallet once it is open \
                     ({ANCHOR_RESERVE_PER_CHANNEL_SAT} sat per announced anchors channel, at most \
                     {ANCHOR_RESERVE_MAX_SAT}), kept to fee-bump their closes; it holds {have}: send it at \
                     least {} sat first",
                    need - have
                )));
            }
        }
        ask_until_caught_up(CATCH_UP, PEER_CATCH_UP, CATCH_UP_POLL, || {
            self.ask_open(request, network)
        })
    }
}

impl Lnd {
    /// Ask the node for the open once, under a pending id of its own. An error leaves nothing of it behind.
    fn ask_open(
        &self,
        request: &OpenRequest,
        network: Network,
    ) -> Result<Box<dyn PendingChannel>, FundingError> {
        let peer = request.peer.serialize();
        let pending_id = random_bytes::<32>();
        let taproot = request.kind == ChannelKind::Taproot;
        let body = json!({
            "node_pubkey": STANDARD.encode(peer),
            "local_funding_amount": request.capacity_sat.to_string(),
            "private": !request.announce,
            "commitment_type": if taproot { "TAPROOT" } else { "ANCHORS" },
            // Without an alias, a private channel's invoices name its short channel id: its funding output.
            "scid_alias": !request.announce,
            "funding_shim": {"psbt_shim": {"pending_chan_id": STANDARD.encode(pending_id), "no_publish": true}},
        });
        let (stream, socket) = self.send("POST", "/v1/channels/stream", Some(&body), None)?;
        let (to, updates) = channel();
        let reader = std::thread::spawn(move || read_updates(stream, to));
        let mut pending = LndPending {
            lnd: self.clone(),
            pending_id,
            script: ScriptBuf::new(),
            capacity_sat: request.capacity_sat,
            updates,
            socket,
            reader: Some(reader),
            deadline: Instant::now() + FUNDING_WINDOW,
            verified: false,
            handed: None,
            elsewhere: None,
            ended: None,
        };
        match pending
            .next_update(Instant::now() + OPEN_ANSWER)
            .and_then(|first| funding_output(&first, request, network))
        {
            Ok(script) => {
                pending.script = script;
                // The peer has just accepted: its wait runs from here, not from when the node was asked.
                pending.deadline = Instant::now() + FUNDING_WINDOW;
                Ok(Box::new(pending))
            }
            // The node may still be waiting for its peer, or for us: it must not keep the open.
            Err(e) => {
                let pending: Box<dyn PendingChannel> = Box::new(pending);
                let _ = pending.cancel();
                Err(e)
            }
        }
    }
}

/// The script of the funding output the node's first update asks for, which must be the one requested.
fn funding_output(
    first: &Value,
    request: &OpenRequest,
    network: Network,
) -> Result<ScriptBuf, FundingError> {
    let fund = first
        .get("psbt_fund")
        .ok_or_else(|| funding_fail("the node did not answer with a funding output"))?;
    let amount = fund
        .get("funding_amount")
        .and_then(|v| {
            v.as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| v.as_u64())
        })
        .ok_or_else(|| funding_fail("the node named no funding amount"))?;
    let address = fund
        .get("funding_address")
        .and_then(Value::as_str)
        .ok_or_else(|| funding_fail("the node named no funding address"))?;
    let script = Address::from_str(address)
        .map_err(|_| funding_fail("the funding address is not an address"))?
        .require_network(network)
        .map_err(|_| funding_fail("the funding address is for another network"))?
        .script_pubkey();
    if amount != request.capacity_sat || !request.kind.funds(&script) {
        return Err(funding_fail(
            "the node asked for another amount or another kind of output than requested",
        ));
    }
    Ok(script)
}

#[cfg(test)]
mod tests {
    use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
    use vortex_ng_core::bitcoin::transaction::Version;
    use vortex_ng_core::bitcoin::{
        Amount, Sequence, TxIn, WPubkeyHash, WScriptHash, Witness, absolute,
    };

    use super::*;

    fn chunk(text: &str) -> String {
        format!("{:x}\r\n{text}\r\n", text.len())
    }

    #[test]
    fn stream_messages_come_whole_across_chunk_and_line_boundaries() {
        let first =
            r#"{"result":{"psbt_fund":{"funding_address":"bcrt1p","funding_amount":"1000000"}}}"#;
        let second = r#"{"result":{"chan_pending":{"txid":"AA=="}}}"#;
        let body = format!(
            "{}{}{}{}",
            chunk(&format!("{first}\n")),
            chunk(&second[..10]),
            chunk(&format!("{}\n", &second[10..])),
            "0\r\n\r\n"
        );
        // Fed one byte at a time, and all at once: the same two messages.
        for step in [1, body.len()] {
            let mut decoder = UpdateDecoder::default();
            let mut got = Vec::new();
            for piece in body.as_bytes().chunks(step) {
                got.extend(decoder.push(piece).unwrap());
            }
            assert_eq!(got.len(), 2, "step {step}");
            assert!(update(got[0].clone()).unwrap().get("psbt_fund").is_some());
            assert!(
                update(got[1].clone())
                    .unwrap()
                    .get("chan_pending")
                    .is_some()
            );
            assert!(decoder.ended());
        }
    }

    #[test]
    fn only_a_channel_that_waits_for_its_funding_is_dropped_after_a_restart() {
        let at = |byte: u8, vout: u32| OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout,
        };
        let listed = |point: OutPoint| json!({"channel": {"channel_point": point.to_string()}});
        let pending = json!({
            "pending_open_channels": [listed(at(1, 0)), listed(at(2, 3))],
            "pending_force_closing_channels": [listed(at(4, 0))],
            "waiting_close_channels": [listed(at(5, 0))],
        });
        assert!(waits_to_open(&pending, at(2, 3)).unwrap());
        // Another output of the same transaction, a channel the node does not list as pending (it is open, say), and
        // those that are closing.
        for other in [at(2, 0), at(3, 0), at(4, 0), at(5, 0)] {
            assert!(!waits_to_open(&pending, other).unwrap(), "{other}");
        }
        assert!(!waits_to_open(&json!({"pending_open_channels": []}), at(1, 0)).unwrap());
        // An answer that cannot be read is no answer: never "there is none".
        assert!(waits_to_open(&json!({}), at(1, 0)).is_err());
        assert!(waits_to_open(&json!({"pending_open_channels": [{}]}), at(1, 0)).is_err());
        let garbled = json!({"channel": {"channel_point": "not-an-outpoint"}});
        let pending = json!({"pending_open_channels": [garbled, listed(at(1, 0))]});
        assert!(waits_to_open(&pending, at(1, 0)).is_err());
    }

    #[test]
    fn a_node_error_in_the_stream_is_an_error_and_garbage_is_refused() {
        let mut decoder = UpdateDecoder::default();
        let text =
            r#"{"error":{"code":2,"message":"taproot channels must be private","details":[]}}"#;
        let got = decoder
            .push(chunk(&format!("{text}\n")).as_bytes())
            .unwrap();
        assert_eq!(
            update(got[0].clone()),
            Err(StreamEnd::Refused(
                "taproot channels must be private".into()
            ))
        );
        assert!(UpdateDecoder::default().push(b"zz\r\nhello\r\n").is_err());
        assert!(UpdateDecoder::default().push(b"5\r\nhelloXX").is_err());
        assert!(
            UpdateDecoder::default()
                .push(chunk("not json\n").as_bytes())
                .is_err()
        );
    }

    /// Hands out its pieces one read at a time, as a connection may.
    struct Pieces(std::collections::VecDeque<Vec<u8>>);

    impl Read for Pieces {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(piece) = self.0.pop_front() else {
                return Ok(0);
            };
            buf[..piece.len()].copy_from_slice(&piece);
            Ok(piece.len())
        }
    }

    #[test]
    fn a_refused_open_says_why_however_the_answer_is_framed_or_split() {
        let said = |pieces: &[&str]| {
            let (to, updates) = channel();
            let pieces = pieces.iter().map(|p| p.as_bytes().to_vec()).collect();
            read_updates(Pieces(pieces), to);
            let first = updates.recv().unwrap();
            assert!(updates.recv().is_err(), "one answer");
            first
        };
        let refused = |why: &str| Err(StreamEnd::Refused(why.to_string()));
        // LND's own answer to an open it refuses before the stream begins, its message under `error`.
        let why = "channels cannot be created before the wallet is fully synced";
        let body = format!("{{\"error\":{{\"code\":2,\"message\":\"{why}\",\"details\":[]}}}}\n");
        let head = "HTTP/1.1 500 Internal Server Error\r\n";
        let sized = format!("{head}Content-Length: {}\r\n\r\n", body.len());
        let chunks = format!("{}0\r\n\r\n", chunk(&body));
        let chunked = format!("{head}Transfer-Encoding: chunked\r\n\r\n");
        assert_eq!(said(&[&format!("{sized}{body}")]), refused(why));
        assert_eq!(said(&[&sized, &body[..20], &body[20..]]), refused(why));
        assert_eq!(said(&[&chunked, &chunks[..9], &chunks[9..]]), refused(why));
        assert_eq!(said(&[head, "\r\n", &body]), refused(why));
        // At the top level, as its other calls answer.
        assert_eq!(
            said(&[
                &format!("{head}\r\n"),
                r#"{"code":5,"message":"no such thing"}"#
            ]),
            refused("no such thing")
        );
        // A peer's reason comes after its key and the channel's id, and is not cut off.
        let long = format!(
            "remote canceled funding, possibly timed out: received funding error from {}: chan_id={}, err={PEER_FAILED}",
            "02".repeat(33),
            "07".repeat(32)
        );
        let answer = format!("{{\"error\":{{\"message\":\"{long}\"}}}}");
        assert_eq!(said(&[&format!("{head}\r\n"), &answer]), refused(&long));
        // Nor does it steer the terminal it is shown on.
        assert_eq!(
            said(&[
                &format!("{head}\r\n"),
                r#"{"error":{"message":"a\u001b[2Jb\nc"}}"#
            ]),
            refused("a [2Jb c")
        );
        // No reason, or half of one: the status is all there is.
        assert_eq!(
            said(&[&format!("{head}\r\n"), "oops"]),
            refused("status 500")
        );
        assert_eq!(said(&[&sized, &body[..20]]), refused("status 500"));
    }

    #[test]
    fn an_open_is_asked_for_again_while_a_node_takes_in_a_block() {
        let long = Duration::from_secs(20);
        // The node's answers in turn, the last one for good; how often it was asked comes back too.
        let run = |own: Duration, peers: Duration, answers: Vec<Result<u8, &str>>| {
            let mut asked = 0;
            let got = ask_until_caught_up(own, peers, Duration::ZERO, || {
                asked += 1;
                answers[(asked - 1).min(answers.len() - 1)].map_err(funding_fail)
            });
            (got.map_err(|e| e.0), asked)
        };
        let behind = "the node: channels cannot be created before the wallet is fully synced";
        let peer = "the node: remote canceled funding: err=funding failed due to internal error";
        // This node behind, then its peer, then neither.
        assert_eq!(
            run(long, long, vec![Err(behind), Err(behind), Err(peer), Ok(7)]),
            (Ok(7), 4)
        );
        // The peer's time only starts once this node has caught up.
        assert_eq!(
            run(long, Duration::ZERO, vec![Err(behind), Err(peer)]),
            (Err(peer.to_string()), 2)
        );
        // Either one for too long: its answer is the error.
        for why in [behind, peer] {
            assert_eq!(
                run(Duration::ZERO, Duration::ZERO, vec![Err(why)]),
                (Err(why.to_string()), 1)
            );
        }
        // Any other refusal stands at once.
        let full = "the node: err=Number of pending channels exceed maximum";
        assert_eq!(run(long, long, vec![Err(full)]), (Err(full.to_string()), 1));
    }

    #[test]
    fn after_a_failed_verify_the_stream_says_whether_the_open_went_on() {
        let soon = || Instant::now() + Duration::from_millis(200);
        // The peer signed although the verify was refused: the node holds the channel pending.
        let (to, updates) = channel();
        to.send(Ok(json!({"psbt_fund": {}}))).unwrap();
        to.send(Ok(json!({"chan_pending": {"txid": "AA=="}})))
            .unwrap();
        assert_eq!(settle(&updates, soon()), Settled::Pending(None));
        let (to, updates) = channel();
        let txid = STANDARD.encode([7; 32]);
        to.send(Ok(
            json!({"chan_pending": {"txid": txid, "output_index": 2}}),
        ))
        .unwrap();
        let at = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 2,
        };
        assert_eq!(settle(&updates, soon()), Settled::Pending(Some(at)));
        // The node said the open failed: nothing is pending.
        let (to, updates) = channel();
        to.send(Err(StreamEnd::Refused("funding failed".into())))
            .unwrap();
        assert_eq!(settle(&updates, soon()), Settled::Refused);
        // The stream broke, ended without a word, or stayed silent: the open may still be going on.
        let (to, updates) = channel();
        to.send(Err(StreamEnd::Lost(
            "the node ended the open's stream".into(),
        )))
        .unwrap();
        assert_eq!(settle(&updates, soon()), Settled::Unknown);
        let (to, updates) = channel::<Result<Value, StreamEnd>>();
        assert_eq!(settle(&updates, soon()), Settled::Unknown);
        drop(to);
        let (_, updates) = channel::<Result<Value, StreamEnd>>();
        assert_eq!(settle(&updates, soon()), Settled::Unknown);
    }

    #[test]
    fn an_open_that_may_have_gone_on_is_dropped_wherever_it_turns_up() {
        let at = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 2,
        };
        // The node's answers in turn, the last one for good; how often it was asked comes back too.
        let run = |settled: bool, limit: Duration, answers: Vec<Result<bool, FundingError>>| {
            let mut asked = 0;
            let got = drop_if_pending(
                at,
                settled,
                Instant::now() + limit,
                Duration::ZERO,
                |asks| {
                    assert_eq!(asks, at);
                    asked += 1;
                    answers[(asked - 1).min(answers.len() - 1)].clone()
                },
            );
            (got, asked)
        };
        let long = Duration::from_secs(20);
        // The node refused the open and holds nothing: that is the end of it, with no word to the user.
        assert_eq!(run(true, long, vec![Ok(false)]), (Ok(None), 1));
        // It holds the channel although its stream ended with an error (it was shutting down).
        assert_eq!(run(true, long, vec![Ok(true)]), (Ok(Some(at)), 1));
        // Away for a moment, then back: asked again.
        let away = || Err(funding_fail("connection refused"));
        assert_eq!(run(true, long, vec![away(), Ok(false)]), (Ok(None), 2));
        // The stream broke before the peer signed: the channel turns up a little later.
        assert_eq!(
            run(false, long, vec![Ok(false), Ok(false), Ok(true)]),
            (Ok(Some(at)), 3)
        );
        // Never sure: the last answer is why.
        for (answer, why) in [
            (Ok(false), "it holds none so far"),
            (away(), "connection refused"),
        ] {
            let (got, asked) = run(false, Duration::ZERO, vec![answer]);
            assert_eq!(got.unwrap_err().0, why);
            assert_eq!(asked, 1);
        }
    }

    #[test]
    fn an_open_whose_stream_stays_silent_is_still_asked_about_for_a_while() {
        let at = OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 2,
        };
        // How an open is let go: the outcome, how often the node was asked, and whether the shim was cancelled.
        let run =
            |ended: Option<StreamEnd>, window: u64, answers: Vec<Result<bool, FundingError>>| {
                // Silent, but not gone.
                let (to, updates) = channel();
                let (mut asked, mut cancelled) = (0, false);
                let got = let_go(
                    at,
                    &updates,
                    ended.as_ref(),
                    (Duration::from_millis(window), Duration::from_millis(1)),
                    || cancelled = true,
                    |asks| {
                        assert_eq!(asks, at);
                        asked += 1;
                        answers[(asked - 1).min(answers.len() - 1)].clone()
                    },
                );
                drop(to);
                (got, asked, cancelled)
            };
        let away = || Err(funding_fail("connection refused"));
        // The silence took a whole window; the node, away for a moment after it, has one of its own.
        assert_eq!(
            run(None, 500, vec![away(), Ok(false), Ok(true)]),
            (Ok(Some(at)), 3, true)
        );
        // Refused: there is no shim left to cancel, and holding none is the node's last word.
        let refused = || Some(StreamEnd::Refused("funding failed".into()));
        assert_eq!(run(refused(), 500, vec![Ok(false)]), (Ok(None), 1, false));
        // Never sure: the user is told where to look.
        for answer in [Ok(false), away()] {
            let (got, _, cancelled) = run(Some(StreamEnd::Lost("gone".into())), 0, vec![answer]);
            assert!(got.unwrap_err().0.contains(&at.to_string()));
            assert!(cancelled);
        }
    }

    #[test]
    fn a_pending_channel_is_where_the_node_says() {
        let bytes: [u8; 32] = std::array::from_fn(|i| i as u8);
        let text = STANDARD.encode(bytes);
        let at = |vout| OutPoint {
            txid: Txid::from_byte_array(bytes),
            vout,
        };
        let update = json!({"chan_pending": {"txid": text, "output_index": 3}});
        assert_eq!(pending_at(&update).unwrap().unwrap(), at(3));
        // A field at its default may be left out.
        let update = json!({"chan_pending": {"txid": text}});
        assert_eq!(pending_at(&update).unwrap().unwrap(), at(0));
        // Another update names none; a pending channel without a place is an error, never taken as ours.
        assert!(pending_at(&json!({"chan_open": {}})).is_none());
        for bad in [
            json!({}),
            json!({"txid": "AA=="}),
            json!({"txid": text, "output_index": -1}),
        ] {
            assert!(pending_at(&json!({"chan_pending": bad})).unwrap().is_err());
        }
    }

    #[test]
    fn the_funding_output_must_be_the_one_requested() {
        let script = ScriptBuf::new_p2wsh(&WScriptHash::all_zeros());
        let address = Address::from_script(&script, Network::Regtest)
            .unwrap()
            .to_string();
        let mut request = OpenRequest {
            peer: SecretKey::from_slice(&[7; 32])
                .unwrap()
                .public_key(&Secp256k1::new()),
            peer_address: None,
            capacity_sat: 1_000_000,
            announce: false,
            kind: ChannelKind::Anchors,
        };
        let asks = |amount: &str| json!({"psbt_fund": {"funding_address": address, "funding_amount": amount}});
        let output = |update: &Value, request: &OpenRequest, network| {
            funding_output(update, request, network)
        };
        assert_eq!(
            output(&asks("1000000"), &request, Network::Regtest).unwrap(),
            script
        );
        assert!(output(&asks("999999"), &request, Network::Regtest).is_err());
        assert!(output(&asks("1000000"), &request, Network::Bitcoin).is_err());
        assert!(output(&json!({"chan_pending": {}}), &request, Network::Regtest).is_err());
        request.kind = ChannelKind::Taproot;
        assert!(output(&asks("1000000"), &request, Network::Regtest).is_err());
    }

    #[test]
    fn an_announced_open_needs_the_anchor_reserve_in_the_nodes_own_wallet() {
        // No announced anchors channel yet and an empty wallet: the first needs 10,000 sat.
        let empty = json!({"confirmed_balance": "0", "unconfirmed_balance": "0",
                           "reserved_balance_anchor_chan": "0"});
        assert_eq!(reserve_shortfall(&empty).unwrap(), Some((10_000, 0)));
        // Three already: the fourth needs 40,000, and unconfirmed coins count, as in LND's check.
        let three = json!({"confirmed_balance": "30000", "unconfirmed_balance": "9999",
                           "reserved_balance_anchor_chan": "30000"});
        assert_eq!(reserve_shortfall(&three).unwrap(), Some((40_000, 39_999)));
        let enough = json!({"confirmed_balance": "30000", "unconfirmed_balance": "10000",
                            "reserved_balance_anchor_chan": "30000"});
        assert_eq!(reserve_shortfall(&enough).unwrap(), None);
        // At the cap, one more channel adds nothing.
        let capped = json!({"confirmed_balance": "100000", "unconfirmed_balance": "0",
                            "reserved_balance_anchor_chan": "100000"});
        assert_eq!(reserve_shortfall(&capped).unwrap(), None);
        // Only the default account counts when the answer breaks it out.
        let accounts = json!({"confirmed_balance": "500000", "unconfirmed_balance": "0",
                              "reserved_balance_anchor_chan": "0",
                              "account_balance": {"default": {"confirmed_balance": "2000",
                                                              "unconfirmed_balance": "0"}}});
        assert_eq!(reserve_shortfall(&accounts).unwrap(), Some((10_000, 2_000)));
        // An answer without the reserve is an error, never a reserve of zero.
        assert!(reserve_shortfall(&json!({"confirmed_balance": "0"})).is_err());
    }

    #[test]
    fn the_header_of_a_stream_says_whether_it_is_one() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n";
        assert_eq!(stream_head(raw).unwrap(), Some((200, raw.len() - 3, true)));
        let raw = b"HTTP/1.1 500 Internal\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(stream_head(raw).unwrap(), Some((500, raw.len() - 2, false)));
        assert_eq!(stream_head(b"HTTP/1.1 200 OK\r\n").unwrap(), None);
    }

    fn spend(prevouts: usize) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: (0..prevouts)
                .map(|i| TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([i as u8; 32]),
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::all_zeros()),
            }],
        }
    }

    fn p2wpkh(sats: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
        }
    }

    #[test]
    fn the_psbt_carries_every_spent_output_and_no_signature() {
        let tx = spend(2);
        let psbt = unsigned_psbt(&tx, &[p2wpkh(600), p2wpkh(700)]).unwrap();
        assert_eq!(psbt.unsigned_tx, tx);
        assert_eq!(
            psbt.inputs
                .iter()
                .map(|i| i.witness_utxo.as_ref().unwrap().value.to_sat())
                .collect::<Vec<_>>(),
            vec![600, 700]
        );
        assert!(
            psbt.inputs
                .iter()
                .all(|i| i.final_script_witness.is_none() && i.partial_sigs.is_empty())
        );
        // One spent output short, or one that is not segwit: refused.
        assert!(unsigned_psbt(&tx, &[p2wpkh(600)]).is_err());
        let legacy = TxOut {
            value: Amount::from_sat(700),
            script_pubkey: ScriptBuf::new_p2pkh(&vortex_ng_core::bitcoin::PubkeyHash::all_zeros()),
        };
        assert!(unsigned_psbt(&tx, &[p2wpkh(600), legacy]).is_err());
    }

    #[test]
    fn each_kind_of_channel_pays_its_own_script() {
        let p2wsh = ScriptBuf::new_p2wsh(&WScriptHash::all_zeros());
        assert!(ChannelKind::Anchors.funds(&p2wsh));
        assert!(!ChannelKind::Taproot.funds(&p2wsh));
        assert!(!ChannelKind::Anchors.funds(&p2wpkh(1).script_pubkey));
    }
}
