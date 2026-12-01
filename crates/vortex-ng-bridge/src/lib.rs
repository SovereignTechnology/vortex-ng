//! JoinMarket's onion directory channel carried over Nostr to a bridge (`docs/jmp/jmp-draft-onion-bridge.md`,
//! issue #48).
//!
//! A peer that cannot reach Tor runs the ordinary onion channel ([`vortex_ng_onion::OnionChannel`]) with a
//! [`tunnel::BridgeTunnel`] as its way to the directories: each wire message goes, unchanged, inside a NIP-59
//! gift wrap (a rumor of kind 21404, sealed by a per-session tunnel key) to a bridge, which holds one
//! directory connection per bridged nick and passes the messages through ([`service::Bridge`]). The peer
//! keeps its nick key: it writes its own handshake, answers the directory's nick authentication itself and
//! signs its lines for `onion-network`, so the bridge cannot speak for it.
//!
//! The bridge passes only what the draft allows: the client's handshake (a peer, this session's nick, this
//! network, `NOT-SERVING-ONION`), one nick-authentication proof after a challenge, and private and public
//! lines in the session's own nick; from the directory, private and public lines, its handshake and the
//! nick-authentication challenge and result. It answers the directory's pings itself and never forwards peer
//! lists. It opens a session only for a directory it announced, answers only on its own relays, asks for
//! proof of work (NIP-13) on `open`, and enforces the limits it announces.
//!
//! The bridge sees what a directory sees about its clients' nicks, plus their relay sets and the timing of
//! their Nostr traffic; it does not see their IP addresses, and the encrypted steps of a round stay
//! encrypted end to end.

pub mod admit;
pub mod announce;
pub mod frame;
pub mod link;
pub mod service;
pub mod tunnel;

#[cfg(test)]
mod tests;

use std::time::Duration;

/// The longest a client stays silent: it sends `keepalive` when it has nothing else.
pub const KEEPALIVE: Duration = Duration::from_secs(45);
/// How long the bridge waits for a frame before closing a session (`idle`).
pub const IDLE: Duration = Duration::from_secs(180);
/// How long either end waits for a missing frame (`gap`).
pub const GAP_WAIT: Duration = Duration::from_secs(30);
/// The longest a session lasts.
pub const MAX_SESSION: Duration = Duration::from_secs(24 * 3_600);

/// What a bridge enforces, and announces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Sessions open or being opened, in total.
    pub sessions: usize,
    /// Sessions per directory.
    pub per_directory: usize,
    /// Sessions waiting for `open` (not announced).
    pub pending: usize,
    /// Lines a session's client may send per minute (bursts of twice that).
    pub lines_per_min: u32,
    /// Bytes a session's client may send per minute (bursts of twice that).
    pub bytes_per_min: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            sessions: 200,
            per_directory: 100,
            pending: 32,
            lines_per_min: 120,
            bytes_per_min: 200_000,
        }
    }
}

impl Limits {
    /// As in the `limits` tag: `name=value` pairs.
    pub fn to_parts(self) -> Vec<String> {
        vec![
            format!("sessions={}", self.sessions),
            format!("per_directory={}", self.per_directory),
            format!("lines_per_min={}", self.lines_per_min),
            format!("bytes_per_min={}", self.bytes_per_min),
        ]
    }

    /// From the `limits` tag. `sessions`, `lines_per_min` and `bytes_per_min` are required;
    /// `per_directory` defaults to `sessions`; unknown names are ignored.
    pub fn from_parts<S: AsRef<str>>(parts: &[S]) -> Option<Limits> {
        let mut limits = Limits {
            sessions: 0,
            per_directory: usize::MAX,
            pending: Limits::default().pending,
            lines_per_min: 0,
            bytes_per_min: 0,
        };
        for part in parts {
            let (name, value) = part.as_ref().split_once('=')?;
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            match name {
                "sessions" => limits.sessions = value.parse().ok()?,
                "per_directory" => limits.per_directory = value.parse().ok()?,
                "lines_per_min" => limits.lines_per_min = value.parse().ok()?,
                "bytes_per_min" => limits.bytes_per_min = value.parse().ok()?,
                _ => {}
            }
        }
        if limits.per_directory == usize::MAX {
            limits.per_directory = limits.sessions;
        }
        let complete = limits.sessions > 0 && limits.lines_per_min > 0 && limits.bytes_per_min > 0;
        complete.then_some(limits)
    }
}
