//! The Nostr message channel for the JoinMarket protocol (`docs/jmp/jmp-draft-nostr-message-channel.md`).
//!
//! This crate builds and checks the channel's events; relay I/O comes on top. Offers are kind 31402
//! addressable events, public messages kind 21402 ephemeral events, and private messages NIP-59 gift wraps
//! (kind 1059, seal kind 13) whose rumor (kind 21403) carries the unchanged JMP-0001 private-message line.
//! The nick key is the Nostr key. Seal and wrap timestamps are the current time (not randomized), since
//! these messages are read live by subscriptions filtered with `since`.

use std::net::{Ipv4Addr, Ipv6Addr};

pub mod channel;
pub mod client;
pub mod conformance;
pub mod event;
pub mod keys;
pub mod nip11;
pub mod pool;
pub mod private;
pub use vortex_ng_channel::socks;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
#[cfg(feature = "tor")]
pub use vortex_ng_channel::tor;

pub use nostr;

/// Kind of an offer event (addressable; the joinmarket-ng proof of concept's kind).
pub const KIND_OFFER: u16 = 31402;
/// Kind of a public JoinMarket message (ephemeral). Provisional until agreed with joinmarket-ng.
pub const KIND_PUBLIC: u16 = 21402;
/// Kind of the rumor that carries a private message line. Provisional until agreed with joinmarket-ng.
pub const KIND_PRIVATE: u16 = 21403;

/// Most `relay` tags an event or rumor carries (the draft's common tags: one to eight).
pub const MAX_RELAY_TAGS: usize = 8;
/// Longest URL a `relay` tag may hold, bytes.
pub const MAX_RELAY_URL: usize = 256;

/// Whether `url` may stand in a `relay` tag: a `ws://` or `wss://` URL naming a host (an optional port, path
/// and query; no user name and no fragment, which RFC 6455 does not allow), at most [`MAX_RELAY_URL`] bytes
/// of printable ASCII without spaces. The draft's size limits assume no longer tag.
pub fn valid_relay_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    url.len() <= MAX_RELAY_URL
        && url.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
        && !authority.is_empty()
        && !authority.contains('@')
        // A host as the relay client's URL parser reads it: `wss://:443` names none.
        && nostr::types::Url::parse(url).is_ok_and(|u| u.host_str().is_some_and(|h| !h.is_empty()))
}

/// Whether the relay `url` is on this machine or its own network: a loopback, private or otherwise unrouted
/// address, or a name that means something only there. Such a relay is ours to choose, never a stranger's, who
/// could make us knock on our own network with it. A name is judged as written; what it resolves to is not looked
/// up here (through Tor nothing local can be reached).
pub fn is_local_relay(url: &str) -> bool {
    let Ok(url) = nostr::types::Url::parse(url) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    let address = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(v4) = address.parse::<Ipv4Addr>() {
        return unrouted_v4(v4);
    }
    if let Ok(v6) = address.parse::<Ipv6Addr>() {
        // Only 2000::/3 is routed, and in it 2002::/16 (6to4) wraps an IPv4 address: nothing real is left there.
        let first = v6.segments()[0];
        return first & 0xe000 != 0x2000 || first == 0x2002;
    }
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    !name.contains('.')
        || [".localhost", ".local", ".internal", ".lan", ".home.arpa"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

fn unrouted_v4(address: Ipv4Addr) -> bool {
    let [a, b, ..] = address.octets();
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        // "This network"; multicast, reserved and broadcast.
        || a == 0
        || a >= 224
        // Shared address space (carrier-grade NAT, and overlay networks such as a tailnet).
        || (a == 100 && (64..128).contains(&b))
}

/// One to [`MAX_RELAY_TAGS`] relay URLs, each one [`valid_relay_url`].
fn check_relays<S: AsRef<str>>(relays: &[S]) -> Result<(), ChannelError> {
    if relays.is_empty()
        || relays.len() > MAX_RELAY_TAGS
        || !relays.iter().all(|r| valid_relay_url(r.as_ref()))
    {
        return Err(ChannelError::Invalid(
            "one to eight ws:// or wss:// relay URLs of at most 256 bytes",
        ));
    }
    Ok(())
}

/// Why an event was not built or not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelError {
    /// An argument or event field breaks the draft's rules.
    Invalid(&'static str),
    /// A signature, id or decryption failed.
    Crypto(String),
    /// The private-message line did not verify (JMP-0001 nick signature).
    Line(vortex_ng_core::line::LineError),
}

impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChannelError::Invalid(why) => write!(f, "invalid Nostr channel event: {why}"),
            ChannelError::Crypto(e) => write!(f, "Nostr crypto: {e}"),
            ChannelError::Line(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ChannelError {}

impl From<nostr::error::Error> for ChannelError {
    fn from(e: nostr::error::Error) -> Self {
        ChannelError::Crypto(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_on_our_own_network_is_told_from_one_out_there() {
        for local in [
            "ws://127.0.0.1:7777",
            "ws://127.1",
            "ws://2130706433/",
            "ws://0.0.0.0:80",
            "ws://10.0.0.1",
            "ws://172.16.0.1",
            "ws://192.168.1.1/admin?x=1",
            "ws://169.254.169.254/latest",
            "ws://100.64.0.3",
            "ws://100.127.255.255",
            "ws://224.0.0.1",
            "ws://255.255.255.255",
            "ws://[::1]:7777",
            "ws://[::]",
            "ws://[::ffff:192.168.1.1]",
            "ws://[64:ff9b::192.168.1.1]",
            "ws://[2002:c0a8:101::]",
            "ws://[fd00::1]",
            "ws://[fe80::1]",
            "ws://localhost",
            "ws://LOCALHOST.:80",
            "ws://relay.localhost",
            "ws://router",
            "wss://nas.local",
            "wss://git.hs.internal.",
        ] {
            assert!(is_local_relay(local), "{local}");
        }
        for routed in [
            "wss://relay.example",
            "wss://relay.example.:443/path",
            "ws://8.8.8.8",
            "ws://100.63.0.1",
            "ws://100.128.0.1",
            "ws://172.32.0.1",
            "wss://[2001:4860:4860::8888]",
            "ws://localhost.example",
            "ws://10.example.org",
            &format!("ws://{}.onion", "a".repeat(56)),
        ] {
            assert!(!is_local_relay(routed), "{routed}");
        }
    }
}
