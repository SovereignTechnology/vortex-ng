//! The bridge announcement (kind 31404): which directories a bridge reaches, where it reads, what it costs
//! and what it allows.

use nostr::nips::nip19::{FromBech32, Nip19Profile, ToBech32};
use nostr::prelude::{Event, EventBuilder, FinalizeEvent, Keys, Kind, RelayUrl, Tag, Timestamp};

use crate::Limits;
use crate::frame::{Admission, KIND_ANNOUNCE};

/// Longest an announcement may stay valid, seconds (seven days).
pub const MAX_ANNOUNCE_TTL: u64 = 7 * 24 * 3_600;
/// Most relays an announcement names.
pub const MAX_ANNOUNCE_RELAYS: usize = 5;
/// Most directories an announcement names.
pub const MAX_ANNOUNCE_DIRECTORIES: usize = 32;

/// A bridge as a client names it: the bridge key and the relays where its announcement is found, written as a
/// NIP-19 `nprofile`. A bridge prints its own when it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeAddress {
    /// The bridge key.
    pub bridge: nostr::key::PublicKey,
    /// Where its announcement is found: one to five `ws://` or `wss://` URLs.
    pub relays: Vec<String>,
}

impl BridgeAddress {
    /// From an `nprofile` with one to five relays, each a `ws://` or `wss://` URL.
    pub fn parse(text: &str) -> Option<BridgeAddress> {
        let profile = Nip19Profile::from_bech32(text.trim()).ok()?;
        let relays: Vec<String> = profile
            .relays
            .iter()
            .map(|relay| relay.as_str_without_trailing_slash().to_string())
            .collect();
        let usable = !relays.is_empty()
            && relays.len() <= MAX_ANNOUNCE_RELAYS
            && relays.iter().all(|r| vortex_ng_nostr::valid_relay_url(r));
        usable.then_some(BridgeAddress {
            bridge: profile.public_key,
            relays,
        })
    }

    /// As an `nprofile`, which [`BridgeAddress::parse`] reads back: one to five relays, each a `ws://` or
    /// `wss://` URL.
    pub fn to_nprofile(&self) -> Result<String, String> {
        if self.relays.is_empty() || self.relays.len() > MAX_ANNOUNCE_RELAYS {
            return Err(format!(
                "a bridge address names one to {MAX_ANNOUNCE_RELAYS} relays"
            ));
        }
        if let Some(relay) = self
            .relays
            .iter()
            .find(|relay| !vortex_ng_nostr::valid_relay_url(relay))
        {
            return Err(format!("{relay}: not a ws:// or wss:// relay URL"));
        }
        let relays = self
            .relays
            .iter()
            .map(|relay| RelayUrl::parse(relay).map_err(|e| format!("{relay}: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        Nip19Profile::new(self.bridge, relays)
            .to_bech32()
            .map_err(|e| e.to_string())
    }
}

/// A directory as an announcement names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncedDirectory {
    /// Its location string, `host:port`, exactly as a client names it in `hello`.
    pub location: String,
    /// The identity its nick-authentication challenges name (JMP-0005), if it uses one.
    pub id: Option<String>,
}

/// What a bridge announces for one network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    /// The bridge key.
    pub bridge: nostr::key::PublicKey,
    /// The network (the `d` tag).
    pub network: String,
    /// The directories it reaches, and only those.
    pub directories: Vec<AnnouncedDirectory>,
    /// Where it reads frames addressed to it.
    pub relays: Vec<String>,
    /// What a session costs.
    pub admission: Admission,
    /// What it enforces.
    pub limits: Limits,
    /// When the announcement expires, Unix seconds.
    pub expires: u64,
}

fn tag(parts: &[&str]) -> Result<Tag, String> {
    Tag::parse(parts.to_vec()).map_err(|e| e.to_string())
}

/// The announcement event for `announcement` (its `bridge` must be `keys`' public key), dated `now`.
pub fn announcement_event(
    keys: &Keys,
    announcement: &Announcement,
    now: u64,
) -> Result<Event, String> {
    if announcement.bridge != keys.public_key() {
        return Err("an announcement signed by another key than the bridge's".into());
    }
    if announcement.expires <= now || announcement.expires > now + MAX_ANNOUNCE_TTL {
        return Err("an announcement expires within seven days".into());
    }
    let mut tags = vec![tag(&["d", &announcement.network])?];
    for directory in &announcement.directories {
        let mut parts = vec!["directory", directory.location.as_str()];
        if let Some(id) = &directory.id {
            parts.push(id);
        }
        tags.push(tag(&parts)?);
    }
    for relay in &announcement.relays {
        tags.push(tag(&["relay", relay])?);
    }
    let admission = announcement.admission.to_parts();
    let mut parts = vec!["admission"];
    parts.extend(admission.iter().map(String::as_str));
    tags.push(tag(&parts)?);
    let limits = announcement.limits.to_parts();
    let mut parts = vec!["limits"];
    parts.extend(limits.iter().map(String::as_str));
    tags.push(tag(&parts)?);
    tags.push(Tag::expiration(Timestamp::from_secs(announcement.expires)));
    EventBuilder::new(Kind::Custom(KIND_ANNOUNCE), "")
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(now))
        .finalize(keys)
        .map_err(|e| e.to_string())
}

/// Read an announcement for `network`, at `now`: signed, unexpired, and complete.
pub fn read_announcement(
    event: &Event,
    network: &str,
    now: u64,
) -> Result<Announcement, &'static str> {
    if event.kind != Kind::Custom(KIND_ANNOUNCE) {
        return Err("not a bridge announcement");
    }
    event.verify().map_err(|_| "a bad signature")?;
    let mut d = None;
    let mut directories = Vec::new();
    let mut relays = Vec::new();
    let mut admission = None;
    let mut limits = None;
    let mut expires = None;
    for tag in event.tags.iter() {
        let parts = tag.as_slice();
        match parts {
            [name, value] if name == "d" => d = Some(value.as_str()),
            [name, location] if name == "directory" => directories.push(AnnouncedDirectory {
                location: location.clone(),
                id: None,
            }),
            [name, location, id] if name == "directory" => directories.push(AnnouncedDirectory {
                location: location.clone(),
                id: Some(id.clone()),
            }),
            [name, relay] if name == "relay" => {
                if vortex_ng_nostr::valid_relay_url(relay) {
                    relays.push(relay.clone());
                }
            }
            [name, rest @ ..] if name == "admission" => admission = Admission::from_parts(rest),
            [name, rest @ ..] if name == "limits" => limits = Limits::from_parts(rest),
            [name, value] if name == "expiration" => expires = value.parse::<u64>().ok(),
            _ => {}
        }
    }
    if d != Some(network) {
        return Err("another network");
    }
    let expires = expires.ok_or("no expiration")?;
    if expires <= now || expires > now + MAX_ANNOUNCE_TTL + 3_600 {
        return Err("expired, or expiring too far ahead");
    }
    if directories.is_empty() || directories.len() > MAX_ANNOUNCE_DIRECTORIES {
        return Err("no directory, or too many");
    }
    if relays.is_empty() || relays.len() > MAX_ANNOUNCE_RELAYS {
        return Err("no relay, or too many");
    }
    Ok(Announcement {
        bridge: event.pubkey,
        network: network.to_string(),
        directories,
        relays,
        admission: admission.ok_or("no admission")?,
        limits: limits.ok_or("no limits")?,
        expires,
    })
}
