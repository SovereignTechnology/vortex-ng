//! Opening a session: the nick proof and the proof of work.

use std::num::NonZeroU8;

use nostr::nips::nip13::{self, SingleThreadPow};
use nostr::prelude::UnsignedEvent;
use vortex_ng_core::bitcoin::hex::{DisplayHex, FromHex};
use vortex_ng_core::bitcoin::secp256k1::{PublicKey, Secp256k1};
use vortex_ng_core::nick::{NickIdentity, nick_matches_pubkey};
use vortex_ng_core::sigmsg;

/// What the nick proof signs (the draft's `jm-bridge-open-v1` message).
pub fn open_message(
    nonce: &str,
    bridge: &nostr::key::PublicKey,
    directory: &str,
    network: &str,
    nick: &str,
    pubkey: &str,
) -> String {
    format!(
        "jm-bridge-open-v1|{nonce}|{}|{directory}|{network}|{nick}|{pubkey}",
        bridge.to_hex()
    )
}

/// `identity`'s proof for a session to `directory` on `network` through `bridge`, against `nonce`: its
/// compressed public key (hex) and the signature (base64).
pub fn prove(
    identity: &NickIdentity,
    nonce: &str,
    bridge: &nostr::key::PublicKey,
    directory: &str,
    network: &str,
) -> (String, String) {
    let pubkey = identity.public().serialize().to_lower_hex_string();
    let message = open_message(nonce, bridge, directory, network, identity.nick(), &pubkey);
    let signature = sigmsg::sign(
        &Secp256k1::signing_only(),
        message.as_bytes(),
        identity.secret(),
    );
    (pubkey, signature)
}

/// Whether `proof` shows that whoever sent it holds the key of `nick`, which is the nick of `pubkey`.
pub fn check_proof(
    nonce: &str,
    bridge: &nostr::key::PublicKey,
    directory: &str,
    network: &str,
    nick: &str,
    pubkey: &str,
    proof: &str,
) -> bool {
    let Ok(bytes) = <[u8; 33]>::from_hex(pubkey) else {
        return false;
    };
    let Ok(key) = PublicKey::from_slice(&bytes) else {
        return false;
    };
    if !nick_matches_pubkey(nick, &key) {
        return false;
    }
    let message = open_message(nonce, bridge, directory, network, nick, pubkey);
    sigmsg::verify(
        &Secp256k1::verification_only(),
        message.as_bytes(),
        proof,
        &key,
    )
}

/// `rumor` with a `nonce` tag that gives its id at least `bits` leading zero bits (NIP-13). Blocking: run it
/// off the async workers.
pub fn mine(rumor: UnsignedEvent, bits: u8) -> UnsignedEvent {
    match NonZeroU8::new(bits) {
        None => rumor,
        Some(bits) => match rumor.mine(&SingleThreadPow, bits) {
            Ok(mined) => mined,
            Err(never) => match never {},
        },
    }
}

/// How many leading zero bits `rumor`'s id has, computed here (an id the rumor carries is not trusted).
pub fn work(rumor: &UnsignedEvent) -> u8 {
    nip13::get_leading_zero_bits(rumor.compute_id().as_bytes())
}
