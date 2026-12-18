//! The test vectors of `docs/jmp/jmp-draft-onion-bridge.md`: an `open` from fixed keys, with its nick proof and
//! its proof of work, and the frames of a handshake with nick authentication (JMP-0005) carried through a
//! session. Every value here is printed in the draft; if one changes, the draft must change with it.

// A test: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nostr::prelude::{Keys, SecretKey as NostrSecret};
use serde_json::json;
use vortex_ng_bridge::admit::{OpenTerms, check_proof, mine, open_message, prove, work};
use vortex_ng_bridge::frame::{Body, Frame};
use vortex_ng_bridge::link::frame_rumor;
use vortex_ng_core::bitcoin::hashes::{Hash, sha256};
use vortex_ng_core::bitcoin::hex::DisplayHex;
use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_core::sigmsg;
use vortex_ng_onion::wire::{
    DN_HANDSHAKE, HANDSHAKE, NICK_AUTH_CHALLENGE, NICK_AUTH_PROOF, NICK_AUTH_RESULT,
    client_handshake, directory_id, nick_auth_message, read_directory_hello,
};

/// The inputs, as the draft lists them.
const NICK_SECRET: [u8; 32] = [0x11; 32];
const TUNNEL_SECRET: [u8; 32] = [0x22; 32];
const BRIDGE_SECRET: [u8; 32] = [0x33; 32];
const DIRECTORY_SECRET: [u8; 32] = [0x44; 32];
const SESSION: &str = "00112233445566778899aabbccddeeff";
const DATED: u64 = 1_766_000_000;
const ONION: &str = "bridgevectorsbridgevectorsbridgevectorsbridgevectorsaaaa.onion";
const PORT: u16 = 5222;
const NETWORK: &str = "mainnet";
const RELAY: &str = "wss://relay.example";
const BITS: u8 = 8;
const CHALLENGE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// The values the inputs give, in the order the draft lists them.
const EXPECTED: &[(&str, &str)] = &[
    ("nick", "J52N8GdNkKtMA6TW"),
    (
        "tunnel key",
        "466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27",
    ),
    (
        "bridge key",
        "3c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1",
    ),
    (
        "nick pubkey",
        "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
    ),
    (
        "open message",
        "jm-bridge-open-v2|466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27|00112233445566778899aabbccddeeff|1766000000|3c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1|bridgevectorsbridgevectorsbridgevectorsbridgevectorsaaaa.onion:5222|mainnet|J52N8GdNkKtMA6TW|034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
    ),
    (
        "open proof",
        "MEUCIQDXTmitLs5U6zRXo106Sdv23wJsfHEiyDcGRJyjPaBHDAIgc+4cXBiVZ1YXjmsKvJ6XddUMJWTQaq9VI+OrrrmWWuE=",
    ),
    (
        "open frame",
        "{\"admission\":\"pow\",\"directory\":\"bridgevectorsbridgevectorsbridgevectorsbridgevectorsaaaa.onion:5222\",\"frame\":\"open\",\"n\":0,\"network\":\"mainnet\",\"nick\":\"J52N8GdNkKtMA6TW\",\"proof\":\"MEUCIQDXTmitLs5U6zRXo106Sdv23wJsfHEiyDcGRJyjPaBHDAIgc+4cXBiVZ1YXjmsKvJ6XddUMJWTQaq9VI+OrrrmWWuE=\",\"pubkey\":\"034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa\",\"relays\":[\"wss://relay.example\"],\"s\":\"00112233445566778899aabbccddeeff\"}",
    ),
    ("open nonce tag", "[\"nonce\",\"486\",\"8\"]"),
    (
        "open rumor id",
        "00bf9cfe927e47d59ae2cb7d914ec246401621dcd5e5e50b37c3ab53810ed62e",
    ),
    (
        "handshake sha256",
        "15648d3accba2d6cd2f801324deeed7ad552e3ae2108f34b5d46e7291a832d48",
    ),
    (
        "nick-auth message",
        "nick-auth|0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|bridgevectorsbridgevectorsbridgevectorsbridgevectorsaaaa.onion:5222|15648d3accba2d6cd2f801324deeed7ad552e3ae2108f34b5d46e7291a832d48|J52N8GdNkKtMA6TW|034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aanick-auth-v1",
    ),
    (
        "nick-auth signature",
        "MEQCICXAKyNZeEVhFXpRubENx3vr8jlY9q1jj9G8Nvv09xilAiBjTkAkvmUrEYHdXkYtn2ORfkKUvBfqGSpq9YrLy929FA==",
    ),
    (
        "bridge 0",
        "{\"frame\":\"opened\",\"n\":0,\"s\":\"00112233445566778899aabbccddeeff\"}",
    ),
    (
        "client 1",
        "{\"frame\":\"wire\",\"line\":\"{\\\"app-name\\\":\\\"joinmarket\\\",\\\"directory\\\":false,\\\"features\\\":{\\\"nick_auth\\\":true,\\\"ping\\\":true},\\\"location-string\\\":\\\"NOT-SERVING-ONION\\\",\\\"network\\\":\\\"mainnet\\\",\\\"nick\\\":\\\"J52N8GdNkKtMA6TW\\\",\\\"proto-ver\\\":5}\",\"n\":1,\"s\":\"00112233445566778899aabbccddeeff\",\"type\":793}",
    ),
    (
        "bridge 1",
        "{\"frame\":\"wire\",\"line\":\"{\\\"accepted\\\":true,\\\"app-name\\\":\\\"joinmarket\\\",\\\"directory\\\":true,\\\"features\\\":{\\\"nick_auth\\\":true,\\\"ping\\\":true},\\\"motd\\\":\\\"a directory\\\",\\\"network\\\":\\\"mainnet\\\",\\\"nick\\\":\\\"J5Dkq91ZDHXZnUbS\\\",\\\"proto-ver-max\\\":5,\\\"proto-ver-min\\\":5}\",\"n\":1,\"s\":\"00112233445566778899aabbccddeeff\",\"type\":795}",
    ),
    (
        "bridge 2",
        "{\"frame\":\"wire\",\"line\":\"{\\\"challenge\\\":\\\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\\\",\\\"directory-id\\\":\\\"bridgevectorsbridgevectorsbridgevectorsbridgevectorsaaaa.onion:5222\\\"}\",\"n\":2,\"s\":\"00112233445566778899aabbccddeeff\",\"type\":803}",
    ),
    (
        "client 2",
        "{\"frame\":\"wire\",\"line\":\"{\\\"pubkey\\\":\\\"034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa\\\",\\\"signature\\\":\\\"MEQCICXAKyNZeEVhFXpRubENx3vr8jlY9q1jj9G8Nvv09xilAiBjTkAkvmUrEYHdXkYtn2ORfkKUvBfqGSpq9YrLy929FA==\\\"}\",\"n\":2,\"s\":\"00112233445566778899aabbccddeeff\",\"type\":805}",
    ),
    (
        "bridge 3",
        "{\"frame\":\"wire\",\"line\":\"{\\\"code\\\":\\\"ok\\\",\\\"verified\\\":true}\",\"n\":3,\"s\":\"00112233445566778899aabbccddeeff\",\"type\":807}",
    ),
];

fn nostr_keys(secret: [u8; 32]) -> Keys {
    Keys::new(NostrSecret::from_slice(&secret).unwrap())
}

#[test]
fn the_drafts_vectors_hold() {
    let mut got: Vec<(&'static str, String)> = Vec::new();
    let identity = NickIdentity::from_secret(SecretKey::from_slice(&NICK_SECRET).unwrap());
    let tunnel = nostr_keys(TUNNEL_SECRET);
    let bridge = nostr_keys(BRIDGE_SECRET);
    let location = format!("{ONION}:{PORT}");
    got.push(("nick", identity.nick().to_string()));
    got.push(("tunnel key", tunnel.public_key().to_hex()));
    got.push(("bridge key", bridge.public_key().to_hex()));

    // The `open`: its nick proof, its frame, and its rumor with the work done.
    let tunnel_key = tunnel.public_key();
    let bridge_key = bridge.public_key();
    let terms = OpenTerms {
        tunnel: &tunnel_key,
        session: SESSION,
        dated: DATED,
        bridge: &bridge_key,
        directory: &location,
        network: NETWORK,
    };
    let (pubkey, proof) = prove(&identity, &terms);
    assert!(check_proof(&terms, identity.nick(), &pubkey, &proof));
    got.push(("nick pubkey", pubkey.clone()));
    got.push((
        "open message",
        open_message(&terms, identity.nick(), &pubkey),
    ));
    got.push(("open proof", proof.clone()));
    let open = Frame::new(
        SESSION,
        0,
        Body::Open {
            relays: vec![RELAY.to_string()],
            directory: location.clone(),
            network: NETWORK.to_string(),
            nick: identity.nick().to_string(),
            pubkey: pubkey.clone(),
            proof,
            admission: "pow".to_string(),
        },
    );
    let rumor = mine(frame_rumor(&tunnel, &bridge_key, &open, DATED), BITS);
    assert!(work(&rumor) >= BITS);
    assert_eq!(Frame::decode(&rumor.content).unwrap(), open);
    got.push(("open frame", rumor.content.clone()));
    let nonce = rumor
        .tags
        .iter()
        .find(|tag| tag.kind() == "nonce")
        .expect("a nonce tag")
        .as_slice()
        .to_vec();
    got.push(("open nonce tag", json!(nonce).to_string()));
    got.push(("open rumor id", rumor.compute_id().to_hex()));

    // The handshake with nick authentication, frame by frame: each `wire` line is what the client and the
    // directory wrote, unchanged.
    let handshake = client_handshake(identity.nick(), NETWORK, &["ping", "nick_auth"], None);
    let directory = NickIdentity::from_secret(SecretKey::from_slice(&DIRECTORY_SECRET).unwrap());
    let hello = json!({
        "app-name": "joinmarket", "directory": true, "proto-ver-min": 5, "proto-ver-max": 5,
        "features": {"nick_auth": true, "ping": true}, "accepted": true, "nick": directory.nick(),
        "network": NETWORK, "motd": "a directory",
    })
    .to_string();
    read_directory_hello(&hello, NETWORK).unwrap();
    let id = directory_id(ONION, PORT).unwrap();
    let challenge = json!({ "challenge": CHALLENGE, "directory-id": id }).to_string();
    let message = nick_auth_message(CHALLENGE, &id, &handshake, identity.nick(), &pubkey);
    let signature = sigmsg::sign(&Secp256k1::signing_only(), &message, identity.secret());
    assert!(sigmsg::verify(
        &Secp256k1::verification_only(),
        &message,
        &signature,
        identity.public()
    ));
    let answer = json!({ "pubkey": pubkey, "signature": signature }).to_string();
    let verdict = json!({ "code": "ok", "verified": true }).to_string();
    got.push((
        "handshake sha256",
        sha256::Hash::hash(handshake.as_bytes())
            .to_byte_array()
            .to_lower_hex_string(),
    ));
    got.push((
        "nick-auth message",
        String::from_utf8(message).expect("ASCII"),
    ));
    got.push(("nick-auth signature", signature));
    let wire = |n: u64, kind: u64, line: &str| {
        Frame::new(
            SESSION,
            n,
            Body::Wire {
                kind,
                line: line.to_string(),
                more: false,
            },
        )
        .encode()
    };
    got.push(("bridge 0", Frame::new(SESSION, 0, Body::Opened).encode()));
    got.push(("client 1", wire(1, HANDSHAKE, &handshake)));
    got.push(("bridge 1", wire(1, DN_HANDSHAKE, &hello)));
    got.push(("bridge 2", wire(2, NICK_AUTH_CHALLENGE, &challenge)));
    got.push(("client 2", wire(2, NICK_AUTH_PROOF, &answer)));
    got.push(("bridge 3", wire(3, NICK_AUTH_RESULT, &verdict)));

    let table: String = got
        .iter()
        .map(|(name, value)| format!("    ({name:?}, {value:?}),\n"))
        .collect();
    let same = EXPECTED.len() == got.len()
        && EXPECTED
            .iter()
            .zip(&got)
            .all(|((name, value), (got_name, got_value))| name == got_name && value == got_value);
    assert!(
        same,
        "the vectors differ from the draft's; they are now:\n{table}"
    );
}
