//! The test vectors of `docs/jmp/jmp-draft-onion-bridge.md`, kept in
//! `docs/jmp/test-vectors/jmp-draft-onion-bridge.json`: an `open` from fixed keys, with its nick proof and its proof
//! of work, and the frames of a handshake with nick authentication (JMP-0005) carried through a session. This
//! computes every value from the file's inputs and checks it against the file's; if one changes, the file must
//! change with it.

// A test: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nostr::prelude::{Keys, SecretKey as NostrSecret};
use serde_json::json;
use vortex_ng_bridge::admit::{OpenTerms, check_proof, mine, open_message, prove, work};
use vortex_ng_bridge::frame::{Body, Frame};
use vortex_ng_bridge::link::frame_rumor;
use vortex_ng_core::bitcoin::hashes::{Hash, sha256};
use vortex_ng_core::bitcoin::hex::{DisplayHex, FromHex};
use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_core::sigmsg;
use vortex_ng_onion::wire::{
    DN_HANDSHAKE, HANDSHAKE, NICK_AUTH_CHALLENGE, NICK_AUTH_PROOF, NICK_AUTH_RESULT,
    client_handshake, directory_id, nick_auth_message, read_directory_hello,
};

/// The vectors' file: two lists of name and value pairs, `inputs` and `vectors`.
const FILE: &str = include_str!("../../../docs/jmp/test-vectors/jmp-draft-onion-bridge.json");

/// One of the file's lists, in order.
fn pairs(file: &serde_json::Value, list: &str) -> Vec<(String, String)> {
    file[list]
        .as_array()
        .unwrap_or_else(|| panic!("no list {list}"))
        .iter()
        .map(|pair| match pair.as_array().map(Vec::as_slice) {
            Some([name, value]) => (
                name.as_str().expect("a name").to_string(),
                value.as_str().expect("a value").to_string(),
            ),
            _ => panic!("{pair} is not a name and a value"),
        })
        .collect()
}

/// The input of that name.
fn input<'a>(inputs: &'a [(String, String)], name: &str) -> &'a str {
    inputs
        .iter()
        .find(|(input, _)| input == name)
        .map(|(_, value)| value.as_str())
        .unwrap_or_else(|| panic!("no input {name}"))
}

fn secret(inputs: &[(String, String)], name: &str) -> [u8; 32] {
    <[u8; 32]>::from_hex(input(inputs, name)).unwrap()
}

fn nostr_keys(secret: [u8; 32]) -> Keys {
    Keys::new(NostrSecret::from_slice(&secret).unwrap())
}

#[test]
fn the_drafts_vectors_hold() {
    let mut got: Vec<(&'static str, String)> = Vec::new();
    let file: serde_json::Value = serde_json::from_str(FILE).unwrap();
    let inputs = pairs(&file, "inputs");
    let session = input(&inputs, "session");
    let dated: u64 = input(&inputs, "created_at").parse().unwrap();
    let location = input(&inputs, "directory");
    let (onion, port) = location.rsplit_once(':').expect("a host and a port");
    let port: u16 = port.parse().unwrap();
    let network = input(&inputs, "network");
    let relay = input(&inputs, "relay");
    let bits: u8 = input(&inputs, "work bits").parse().unwrap();
    let asked = input(&inputs, "challenge");
    let identity =
        NickIdentity::from_secret(SecretKey::from_slice(&secret(&inputs, "nick secret")).unwrap());
    let tunnel = nostr_keys(secret(&inputs, "tunnel secret"));
    let bridge = nostr_keys(secret(&inputs, "bridge secret"));
    got.push(("nick", identity.nick().to_string()));
    got.push(("tunnel key", tunnel.public_key().to_hex()));
    got.push(("bridge key", bridge.public_key().to_hex()));

    // The `open`: its nick proof, its frame, and its rumor with the work done.
    let tunnel_key = tunnel.public_key();
    let bridge_key = bridge.public_key();
    let terms = OpenTerms {
        tunnel: &tunnel_key,
        session,
        dated,
        bridge: &bridge_key,
        directory: location,
        network,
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
        session,
        0,
        Body::Open {
            relays: vec![relay.to_string()],
            directory: location.to_string(),
            network: network.to_string(),
            nick: identity.nick().to_string(),
            pubkey: pubkey.clone(),
            proof,
            admission: "pow".to_string(),
        },
    );
    let rumor = mine(frame_rumor(&tunnel, &bridge_key, &open, dated), bits);
    assert!(work(&rumor) >= bits);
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
    let handshake = client_handshake(identity.nick(), network, &["ping", "nick_auth"], None);
    let directory = NickIdentity::from_secret(
        SecretKey::from_slice(&secret(&inputs, "directory nick secret")).unwrap(),
    );
    let hello = json!({
        "app-name": "joinmarket", "directory": true, "proto-ver-min": 5, "proto-ver-max": 5,
        "features": {"nick_auth": true, "ping": true}, "accepted": true, "nick": directory.nick(),
        "network": network, "motd": "a directory",
    })
    .to_string();
    read_directory_hello(&hello, network).unwrap();
    let id = directory_id(onion, port).unwrap();
    let challenge = json!({ "challenge": asked, "directory-id": id }).to_string();
    let message = nick_auth_message(asked, &id, &handshake, identity.nick(), &pubkey);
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
            session,
            n,
            Body::Wire {
                kind,
                line: line.to_string(),
                more: false,
            },
        )
        .encode()
    };
    got.push(("bridge 0", Frame::new(session, 0, Body::Opened).encode()));
    got.push(("client 1", wire(1, HANDSHAKE, &handshake)));
    got.push(("bridge 1", wire(1, DN_HANDSHAKE, &hello)));
    got.push(("bridge 2", wire(2, NICK_AUTH_CHALLENGE, &challenge)));
    got.push(("client 2", wire(2, NICK_AUTH_PROOF, &answer)));
    got.push(("bridge 3", wire(3, NICK_AUTH_RESULT, &verdict)));

    let expected = pairs(&file, "vectors");
    let table: String = got
        .iter()
        .map(|(name, value)| format!("    {},\n", json!([name, value])))
        .collect();
    let same = expected.len() == got.len()
        && expected
            .iter()
            .zip(&got)
            .all(|((name, value), (got_name, got_value))| name == got_name && value == got_value);
    assert!(
        same,
        "the vectors differ from the file's; they are now:\n{table}"
    );
}
