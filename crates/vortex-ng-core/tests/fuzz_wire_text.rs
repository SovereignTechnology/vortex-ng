//! Fuzz target vx_core_text (run/vx-core/fuzz/PLAN.md §1): every untrusted text parser in
//! vortex-ng-core over mutated seeds and structured random lines. No external fuzz crate:
//! a deterministic xorshift corpus so `cargo test -p vortex-ng-core --test fuzz_wire_text`
//! smokes in seconds, and the same cases seed a cargo-fuzz harness later.

use bitcoin::OutPoint;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use vortex_ng_core::bond::BondProof;
use vortex_ng_core::command::{Command, Ioauth, parse_plaintext};
use vortex_ng_core::line::verify_line;
use vortex_ng_core::nick::{
    nick_from_pubkey, nick_hash_matches_pubkey_jmp0001, nick_matches_pubkey,
};
use vortex_ng_core::offer::{Offer, RelativeFee};
use vortex_ng_core::podle::{Podle, parse_commitment, parse_utxo};
use vortex_ng_core::protocol::NOSTR_HOSTID;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

const HEX: &[u8] = b"0123456789abcdef";
const ALPHABET: &[u8] = b"0123456789abcdefABCDEF.:|! -+eE_/x";
const TOKENS: &[&str] = &[
    "!fill",
    "!tbond",
    "!reloffer",
    "!absoffer",
    "!swreloffer",
    "!swabsoffer",
    "!trreloffer",
    "!trabsoffer",
    "!wshreloffer",
    "!wshabsoffer",
    "!sw0reloffer",
    "!sw0absoffer",
    "!tr0reloffer",
    "!tr0absoffer",
    "!wsh0reloffer",
    "!wsh0absoffer",
    "!push",
    "!ioauth",
    "!orderbook",
    "!cancel",
    "!pubkey",
    "!hp2",
    "!error",
    "!unknown",
    "0",
    "1",
    "00",
    "0e10",
    "-1",
    "1e-400",
    "nan",
    "inf",
    "1e999",
    "0.00025",
    "2.5e-05",
    "1E-4",
    "18446744073709551615",
    "1000",
    "5000",
    "100000",
    "-",
];

const BOND_PROOF: &str = "//8wRAIgWS6q77OqfhHxDZnx11nOfkhuJa0FwIjA2FaMrB0egSICICUtSg085/+R7eNNHfXeIn0Tm4XBEC1mkQoImw0yE4oN//8wRAIgFd3wQcCS35ZGCyTpvuBlEYn2dkX4q96dr8jYjfF3zV4CIBzrVG5x/63S8Rv8/CiA4VptLQ51f7x24sKo0mrJn0d0AlazKLMMi/WDniQFh0eHlAi9s2JB3JwufGGfqhKykglnNAAD92o50FaG40pEIIl+NZNxg2FF3Tlz45glaLYPhDOt3m6rq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqwEAAAAAuVVp";

fn rand_hex(rng: &mut Rng, max: usize) -> String {
    let n = rng.below(max + 1);
    (0..n).map(|_| HEX[rng.below(16)] as char).collect()
}

fn rand_text(rng: &mut Rng, max: usize) -> String {
    let n = rng.below(max + 1);
    (0..n)
        .map(|_| ALPHABET[rng.below(ALPHABET.len())] as char)
        .collect()
}

fn rand_line(rng: &mut Rng, fields: &[usize]) -> String {
    let mut out = String::new();
    for (i, &max) in fields.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&rand_hex(rng, max));
    }
    out
}

fn mutate(rng: &mut Rng, seed: &str) -> String {
    let mut s = seed.to_string().into_bytes();
    for _ in 0..1 + rng.below(4) {
        if s.is_empty() {
            s.push(b'x');
        }
        let i = rng.below(s.len());
        match rng.below(4) {
            0 => s[i] ^= (1 + rng.below(0x7e)) as u8,
            1 => s.insert(i, ALPHABET[rng.below(ALPHABET.len())]),
            2 => {
                s.remove(i);
            }
            _ => {
                let t = rand_text(rng, 4);
                s.splice(i..i, t.bytes());
            }
        }
    }
    String::from_utf8_lossy(&s).into_owned()
}

fn drive_utxo(s: &str) {
    if let Ok(op) = parse_utxo(s) {
        let again = format!("{}:{}", op.txid, op.vout);
        if let Ok(op2) = parse_utxo(&again) {
            assert_eq!(op, op2, "utxo {s}");
        }
    }
}

fn drive_bond(s: &str, secp: &Secp256k1<bitcoin::secp256k1::All>) {
    if let Ok(proof) = BondProof::from_base64(s) {
        assert_eq!(proof.to_base64().unwrap(), s, "bond base64 canonical");
        let _ = proof.verify_signatures(secp, "J5TestTaker", "J52TestMaker");
        let _ = proof.check_utxo(0, None, 1);
        let _ = proof.check_utxo(u32::MAX, Some(proof.script_pubkey().as_script()), 0);
    }
}

fn drive_podle(s: &str, secp: &Secp256k1<bitcoin::secp256k1::All>) {
    if let Ok(p) = Podle::parse_revelation(s) {
        let rev = p.revelation();
        assert_eq!(Podle::parse_revelation(&rev).unwrap(), p, "podle roundtrip");
        let c = p.commitment_string();
        assert_eq!(parse_commitment(&c).unwrap(), p.commitment());
        // Verification of a parsed (attacker-chosen) proof against its own commitment.
        let _ = p.verify(secp, &p.commitment(), &[0, 1, 4]);
        // A commitment from another proof is refused.
        let mut other = p.commitment();
        other[0] ^= 1;
        assert!(p.verify(secp, &other, &[0]).is_err());
    }
}

fn drive_text(s: &str, secp: &Secp256k1<bitcoin::secp256k1::All>) {
    // RelativeFee: exact text preserved; fee_for never panics.
    if let Some(fee) = RelativeFee::parse(s) {
        assert_eq!(fee.as_str(), s, "RelativeFee text preserved");
        for amount in [0u64, 1, 546, u64::MAX / 3, u64::MAX] {
            let _ = fee.fee_for(amount);
        }
    }
    // Offer / command parsers.
    let (cmd, args) = match s.split_once(' ') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    if let Some(offer) = Offer::parse(cmd, args) {
        let printed = offer.to_command();
        let stripped = printed.strip_prefix('!').unwrap_or(&printed);
        let (pc, pa) = stripped.split_once(' ').unwrap_or((stripped, ""));
        let back = Offer::parse(pc, pa);
        assert_eq!(back, Some(offer), "offer roundtrip {s:?} -> {printed:?}");
    }
    let _ = Command::parse(cmd, args);
    let _ = parse_plaintext(s);
    let _ = parse_plaintext(&format!("!{s}"));
    let _ = Ioauth::parse(s);
    // utxo strings and PoDLE revelations can be embedded in any text.
    drive_utxo(s);
    for part in s.split([' ', '|', ',', '!']) {
        drive_utxo(part);
        drive_podle(part, secp);
    }
    // Line verifier: arbitrary line bytes addressed at us (nick must match key too).
    let _ = verify_line(secp, s, NOSTR_HOSTID, "J5TestTaker");
    let _ = nick_matches_pubkey(
        s,
        &PublicKey::from_secret_key(secp, &SecretKey::from_slice(&[7u8; 32]).unwrap()),
    );
    let _ = nick_hash_matches_pubkey_jmp0001(
        s,
        &PublicKey::from_secret_key(secp, &SecretKey::from_slice(&[7u8; 32]).unwrap()),
    );
}

#[test]
fn wire_text_parsers_survive_mutated_seeds_and_structured_lines() {
    let secp = Secp256k1::new();
    let key = SecretKey::from_slice(&[9u8; 32]).unwrap();
    let pubkey = PublicKey::from_secret_key(&secp, &key);
    let nick = nick_from_pubkey(&pubkey);
    assert!(nick_matches_pubkey(&nick, &pubkey));
    // Ensure the random nick generator is stable under arbitrary strings.
    let mut rng = Rng(0x9e3779b97f4a7c15);

    // --- seed corpus: valid vectors present in the crate -------------------------------
    let podle_seed = "0000000000000000000000000000000000000000000000000000000000000001:0|031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f|0263c89959c452d2310684bc07b9f39d9f4d08a641e28e7ee0e6f69a27bc75dcbd|5f797bca5efd07117e92be82d812dac9209b5971a5488ec6a4bb2d3406ff4e26|2b155a1a8f0e1ac40c05f54f54de0ae2a1e17760fdf4c72f03d083ee1f5c96f6";
    let offer_seed = "sw0reloffer 1 1000 100000 500 0.00025";
    let io_seed = format!(
        "{}:0,{}:1 {} bc1qcj bc1qchange sig {}",
        "11".repeat(32),
        "22".repeat(32),
        pubkey.serialize().to_lower_hex_string(),
        3600
    );
    let line_seed = format!("{nick}!J5TestTaker!fill {}", "ab".repeat(32));
    let seeds = [
        podle_seed.to_string(),
        BOND_PROOF.to_string(),
        offer_seed.to_string(),
        io_seed,
        line_seed,
        "!fill ".to_string() + podle_seed,
        "!tbond ".to_string() + BOND_PROOF,
        "!reloffer 1 2 3 4 1e-400".to_string(),
        "!sw0reloffer 18446744073709551615 0 1 2 0".to_string(),
        "0e10".to_string(),
        "P".to_string() + &"ab".repeat(32),
    ];
    for s in &seeds {
        drive_text(s, &secp);
        drive_bond(s.trim_start_matches("!tbond "), &secp);
        for _ in 0..24 {
            let m = mutate(&mut rng, s);
            drive_text(&m, &secp);
            drive_bond(m.trim_start_matches("!tbond "), &secp);
            drive_modes(&mut rng, s, &secp);
        }
    }

    // --- structured + random loop ------------------------------------------------------
    let commands = [
        "fill",
        "tbond",
        "reloffer",
        "absoffer",
        "sw0reloffer",
        "sw0absoffer",
        "tr0reloffer",
        "tr0absoffer",
        "wsh0reloffer",
        "wsh0absoffer",
        "swreloffer",
        "trabsoffer",
        "push",
        "orderbook",
        "cancel",
        "pubkey",
        "hp2",
        "ioauth",
        "error",
        "unknown",
    ];
    for iteration in 0..6000 {
        let kind = iteration % 6;
        let s = match kind {
            0 => {
                // Random token line: mix of dictionary tokens and numbers.
                let n = 1 + rng.below(7);
                (0..n)
                    .map(|_| {
                        if rng.below(2) == 0 {
                            TOKENS[rng.below(TOKENS.len())].to_string()
                        } else {
                            rand_text(&mut rng, 20)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(if rng.below(2) == 0 { " " } else { "!" })
            }
            1 => {
                // Revelation shape: 5–6 pipe fields.
                let n = 5 + rng.below(2);
                (0..n)
                    .map(|_| rand_hex(&mut rng, 80))
                    .collect::<Vec<_>>()
                    .join("|")
            }
            2 => {
                // Offer shape.
                let fields = (0..5)
                    .map(|_| rand_text(&mut rng, 12))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("{} {}", rng.pick(&commands), fields)
            }
            3 => {
                // Line shape: from!to!cmd body key sig (nick/key mostly invalid).
                rand_line(&mut rng, &[14, 14, 8, 32, 66, 60])
                    .replacen(' ', "!", 1)
                    .replacen(' ', "!", 1)
            }
            4 => {
                // Bond-ish base64 / garbage.
                let b64: String = (0..rng.below(400))
                    .map(|_| {
                        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=/"
                            [rng.below(66)] as char
                    })
                    .collect();
                b64
            }
            _ => rand_text(&mut rng, 120),
        };
        drive_text(&s, &secp);
        drive_bond(&s, &secp);
        // Also exercise the mutator from a random seed to keep lines shape-preserving.
        let seed_pick = rng.pick(&seeds).clone();
        let m = mutate(&mut rng, &seed_pick);
        drive_text(&m, &secp);
    }

    // --- explicit boundary spellings that caused hangs / wraps anywhere ---------------
    for s in [
        "0.0e10",
        "1e-30",
        "1.7976931348623157e308",
        "0.0000000000000000000000000000000001",
        "9999999999999999999999999999999999999999999999999999",
        "00000000000000000000000000000000000.1",
    ] {
        let t0 = std::time::Instant::now();
        drive_text(s, &secp);
        assert!(
            t0.elapsed().as_millis() < 500,
            "hang on {s}: {:?}",
            t0.elapsed()
        );
    }

    // --- valid bond seed verifies + roundtrips ----------------------------------------
    let proof = BondProof::from_base64(BOND_PROOF).unwrap();
    assert_eq!(proof.to_base64().unwrap(), BOND_PROOF);
    proof
        .verify_signatures(&secp, "J5TestTaker", "J52TestMaker")
        .unwrap();
    // Mutating one byte of the proof keeps it well-formed base64 but breaks a signature or key.
    use bitcoin::base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut raw = STANDARD.decode(BOND_PROOF).unwrap();
    raw[10] ^= 1;
    let mutated = STANDARD.encode(&raw);
    if let Ok(p) = BondProof::from_base64(&mutated) {
        assert!(
            p.verify_signatures(&secp, "J5TestTaker", "J52TestMaker")
                .is_err()
        );
    }
}

fn drive_modes(rng: &mut Rng, seed: &str, secp: &Secp256k1<bitcoin::secp256k1::All>) {
    // Every 20th mutation, append a full-size utxo / revelation line to cross the length checks.
    if rng.below(20) == 0 {
        let txid = rand_hex(rng, 64);
        let extra = format!("{txid}:{}", rng.below(100_000));
        drive_utxo(&extra);
        let rev = format!(
            "{extra}|{}|{}|{}|{}",
            rand_hex(rng, 66),
            rand_hex(rng, 66),
            rand_hex(rng, 64),
            rand_hex(rng, 64)
        );
        drive_podle(&rev, secp);
    }
    let _ = OutPoint::default();
    let _ = seed;
}

#[test]
#[ignore = "known L-vx-core: RelativeFee::parse huge exponent loops while scale<0; fixed on sec/r2-vortex (390f06a)"]
fn relative_fee_huge_positive_exponent_returns_quickly() {
    // Plan §1 timeout invariant: 0e2147483647 loops `while scale < 0` ~2^31 times.
    for text in ["0e2147483647", "0e-2147483648", "1e-999999999"] {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = RelativeFee::parse(text);
            let _ = tx.send(r.is_some());
        });
        if rx
            .recv_timeout(std::time::Duration::from_millis(300))
            .is_err()
        {
            panic!("RelativeFee::parse({text:?}) did not return in 300ms");
        }
    }
}
