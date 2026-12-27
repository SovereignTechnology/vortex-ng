#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Fuzz tests of the parsers for what strangers send: commands, offers, fees, `!ioauth`, PoDLE revelations, bond
//! proofs and signed lines. The numbers come from a fixed seed, so a failure repeats.
//!
//! A parser may refuse any text, but must not panic on it or be kept busy by it, and what it accepts it must write
//! back as it came, but for leading zeros in an offer's numbers. A change to anything that was signed must be noticed.

use std::io::Write as _;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use vortex_ng_core::bitcoin::hashes::Hash;
use vortex_ng_core::bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use vortex_ng_core::bitcoin::{OutPoint, Txid};
use vortex_ng_core::bond::BondProof;
use vortex_ng_core::command::{Command, Ioauth, parse_plaintext};
use vortex_ng_core::line::{sign_line, verify_line};
use vortex_ng_core::nick::nick_from_pubkey;
use vortex_ng_core::offer::RelativeFee;
use vortex_ng_core::podle::{Podle, generate, parse_utxo};
use vortex_ng_core::protocol::NOSTR_HOSTID;

/// xorshift64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    /// From no digit to more than 64 bits hold.
    fn number(&mut self) -> String {
        let len = self.pick(&[0, 1, 1, 2, 3, 8, 19, 40]);
        (0..len)
            .map(|_| self.pick(b"00123456789") as char)
            .collect()
    }

    fn fee(&mut self) -> String {
        const EXPONENTS: &[&str] = &[
            "",
            "e",
            "e0",
            "e5",
            "E-5",
            "e-05",
            "e30",
            "e-30",
            "e-31",
            "e39",
            "e400",
            "e-400",
            "e2147483647",
            "e-2147483648",
            "e2147483648",
        ];
        let point = self.pick(&["", "."]);
        format!(
            "{}{point}{}{}",
            self.number(),
            self.number(),
            self.pick(EXPONENTS)
        )
    }

    /// `text` with one to four characters changed, dropped or put in.
    fn edited(&mut self, text: &str) -> String {
        let mut out: Vec<char> = text.chars().collect();
        for _ in 0..=self.below(4) {
            let at = self.below(out.len() + 1);
            let new = self.pick(b" !|:,.-+=/0123456789abcdefABCDEFPxz\xe9") as char;
            match self.below(3) {
                0 if at < out.len() => out[at] = new,
                1 if at < out.len() => drop(out.remove(at)),
                _ => out.insert(at, new),
            }
        }
        out.into_iter().collect()
    }
}

const TAKER: &str = "J5TestTaker";

/// One valid text of each kind, all made with fixed keys.
struct Valid {
    maker: String,
    line: String,
    bond: String,
    podle: Podle,
    ioauth: String,
}

fn valid() -> Valid {
    let secp = Secp256k1::new();
    let [nick_key, cert_key, coin_key] =
        [7u8, 8, 9].map(|b| SecretKey::from_slice(&[b; 32]).unwrap());
    let public = |key| PublicKey::from_secret_key(&secp, key);
    let maker = nick_from_pubkey(&public(&nick_key));
    let coin = OutPoint {
        txid: Txid::from_byte_array([0xab; 32]),
        vout: 3,
    };
    let body = "0 50000 10000000 0 0.00025!tbond AAAA";
    let line = sign_line(&secp, &nick_key, TAKER, "sw0reloffer", body, NOSTR_HOSTID).unwrap();
    let certificate = BondProof::sign_certificate(&secp, &coin_key, &public(&cert_key), 500);
    let bond = BondProof::create(
        &secp,
        &cert_key,
        certificate,
        500,
        public(&coin_key),
        coin,
        1_893_456_000,
        TAKER,
        &maker,
    );
    let podle = generate(&secp, &coin_key, &coin.to_string(), 0, None).unwrap();
    let (one, two) = (public(&coin_key), public(&cert_key));
    Valid {
        ioauth: format!("{coin},{coin} {one}{two} bc1qcj bc1qchange c2ln 600"),
        line,
        bond: bond.to_base64().unwrap(),
        podle,
        maker,
    }
}

/// Far more than the parsers need for any of these texts, so a slow machine does not fail the test.
const LIMIT: Duration = Duration::from_secs(5);

/// Ends the run if the test that holds the sender is not done in two minutes: a parser that never returns cannot be
/// stopped any other way.
fn watchdog() -> Sender<()> {
    let (running, done) = channel();
    std::thread::spawn(move || {
        if done.recv_timeout(Duration::from_secs(120)) == Err(RecvTimeoutError::Timeout) {
            let _ = writeln!(std::io::stderr(), "a parser does not return");
            std::process::abort();
        }
    });
    running
}

/// The words of an offer, without the leading zeros that its numbers lose.
fn words(offer: &str) -> Vec<&str> {
    let words = offer.split(' ');
    words.map(|word| word.trim_start_matches('0')).collect()
}

/// How many texts each parser accepted.
#[derive(Debug, Default)]
struct Accepted {
    fees: usize,
    messages: usize,
    ioauths: usize,
    podles: usize,
    bonds: usize,
}

impl Accepted {
    fn check(&mut self, text: &str) {
        let start = Instant::now();
        if let Some(fee) = RelativeFee::parse(text) {
            self.fees += 1;
            assert_eq!(fee.as_str(), text);
            let fees = [0, 1, 546, 100_000_000, u64::MAX].map(|amount| fee.fee_for(amount));
            assert!(fees.iter().flatten().is_sorted(), "{text:?}: {fees:?}");
        }
        let commands = parse_plaintext(text).into_iter().flatten();
        for (said, command) in text.split('!').skip(1).zip(commands) {
            self.messages += 1;
            if let Command::Offer(offer) = command {
                assert_eq!(words(&offer.to_command()[1..]), words(said), "{text:?}");
                let again = parse_plaintext(&offer.to_command());
                assert_eq!(again, Some(vec![Command::Offer(offer)]), "{text:?}");
            }
        }
        // Only ASCII comes out of the box an `!ioauth` is in.
        if text.is_ascii()
            && let Some(parsed) = Ioauth::parse(text)
        {
            self.ioauths += 1;

            let fields: Vec<_> = text.split(' ').collect();
            let [utxos, auth, cj, change, signature, hold @ ..] = fields.as_slice() else {
                panic!("missing !ioauth fields: {text:?}");
            };
            let expected_utxos: Vec<_> = utxos
                .split(',')
                .map(|utxo| {
                    // The optional script and height aren't part of the outpoint.
                    let mut parts = utxo.split(':');
                    OutPoint {
                        txid: parts.next().unwrap().parse().unwrap(),
                        vout: parts.next().unwrap().parse().unwrap(),
                    }
                })
                .collect();
            let (key, cosigner) = auth.split_at(66);
            assert_eq!(parsed.utxos, expected_utxos, "{text:?}");
            assert_eq!(
                parsed.auth_pubkey,
                key.parse::<PublicKey>().unwrap(),
                "{text:?}"
            );
            assert_eq!(
                parsed.auth_cosigner,
                (!cosigner.is_empty()).then(|| cosigner.parse().unwrap()),
                "{text:?}"
            );
            assert_eq!(parsed.cj_address, *cj, "{text:?}");
            assert_eq!(parsed.change_address, *change, "{text:?}");
            assert_eq!(parsed.btc_signature, *signature, "{text:?}");
            assert_eq!(
                parsed.hold_seconds,
                hold.first().map(|value| value.parse().unwrap()),
                "{text:?}"
            );
        }
        if let Ok(coin) = parse_utxo(text) {
            assert_eq!(parse_utxo(&coin.to_string()), Ok(coin));
        }
        if let Ok(podle) = Podle::parse_revelation(text) {
            self.podles += 1;
            assert_eq!(
                Podle::parse_revelation(&podle.revelation()),
                Ok(podle),
                "{text:?}"
            );
        }
        if let Ok(bond) = BondProof::from_base64(text) {
            self.bonds += 1;
            assert_eq!(bond.to_base64().unwrap(), text);
        }
        let took = start.elapsed();
        assert!(took < LIMIT, "{text:?} took {took:?}");
    }
}

#[test]
fn what_is_accepted_is_written_back_as_it_came() {
    let _running = watchdog();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let valid = valid();
    let hex = "ab".repeat(32);
    let messages = [
        format!("!fill 0 1000000 {hex} P{hex}"),
        format!("!pubkey {hex} a=b"),
        format!("!hp2 {hex}"),
        "!cancel 3".to_owned(),
        "!auth AAAA".to_owned(),
        "!error no!orderbook".to_owned(),
    ];
    let mut accepted = Accepted::default();
    for _ in 0..5_000 {
        accepted.check(&rng.fee());

        let pit = rng.pick(&["sw0", "tr0", "wsh0", "sw"]);
        let kind = rng.pick(&["reloffer", "absoffer"]);
        let (min, max) = (rng.number(), rng.number());
        let offer = format!(
            "!{pit}{kind} {} {min} {max} {} {}",
            rng.number(),
            rng.number(),
            rng.fee()
        );
        accepted.check(&offer);

        let message = &messages[rng.below(messages.len())];
        for text in [
            message,
            &offer,
            &valid.ioauth,
            &valid.podle.revelation(),
            &valid.bond,
        ] {
            accepted.check(&rng.edited(text));
        }
    }
    let Accepted {
        fees,
        messages,
        ioauths,
        podles,
        bonds,
    } = accepted;
    let least = fees.min(messages).min(ioauths).min(podles).min(bonds);
    assert!(
        least >= 50,
        "too few were accepted to test much: {accepted:?}"
    );
}

/// `5e2` is `500`: an exponent stands for that many zeros.
#[test]
fn an_exponent_stands_for_its_zeros() {
    let _running = watchdog();
    let mut rng = Rng(0x0fee_05e2_0500_0fee);
    let mut compared = 0;
    for _ in 0..5_000 {
        let digits = format!("{}{}", rng.below(10), rng.number());
        let zeros = rng.below(24);
        let value = |text: String| RelativeFee::parse(&text).map(|fee| fee.fee_for(1));
        let short = value(format!("{digits}e{zeros}"));
        let long = value(format!("{digits}{}", "0".repeat(zeros)));
        assert_eq!(short, long, "{digits}e{zeros}");
        // Two fees too large for 64 bits are both `None`, which says nothing about their zeros.
        compared += usize::from(matches!(short, Some(Some(_))));
    }
    assert!(compared > 1_000, "only {compared} fees compared");
}

/// The command, a coin and a locktime are not signed: the caller checks those.
#[test]
fn a_change_to_what_was_signed_is_noticed() {
    let _running = watchdog();
    let secp = Secp256k1::new();
    let mut rng = Rng(0x5eed_1155_0b0a_d5a7);
    let valid = valid();
    let said = verify_line(&secp, &valid.line, NOSTR_HOSTID, TAKER).unwrap();
    let bond = BondProof::from_base64(&valid.bond).unwrap();
    bond.verify_signatures(&secp, TAKER, &valid.maker).unwrap();
    let commitment = valid.podle.commitment();
    valid.podle.verify(&secp, &commitment, &[0]).unwrap();

    for _ in 0..2_000 {
        let line = rng.edited(&valid.line);
        if let Ok(other) = verify_line(&secp, &line, NOSTR_HOSTID, TAKER) {
            assert_eq!(
                (other.from, other.key, other.body),
                (said.from.clone(), said.key, said.body.clone()),
                "{line}"
            );
        }
        if let Ok(mut other) = BondProof::from_base64(&rng.edited(&valid.bond))
            && other.verify_signatures(&secp, TAKER, &valid.maker).is_ok()
        {
            (other.outpoint, other.locktime) = (bond.outpoint, bond.locktime);
            assert_eq!(other, bond);
        }
        if let Ok(mut other) = Podle::parse_revelation(&rng.edited(&valid.podle.revelation()))
            && other.verify(&secp, &commitment, &[0]).is_ok()
        {
            other.utxo.clone_from(&valid.podle.utxo);
            assert_eq!(other, valid.podle);
        }
    }
}
