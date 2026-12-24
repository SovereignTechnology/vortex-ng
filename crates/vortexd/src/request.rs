//! The requests of bipnip's executor contract (its `docs/executor-api.md`; ADR 0009) that this daemon serves, read
//! strictly: a field nobody knows is refused, since whoever sent it meant something by it.

use std::fmt;
use std::str::FromStr;

use serde_json::{Map, Value, json};
use vortex_ng_core::bitcoin::secp256k1::PublicKey;
use vortex_ng_ln::funding::ChannelKind;
use vortex_ng_round::round::channel_kind_name;

/// How long before a request's deadline its round comes to no broadcast any more: as long as the call that sends the
/// transaction may take. Whoever asked takes an earlier state told after the deadline for the end of it: nothing went
/// out, and nothing will.
const BEFORE_DEADLINE: u64 = 60;

/// The name a request goes by, chosen by whoever sends it: a UUID v4 in its usual lower-case form. It names a file
/// too, so nothing else is accepted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct IntentId(String);

impl IntentId {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IntentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for IntentId {
    type Err = String;

    fn from_str(text: &str) -> Result<IntentId, String> {
        let well_formed = text.len() == 36
            && text.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                14 => b == b'4',
                19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
                _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
            });
        if !well_formed {
            return Err("`intent_id` is a UUID v4 in lower case".into());
        }
        Ok(IntentId(text.to_string()))
    }
}

/// A channel to open inside a CoinJoin round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpenIntent {
    pub(crate) id: IntentId,
    pub(crate) peer: PublicKey,
    pub(crate) peer_address: String,
    pub(crate) capacity_sat: u64,
    pub(crate) announce: bool,
    pub(crate) kind: ChannelKind,
    pub(crate) mixdepth: u32,
    pub(crate) max_fee_sat: u64,
    /// How deep a transaction that conflicts with the funding transaction must be before the channel is given up.
    pub(crate) conflict_confirmations: u32,
    pub(crate) deadline_unix: u64,
}

/// A request that was not accepted, and the id it named, if it got that far.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refused {
    pub(crate) id: Option<IntentId>,
    pub(crate) why: String,
}

/// The fields of a JSON object, taken one by one.
pub(crate) struct Fields(Map<String, Value>);

impl Fields {
    pub(crate) fn of(value: Value) -> Result<Fields, String> {
        match value {
            Value::Object(fields) => Ok(Fields(fields)),
            _ => Err("not a JSON object".into()),
        }
    }

    pub(crate) fn take(&mut self, name: &str) -> Result<Value, String> {
        self.0
            .remove(name)
            .ok_or_else(|| format!("`{name}` is missing"))
    }

    pub(crate) fn text(&mut self, name: &str) -> Result<String, String> {
        match self.take(name)? {
            Value::String(text) => Ok(text),
            _ => Err(format!("`{name}` is a string")),
        }
    }

    pub(crate) fn number(&mut self, name: &str) -> Result<u64, String> {
        self.take(name)?
            .as_u64()
            .ok_or_else(|| format!("`{name}` is a whole number"))
    }

    pub(crate) fn small(&mut self, name: &str) -> Result<u32, String> {
        u32::try_from(self.number(name)?).map_err(|_| format!("`{name}` is too large"))
    }

    pub(crate) fn truth(&mut self, name: &str) -> Result<bool, String> {
        self.take(name)?
            .as_bool()
            .ok_or_else(|| format!("`{name}` is true or false"))
    }

    /// Every field has been taken.
    pub(crate) fn end(self) -> Result<(), String> {
        match self.0.keys().next() {
            // The name comes from outside: quoted as JSON, so that it cannot forge a log line.
            Some(name) => Err(format!("unknown field {}", Value::from(name.as_str()))),
            None => Ok(()),
        }
    }
}

const NOT_SERVED: &str = "vortexd does not serve this request yet, only `open_intent`";

/// `host:port`, with a host of plain characters.
fn address_ok(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    address.len() <= 255
        && !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

impl OpenIntent {
    /// From when on its round comes to no broadcast.
    pub(crate) fn broadcast_by(&self) -> u64 {
        self.deadline_unix.saturating_sub(BEFORE_DEADLINE)
    }

    /// The request in `line`.
    pub(crate) fn read(line: &[u8]) -> Result<OpenIntent, Refused> {
        let nameless = |why: String| Refused { id: None, why };
        let value: Value =
            serde_json::from_slice(line).map_err(|_| nameless("not JSON".to_string()))?;
        let mut fields = Fields::of(value).map_err(nameless)?;
        let kind = fields.text("type").map_err(nameless)?;
        // The first has no states and the second no `intent_id`: neither can be told that it has failed.
        if matches!(kind.as_str(), "address" | "ring_intent") {
            return Err(nameless(NOT_SERVED.into()));
        }
        let id: IntentId = fields
            .text("intent_id")
            .and_then(|id| id.parse())
            .map_err(nameless)?;
        OpenIntent::of(id.clone(), &kind, fields).map_err(|why| Refused { id: Some(id), why })
    }

    fn of(id: IntentId, kind: &str, mut fields: Fields) -> Result<OpenIntent, String> {
        match kind {
            "open_intent" => {}
            "mix_intent" | "remix_intent" => return Err(NOT_SERVED.into()),
            _ => return Err("unknown `type`".into()),
        }
        if fields.number("version")? != 2 {
            return Err("an `open_intent` is `version` 2".into());
        }
        let peer = PublicKey::from_str(&fields.text("peer_node")?)
            .map_err(|_| "`peer_node` is a node key of 66 hex characters")?;
        let peer_address = fields.text("peer_addr")?;
        if !address_ok(&peer_address) {
            return Err("`peer_addr` is host:port".into());
        }
        let capacity_sat = fields.number("capacity_sat")?;
        let announce = fields.truth("announce")?;
        let kind = match fields.text("channel_type")?.as_str() {
            "taproot" => ChannelKind::Taproot,
            "anchors" => ChannelKind::Anchors,
            _ => return Err("`channel_type` is taproot or anchors".into()),
        };
        if announce && kind == ChannelKind::Taproot {
            return Err(
                "LND announces no taproot channel: `announce` needs `channel_type` anchors".into(),
            );
        }
        match fields.text("fund_from")?.as_str() {
            "wallet" => {}
            "node" => {
                return Err(
                    "`fund_from` node is not built: a channel is funded from vortex-ng's own wallet"
                        .into(),
                );
            }
            _ => return Err("`fund_from` is wallet or node".into()),
        }
        let mixdepth = fields.small("mixdepth")?;
        let max_fee_sat = fields.number("max_fee_sat")?;
        let conflict_confirmations = fields.small("conflict_confirmations")?;
        if conflict_confirmations == 0 {
            return Err("`conflict_confirmations` is at least 1".into());
        }
        let deadline_unix = fields.number("deadline_unix")?;
        fields.end()?;
        Ok(OpenIntent {
            id,
            peer,
            peer_address,
            capacity_sat,
            announce,
            kind,
            mixdepth,
            max_fee_sat,
            conflict_confirmations,
            deadline_unix,
        })
    }

    /// The request as it is sent, which [`OpenIntent::read`] reads back.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "type": "open_intent",
            "version": 2,
            "intent_id": self.id.as_str(),
            "peer_node": self.peer.to_string(),
            "peer_addr": self.peer_address,
            "capacity_sat": self.capacity_sat,
            "announce": self.announce,
            "channel_type": channel_kind_name(self.kind),
            "fund_from": "wallet",
            "mixdepth": self.mixdepth,
            "max_fee_sat": self.max_fee_sat,
            "conflict_confirmations": self.conflict_confirmations,
            "deadline_unix": self.deadline_unix,
        })
    }
}

/// What the owner of the wallet allows, whatever a request asks for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// The largest channel, in sat.
    pub(crate) max_capacity_sat: u64,
    /// The most one round may cost, makers and miners together, in sat.
    pub(crate) max_fee_sat: u64,
    /// How many channels may be asked for in any 24 hours.
    pub(crate) opens_per_day: u32,
}

impl Limits {
    /// Whether `intent` is within them. How much a day may hold is the journal's to say. This is asked again right
    /// before its round: the daemon may have been started again with others since it was taken on.
    pub(crate) fn check(&self, intent: &OpenIntent) -> Result<(), String> {
        if self.opens_per_day == 0 {
            return Err(
                "this daemon opens no channel: it was started with `--opens-per-day 0`".into(),
            );
        }
        if intent.capacity_sat > self.max_capacity_sat {
            return Err(format!(
                "a channel of {} sat is over this daemon's limit of {} sat",
                intent.capacity_sat, self.max_capacity_sat
            ));
        }
        if intent.max_fee_sat > self.max_fee_sat {
            return Err(format!(
                "a round that may cost {} sat is over this daemon's limit of {} sat",
                intent.max_fee_sat, self.max_fee_sat
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};

    use super::*;

    pub(crate) const ID: &str = "6f1c1a52-6a3e-4c0f-9d1e-2b7a90c4e811";

    /// The contract's own example, for a node whose secret key is `[1; 32]`.
    pub(crate) fn example() -> Value {
        let peer = SecretKey::from_slice(&[1; 32])
            .unwrap()
            .public_key(&Secp256k1::new());
        json!({
            "type": "open_intent",
            "version": 2,
            "intent_id": ID,
            "peer_node": peer.to_string(),
            "peer_addr": "node.example:9735",
            "capacity_sat": 2_000_000,
            "announce": false,
            "channel_type": "taproot",
            "fund_from": "wallet",
            "mixdepth": 4,
            "max_fee_sat": 6_000,
            "conflict_confirmations": 3,
            "deadline_unix": 1_762_905_600_u64,
        })
    }

    pub(crate) fn intent() -> OpenIntent {
        OpenIntent::read(example().to_string().as_bytes()).unwrap()
    }

    /// Limits that just allow [`intent`].
    pub(crate) fn limits() -> Limits {
        Limits {
            max_capacity_sat: 2_000_000,
            max_fee_sat: 6_000,
            opens_per_day: 1,
        }
    }

    fn with(name: &str, value: Value) -> Result<OpenIntent, Refused> {
        let mut request = example();
        request[name] = value;
        OpenIntent::read(request.to_string().as_bytes())
    }

    #[test]
    fn the_contracts_example_is_read_and_written_back() {
        let intent = intent();
        assert_eq!(
            (intent.capacity_sat, intent.mixdepth, intent.max_fee_sat),
            (2_000_000, 4, 6_000)
        );
        assert_eq!(intent.to_json(), example());
        let onion = format!("{}.onion:9735", "a".repeat(56));
        for address in [onion.as_str(), "10.0.0.7:9735", "[2001:db8::1]:9735"] {
            assert!(with("peer_addr", json!(address)).is_ok(), "{address}");
        }
        assert!(with("channel_type", json!("anchors")).is_ok());
    }

    #[test]
    fn what_the_contract_does_not_allow_is_refused_by_name() {
        let cases = [
            ("version", json!(1), "version"),
            ("type", json!("mix_intent"), "not serve"),
            ("type", json!("sweep"), "type"),
            ("peer_node", json!("02ab"), "peer_node"),
            ("peer_addr", json!("node.example"), "peer_addr"),
            ("peer_addr", json!("node.example:0"), "peer_addr"),
            ("peer_addr", json!("a b:9735"), "peer_addr"),
            ("peer_addr", json!("a/v1/x?y:9735"), "peer_addr"),
            ("capacity_sat", json!(-1), "capacity_sat"),
            ("capacity_sat", json!("2000000"), "capacity_sat"),
            ("announce", json!(true), "anchors"),
            ("channel_type", json!("static"), "channel_type"),
            ("fund_from", json!("node"), "not built"),
            ("mixdepth", json!(4_294_967_296_u64), "mixdepth"),
            ("conflict_confirmations", json!(0), "at least 1"),
            ("extra", json!(1), "unknown field \"extra\""),
        ];
        for (name, value, expected) in cases {
            let refused = with(name, value.clone()).unwrap_err();
            assert_eq!(refused.id.as_ref().map(IntentId::as_str), Some(ID));
            assert!(
                refused.why.contains(expected),
                "{name}={value}: {}",
                refused.why
            );
        }
        for kind in ["address", "ring_intent"] {
            let refused = with("type", json!(kind)).unwrap_err();
            assert_eq!(refused.id, None);
            assert!(refused.why.contains("not serve"), "{}", refused.why);
        }
        // Every field is needed.
        for name in example().as_object().unwrap().keys() {
            let mut request = example();
            request.as_object_mut().unwrap().remove(name);
            assert!(
                OpenIntent::read(request.to_string().as_bytes()).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn an_id_that_is_no_uuid_names_no_file() {
        for id in [
            "",
            "../../etc/passwd",
            "6F1C1A52-6A3E-4C0F-9D1E-2B7A90C4E811",
            "6f1c1a52-6a3e-1c0f-9d1e-2b7a90c4e811",
            "6f1c1a52-6a3e-4c0f-9d1e-2b7a90c4e811/x",
            "6f1c1a5226a3e-4c0f-9d1e-2b7a90c4e811",
        ] {
            let refused = with("intent_id", json!(id)).unwrap_err();
            assert_eq!(refused.id, None, "{id}");
        }
        assert_eq!(OpenIntent::read(b"{").unwrap_err().why, "not JSON");
        assert_eq!(
            OpenIntent::read(b"[]").unwrap_err().why,
            "not a JSON object"
        );
    }
}
