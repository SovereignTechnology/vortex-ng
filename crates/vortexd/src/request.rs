//! The requests of bipnip's executor contract (its `docs/executor-api.md`; ADR 0009) that this daemon serves, read
//! strictly: a field nobody knows is refused, since whoever sent it meant something by it.

use std::fmt;
use std::str::FromStr;

use serde_json::{Map, Value, json};
use vortex_ng_core::bitcoin::OutPoint;
use vortex_ng_core::bitcoin::secp256k1::PublicKey;
use vortex_ng_core::offer::Pit;
use vortex_ng_ln::funding::ChannelKind;
use vortex_ng_round::avoid::AVOID_FOR_SECS;
use vortex_ng_round::mix::MAX_GAP;
use vortex_ng_round::round::channel_kind_name;

/// How long before a request's deadline its rounds come to no broadcast any more: as long as the call that sends a
/// transaction may take. Whoever asked takes an earlier state told after the deadline for the end of it: nothing else
/// went out, and nothing will.
const BEFORE_DEADLINE: u64 = 60;

/// The name a request goes by, chosen by whoever sends it: a UUID v4 in its usual lower-case form. It names a file
/// too, so nothing else is accepted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct IntentId(String);

impl IntentId {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// The name its coins are held under in `<wallet>.claims`: its rounds, what looks after them, and the daemon after
    /// a restart are all one holder.
    pub(crate) fn holder(&self) -> String {
        self.0.replace('-', "")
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

/// The most rounds one request asks for.
const MAX_ROUNDS: u32 = 10;
/// The least and the most seconds between two rounds of a `remix_intent`, which names none: `vortex-ng mix`'s.
const REMIX_GAP: (u64, u64) = (5 * 60, 30 * 60);

/// What a mix starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    /// `mix_intent`: every coin of this mixdepth.
    Mixdepth {
        pit: Pit,
        mixdepth: u32,
        /// The least and the most seconds between a round's coin being deep enough and the next round.
        gap: (u64, u64),
    },
    /// `remix_intent`: this coin.
    Coin(OutPoint),
}

/// Rounds one after another with nothing opened, each spending what the one before it paid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MixIntent {
    pub(crate) id: IntentId,
    pub(crate) origin: Origin,
    pub(crate) rounds: u32,
    /// What all its rounds may cost together, makers and miners, in sat.
    pub(crate) max_fee_sat: u64,
    pub(crate) deadline_unix: u64,
}

impl MixIntent {
    /// What each of its rounds may cost: an equal share.
    pub(crate) fn round_fee_sat(&self) -> u64 {
        self.max_fee_sat / u64::from(self.rounds).max(1)
    }

    /// Whether its deadline is further from `now` than the makers of a round are kept out of the later ones: one of the
    /// first round could be let in again before the last.
    pub(crate) fn is_too_long(&self, now: u64) -> bool {
        self.deadline_unix > now.saturating_add(AVOID_FOR_SECS)
    }

    /// The least and the most seconds between two of its rounds.
    pub(crate) fn gap(&self) -> (u64, u64) {
        match self.origin {
            Origin::Mixdepth { gap, .. } => gap,
            Origin::Coin(_) => REMIX_GAP,
        }
    }
}

/// A request that rounds are run for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Intent {
    Open(OpenIntent),
    Mix(MixIntent),
}

/// What can be asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Request {
    Rounds(Intent),
    /// An address of the wallet that nothing has paid, in this pit: for a channel's close to pay to.
    Address(IntentId, Pit),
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

    /// A field that may be null. It has to be there: one that is lost must not read as "this did not happen".
    pub(crate) fn given(&mut self, name: &str) -> Result<Option<Value>, String> {
        self.take(name)
            .map(|value| Some(value).filter(|value| !value.is_null()))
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

    pub(crate) fn coin(&mut self, name: &str) -> Result<OutPoint, String> {
        self.text(name)?
            .parse()
            .map_err(|_| format!("`{name}` is <txid>:<vout>"))
    }

    pub(crate) fn pit(&mut self, name: &str) -> Result<Pit, String> {
        let given = self.text(name)?;
        Pit::ALL
            .into_iter()
            .find(|pit| pit.prefix() == given)
            .ok_or_else(|| format!("`{name}` is sw0, tr0 or wsh0"))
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

impl Request {
    /// The request in `line`.
    pub(crate) fn read(line: &[u8]) -> Result<Request, Refused> {
        let value = serde_json::from_slice(line).map_err(|_| Refused {
            id: None,
            why: "not JSON".into(),
        })?;
        Request::of(value)
    }

    pub(crate) fn of(value: Value) -> Result<Request, Refused> {
        let nameless = |why: String| Refused { id: None, why };
        let mut fields = Fields::of(value).map_err(nameless)?;
        let kind = fields.text("type").map_err(nameless)?;
        // It has no `intent_id`, under which it could be told that it has failed.
        if kind == "ring_intent" {
            return Err(nameless("vortexd does not serve `ring_intent`".into()));
        }
        let id: IntentId = fields
            .text("intent_id")
            .and_then(|id| id.parse())
            .map_err(nameless)?;
        Request::named(id.clone(), &kind, fields).map_err(|why| Refused {
            // An address has no states: nobody can be told that it has failed.
            id: (kind != "address").then_some(id),
            why,
        })
    }

    fn named(id: IntentId, kind: &str, mut fields: Fields) -> Result<Request, String> {
        let version = match kind {
            "open_intent" => 2,
            "mix_intent" | "remix_intent" | "address" => 1,
            _ => return Err("unknown `type`".into()),
        };
        if fields.number("version")? != version {
            return Err(format!("`{kind}` is `version` {version}"));
        }
        let request = match kind {
            "open_intent" => Request::Rounds(Intent::Open(OpenIntent::with(id, &mut fields)?)),
            "address" => Request::Address(id, fields.pit("pit")?),
            kind => Request::Rounds(Intent::Mix(MixIntent::with(id, kind, &mut fields)?)),
        };
        fields.end()?;
        Ok(request)
    }

    /// The request as it is sent, which [`Request::of`] reads back.
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Request::Rounds(intent) => intent.to_json(),
            Request::Address(id, pit) => json!({
                "type": "address",
                "version": 1,
                "intent_id": id.as_str(),
                "pit": pit.prefix(),
            }),
        }
    }
}

impl Intent {
    pub(crate) fn id(&self) -> &IntentId {
        match self {
            Intent::Open(open) => &open.id,
            Intent::Mix(mix) => &mix.id,
        }
    }

    /// From when on none of its rounds comes to its broadcast.
    pub(crate) fn broadcast_by(&self) -> u64 {
        let deadline_unix = match self {
            Intent::Open(open) => open.deadline_unix,
            Intent::Mix(mix) => mix.deadline_unix,
        };
        deadline_unix.saturating_sub(BEFORE_DEADLINE)
    }

    pub(crate) fn to_json(&self) -> Value {
        match self {
            Intent::Open(open) => open.to_json(),
            Intent::Mix(mix) => mix.to_json(),
        }
    }
}

impl MixIntent {
    fn with(id: IntentId, kind: &str, fields: &mut Fields) -> Result<MixIntent, String> {
        let origin = if kind == "remix_intent" {
            Origin::Coin(fields.coin("outpoint")?)
        } else {
            let gap = match fields.take("gap_secs")?.as_array().map(Vec::as_slice) {
                Some([low, high]) => low.as_u64().zip(high.as_u64()),
                _ => None,
            };
            Origin::Mixdepth {
                pit: fields.pit("pit")?,
                mixdepth: fields.small("from_mixdepth")?,
                gap: gap
                    .filter(|(low, high)| low <= high && *high <= MAX_GAP * 60)
                    .ok_or("`gap_secs` is [<least>, <most>], at most a day")?,
            }
        };
        let rounds = fields.small("rounds")?;
        if !(1..=MAX_ROUNDS).contains(&rounds) {
            return Err(format!("`rounds` is 1 to {MAX_ROUNDS}"));
        }
        Ok(MixIntent {
            id,
            origin,
            rounds,
            max_fee_sat: fields.number("max_fee_sat")?,
            deadline_unix: fields.number("deadline_unix")?,
        })
    }

    fn to_json(&self) -> Value {
        let mut request = json!({
            "type": "remix_intent",
            "version": 1,
            "intent_id": self.id.as_str(),
            "rounds": self.rounds,
            "max_fee_sat": self.max_fee_sat,
            "deadline_unix": self.deadline_unix,
        });
        match self.origin {
            Origin::Coin(coin) => request["outpoint"] = coin.to_string().into(),
            Origin::Mixdepth { pit, mixdepth, gap } => {
                request["type"] = "mix_intent".into();
                request["pit"] = pit.prefix().into();
                request["from_mixdepth"] = mixdepth.into();
                request["gap_secs"] = json!([gap.0, gap.1]);
            }
        }
        request
    }
}

impl OpenIntent {
    fn with(id: IntentId, fields: &mut Fields) -> Result<OpenIntent, String> {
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

    fn to_json(&self) -> Value {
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
    /// How many rounds that open nothing may be asked for in a day.
    pub(crate) mix_rounds_per_day: u32,
}

impl Limits {
    /// Whether `intent` is within them. How much a day may hold is the journal's to say. This is asked again before
    /// each round: the daemon may have been started again with others since.
    pub(crate) fn check(&self, intent: &Intent) -> Result<(), String> {
        let round_fee_sat = match intent {
            Intent::Open(open) => {
                if self.opens_per_day == 0 {
                    return Err(
                        "this daemon opens no channel: it was started with `--opens-per-day 0`"
                            .into(),
                    );
                }
                if open.capacity_sat > self.max_capacity_sat {
                    return Err(format!(
                        "a channel of {} sat is over this daemon's limit of {} sat",
                        open.capacity_sat, self.max_capacity_sat
                    ));
                }
                open.max_fee_sat
            }
            Intent::Mix(mix) => {
                if self.mix_rounds_per_day == 0 {
                    return Err(
                        "this daemon runs no mix: it was started without `--mix-rounds-per-day`"
                            .into(),
                    );
                }
                mix.round_fee_sat()
            }
        };
        if round_fee_sat > self.max_fee_sat {
            return Err(format!(
                "a round that may cost {round_fee_sat} sat is over this daemon's limit of {} sat",
                self.max_fee_sat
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
    pub(crate) const MIX_ID: &str = "0b9d7c1e-52f4-4a6b-8c3d-e1f2a3b4c5d6";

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

    /// The contract's own example of a mix.
    pub(crate) fn mix_example() -> Value {
        json!({
            "type": "mix_intent",
            "version": 1,
            "intent_id": MIX_ID,
            "pit": "tr0",
            "rounds": 3,
            "from_mixdepth": 0,
            "gap_secs": [600, 3600],
            "max_fee_sat": 9_000,
            "deadline_unix": 1_762_905_600_u64,
        })
    }

    /// And of a mix that starts from the coin `[1; 32]:0`.
    pub(crate) fn remix_example() -> Value {
        json!({
            "type": "remix_intent",
            "version": 1,
            "intent_id": MIX_ID,
            "outpoint": format!("{}:0", "01".repeat(32)),
            "rounds": 1,
            "max_fee_sat": 3_000,
            "deadline_unix": 1_762_905_600_u64,
        })
    }

    pub(crate) fn rounds(request: Value) -> Intent {
        match Request::of(request).unwrap() {
            Request::Rounds(intent) => intent,
            other => panic!("{other:?}"),
        }
    }

    pub(crate) fn limits(opens_per_day: u32, mix_rounds_per_day: u32) -> Limits {
        Limits {
            max_capacity_sat: 2_000_000,
            max_fee_sat: 6_000,
            opens_per_day,
            mix_rounds_per_day,
        }
    }

    pub(crate) fn intent() -> OpenIntent {
        match rounds(example()) {
            Intent::Open(open) => open,
            other => panic!("{other:?}"),
        }
    }

    pub(crate) fn mix(request: Value) -> MixIntent {
        match rounds(request) {
            Intent::Mix(mix) => mix,
            other => panic!("{other:?}"),
        }
    }

    fn with(name: &str, value: Value) -> Result<Request, Refused> {
        changed(example(), name, value)
    }

    fn changed(mut request: Value, name: &str, value: Value) -> Result<Request, Refused> {
        request[name] = value;
        Request::read(request.to_string().as_bytes())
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
            ("type", json!("sweep"), "unknown `type`"),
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
        let refused = with("type", json!("ring_intent")).unwrap_err();
        assert_eq!(refused.id, None);
        assert!(refused.why.contains("not serve"), "{}", refused.why);
        // Every field is needed.
        for name in example().as_object().unwrap().keys() {
            let mut request = example();
            request.as_object_mut().unwrap().remove(name);
            assert!(Request::of(request).is_err(), "{name}");
        }
    }

    #[test]
    fn mixes_and_addresses_are_read_as_strictly() {
        let address = json!({"type": "address", "version": 1, "intent_id": MIX_ID, "pit": "tr0"});
        for example in [mix_example(), remix_example(), address.clone()] {
            assert_eq!(Request::of(example.clone()).unwrap().to_json(), example);
            // Every field is needed, and none may be added.
            for name in example.as_object().unwrap().keys() {
                let mut request = example.clone();
                request.as_object_mut().unwrap().remove(name);
                assert!(Request::of(request).is_err(), "{example} without {name}");
            }
            let refused = changed(example.clone(), "extra", json!(1)).unwrap_err();
            assert!(refused.why.contains("extra"), "{}", refused.why);
            assert!(changed(example, "version", json!(2)).is_err());
        }
        assert_eq!(mix(mix_example()).round_fee_sat(), 3_000);
        assert_eq!(mix(mix_example()).gap(), (600, 3_600));
        assert_eq!(mix(remix_example()).gap(), REMIX_GAP);
        for (name, value) in [
            ("pit", json!("p2wpkh")),
            ("rounds", json!(0)),
            ("rounds", json!(11)),
            ("gap_secs", json!([600])),
            ("gap_secs", json!([600, 599])),
            ("gap_secs", json!([0, 86_401])),
            ("gap_secs", json!([-1, 5])),
            ("gap_secs", json!(600)),
            ("max_fee_sat", json!(1.5)),
        ] {
            let refused = changed(mix_example(), name, value.clone()).unwrap_err();
            assert_eq!(refused.id.as_ref().map(IntentId::as_str), Some(MIX_ID));
            assert!(
                refused.why.contains(name),
                "{name}={value}: {}",
                refused.why
            );
        }
        assert!(changed(remix_example(), "outpoint", json!("01:0")).is_err());
        // An address has no states, so what is wrong with a request for one is told without its id.
        let refused = changed(address, "pit", json!("tr1")).unwrap_err();
        assert!(refused.id.is_none() && refused.why.contains("pit"));
        // The name its coins are held under goes into a file that takes no other kind.
        let holder = mix(mix_example()).id.holder();
        assert!(holder.len() == 32 && holder.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn a_mix_stays_within_the_owners_limits() {
        let check = |request: Value, limits: Limits| limits.check(&rounds(request));
        assert_eq!(check(mix_example(), limits(1, 3)), Ok(()));
        assert_eq!(check(remix_example(), limits(0, 1)), Ok(()));
        // The owner said nothing about mixing.
        let refused = check(mix_example(), limits(1, 0)).unwrap_err();
        assert!(refused.contains("--mix-rounds-per-day"), "{refused}");
        // The limit is for each round, as a channel's is.
        let mut dear = mix_example();
        dear["max_fee_sat"] = json!(18_002);
        assert_eq!(check(dear.clone(), limits(1, 3)), Ok(()));
        dear["max_fee_sat"] = json!(18_003);
        let refused = check(dear, limits(1, 3)).unwrap_err();
        assert!(refused.contains("limit of 6000 sat"), "{refused}");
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
        assert_eq!(Request::read(b"{").unwrap_err().why, "not JSON");
        assert_eq!(Request::read(b"[]").unwrap_err().why, "not a JSON object");
    }
}
