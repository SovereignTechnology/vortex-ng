//! Tunnel frames: what the client and the bridge say to each other, one JSON object per rumor (kind 21404).
//!
//! `{"frame": <name>, "s": <session id>, "n": <sequence number>, ...fields}`. Decoding is strict about the
//! fields it knows (type, size, form) and ignores others; anything else that is wrong is [`Close::Invalid`].

use serde_json::{Map, Value, json};

/// The rumor kind that carries a frame.
pub const KIND_FRAME: u16 = 21404;
/// The bridge announcement's kind (addressable).
pub const KIND_ANNOUNCE: u16 = 31404;
/// Most relays a client names in `hello`.
pub const MAX_HELLO_RELAYS: usize = 5;
/// Longest frame accepted, bytes of JSON.
pub const MAX_FRAME: usize = 20_000;
/// Longest admission token accepted in `open`, bytes.
pub const MAX_TOKEN: usize = 4_096;
/// The largest sequence number (JSON integers stay exact up to 2^53).
const MAX_SEQUENCE: u64 = (1 << 53) - 1;

/// How a bridge charges for a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// The `open` rumor's id has at least this many leading zero bits (NIP-13).
    Pow(u8),
    /// A bearer token issued out of band.
    Token,
    /// Free: a private bridge only.
    None,
}

impl Admission {
    /// As in a tag or a `challenge`: `["pow", "<bits>"]`, `["token"]`, `["none"]`.
    pub fn to_parts(self) -> Vec<String> {
        match self {
            Admission::Pow(bits) => vec!["pow".into(), bits.to_string()],
            Admission::Token => vec!["token".into()],
            Admission::None => vec!["none".into()],
        }
    }

    /// From [`Admission::to_parts`]' form.
    pub fn from_parts<S: AsRef<str>>(parts: &[S]) -> Option<Admission> {
        match parts {
            [method, bits] if method.as_ref() == "pow" => {
                let bits = bits.as_ref();
                // Decimal digits only, no sign or leading zero, at most 255.
                if bits.is_empty() || bits.len() > 3 || (bits.len() > 1 && bits.starts_with('0')) {
                    return None;
                }
                bits.parse().ok().map(Admission::Pow)
            }
            [method] if method.as_ref() == "token" => Some(Admission::Token),
            [method] if method.as_ref() == "none" => Some(Admission::None),
            _ => None,
        }
    }
}

/// Why a session ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Close {
    /// The sender is done.
    Done,
    /// The bridge will not open this session.
    Refused,
    /// The client went over a limit.
    Limit,
    /// The admission was not paid.
    Admission,
    /// No frame for too long.
    Idle,
    /// A frame went missing.
    Gap,
    /// The directory connection failed or closed.
    Directory,
    /// A frame that is malformed or out of place.
    Invalid,
}

const CLOSE_CODES: [(Close, &str); 8] = [
    (Close::Done, "done"),
    (Close::Refused, "refused"),
    (Close::Limit, "limit"),
    (Close::Admission, "admission"),
    (Close::Idle, "idle"),
    (Close::Gap, "gap"),
    (Close::Directory, "directory"),
    (Close::Invalid, "invalid"),
];

impl Close {
    /// Its code on the wire.
    pub fn code(self) -> &'static str {
        CLOSE_CODES
            .iter()
            .find(|(close, _)| *close == self)
            .map_or("invalid", |(_, code)| code)
    }

    fn from_code(code: &str) -> Option<Close> {
        CLOSE_CODES
            .iter()
            .find(|(_, c)| *c == code)
            .map(|(close, _)| *close)
    }
}

/// What a frame says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Client: ask for a session to `directory` on `network`, answers going to `relays`.
    Hello {
        /// Where the client reads the bridge's frames: some of the bridge's own relays.
        relays: Vec<String>,
        /// The directory, by its location string in the announcement.
        directory: String,
        /// The network.
        network: String,
    },
    /// Bridge: the nonce to prove the nick against, and the price.
    Challenge {
        /// 32 random bytes, hex.
        nonce: String,
        /// The price.
        admission: Admission,
    },
    /// Client: the nick, its proof, and the payment.
    Open {
        /// The nick.
        nick: String,
        /// Its key, compressed, hex.
        pubkey: String,
        /// A signed-message signature by the nick key over [`crate::admit::open_message`], base64.
        proof: String,
        /// `pow` (the work is in the rumor id), `none`, or a token.
        admission: String,
    },
    /// Bridge: connected to the directory.
    Opened,
    /// Either side: one onion-channel message, or a piece of one (`more`: the next `wire` frame continues it).
    Wire {
        /// The onion message type.
        kind: u64,
        /// The line, or a piece of it.
        line: String,
        /// Whether the line continues in the next `wire` frame.
        more: bool,
    },
    /// Client: still here.
    Keepalive,
    /// Either side: the session ends.
    Close(Close),
}

/// One frame of a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The session id: 16 bytes, lower-case hex, chosen by the client.
    pub session: String,
    /// The sequence number, per session and direction, from 0.
    pub n: u64,
    /// What it says.
    pub body: Body,
}

fn is_hex(text: &str, bytes: usize) -> bool {
    text.len() == bytes * 2 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A string field of at most `max` bytes; absent, longer or of another type is [`Close::Invalid`].
fn text<'a>(object: &'a Map<String, Value>, key: &str, max: usize) -> Result<&'a str, Close> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| s.len() <= max)
        .ok_or(Close::Invalid)
}

/// A plain JoinMarket nick: letters and digits, at most 32.
fn plain_nick(nick: &str) -> bool {
    !nick.is_empty() && nick.len() <= 32 && nick.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A directory location string: `host:port`, the characters a host name has.
fn plain_location(location: &str) -> bool {
    !location.is_empty()
        && location.len() <= 262
        && location
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

impl Frame {
    /// A frame of `session` numbered `n`.
    pub fn new(session: &str, n: u64, body: Body) -> Frame {
        Frame {
            session: session.to_string(),
            n,
            body,
        }
    }

    /// As JSON.
    pub fn encode(&self) -> String {
        let mut value = match &self.body {
            Body::Hello {
                relays,
                directory,
                network,
            } => {
                json!({"frame": "hello", "relays": relays, "directory": directory, "network": network})
            }
            Body::Challenge { nonce, admission } => {
                json!({"frame": "challenge", "nonce": nonce, "admission": admission.to_parts()})
            }
            Body::Open {
                nick,
                pubkey,
                proof,
                admission,
            } => {
                json!({"frame": "open", "nick": nick, "pubkey": pubkey, "proof": proof, "admission": admission})
            }
            Body::Opened => json!({"frame": "opened"}),
            Body::Wire { kind, line, more } => {
                let mut wire = json!({"frame": "wire", "type": kind, "line": line});
                if *more {
                    wire["more"] = Value::Bool(true);
                }
                wire
            }
            Body::Keepalive => json!({"frame": "keepalive"}),
            Body::Close(close) => json!({"frame": "close", "code": close.code()}),
        };
        value["s"] = Value::String(self.session.clone());
        value["n"] = Value::from(self.n);
        value.to_string()
    }

    /// From JSON. Every known field must have its type and form; unknown fields are ignored.
    pub fn decode(raw: &str) -> Result<Frame, Close> {
        if raw.len() > MAX_FRAME {
            return Err(Close::Invalid);
        }
        let value: Value = serde_json::from_str(raw).map_err(|_| Close::Invalid)?;
        let object = value.as_object().ok_or(Close::Invalid)?;
        let session = text(object, "s", 32)?;
        if !is_hex(session, 16) {
            return Err(Close::Invalid);
        }
        let n = object
            .get("n")
            .and_then(Value::as_u64)
            .filter(|n| *n <= MAX_SEQUENCE)
            .ok_or(Close::Invalid)?;
        let body = match text(object, "frame", 16)? {
            "hello" => {
                let relays: Vec<String> = object
                    .get("relays")
                    .and_then(Value::as_array)
                    .ok_or(Close::Invalid)?
                    .iter()
                    .map(|r| {
                        r.as_str()
                            .filter(|r| vortex_ng_nostr::valid_relay_url(r))
                            .map(str::to_string)
                            .ok_or(Close::Invalid)
                    })
                    .collect::<Result<_, _>>()?;
                if relays.is_empty() || relays.len() > MAX_HELLO_RELAYS {
                    return Err(Close::Invalid);
                }
                let directory = text(object, "directory", 262)?;
                let network = text(object, "network", 32)?;
                if !plain_location(directory)
                    || network.is_empty()
                    || !network.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err(Close::Invalid);
                }
                Body::Hello {
                    relays,
                    directory: directory.to_string(),
                    network: network.to_string(),
                }
            }
            "challenge" => {
                let nonce = text(object, "nonce", 64)?;
                let parts: Vec<&str> = object
                    .get("admission")
                    .and_then(Value::as_array)
                    .ok_or(Close::Invalid)?
                    .iter()
                    .map(|p| p.as_str().ok_or(Close::Invalid))
                    .collect::<Result<_, _>>()?;
                if !is_hex(nonce, 32) {
                    return Err(Close::Invalid);
                }
                Body::Challenge {
                    nonce: nonce.to_string(),
                    admission: Admission::from_parts(&parts).ok_or(Close::Invalid)?,
                }
            }
            "open" => {
                let nick = text(object, "nick", 32)?;
                let pubkey = text(object, "pubkey", 66)?;
                let proof = text(object, "proof", 128)?;
                let admission = text(object, "admission", MAX_TOKEN)?;
                if !plain_nick(nick) || !is_hex(pubkey, 33) || proof.is_empty() {
                    return Err(Close::Invalid);
                }
                Body::Open {
                    nick: nick.to_string(),
                    pubkey: pubkey.to_string(),
                    proof: proof.to_string(),
                    admission: admission.to_string(),
                }
            }
            "opened" => Body::Opened,
            "wire" => {
                let kind = object
                    .get("type")
                    .and_then(Value::as_u64)
                    .ok_or(Close::Invalid)?;
                let line = text(object, "line", MAX_FRAME)?;
                let more = match object.get("more") {
                    None => false,
                    Some(more) => more.as_bool().ok_or(Close::Invalid)?,
                };
                Body::Wire {
                    kind,
                    line: line.to_string(),
                    more,
                }
            }
            "keepalive" => Body::Keepalive,
            "close" => {
                Body::Close(Close::from_code(text(object, "code", 16)?).ok_or(Close::Invalid)?)
            }
            _ => return Err(Close::Invalid),
        };
        Ok(Frame {
            session: session.to_string(),
            n,
            body,
        })
    }
}

/// What one character of a line costs inside a rumor: escaped once in the frame's JSON and again in the
/// rumor's.
fn cost(c: char) -> usize {
    match c {
        '"' | '\\' => 4,
        '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 3,
        c if (c as u32) < 0x20 => 7,
        c => c.len_utf8(),
    }
}

/// Most a piece of a line may cost (see [`cost`]): a rumor then stays within what the Nostr channel's largest
/// wrap carries, so every wrap stays under the relays' 40,000-byte floor.
pub const MAX_PIECE_COST: usize = 16_000;

/// `line` as `wire` bodies: one, or pieces each costing at most [`MAX_PIECE_COST`], all but the last with `more`.
pub fn pieces(kind: u64, line: &str) -> Vec<Body> {
    let mut bodies = Vec::new();
    let mut start = 0;
    let mut spent = 0;
    for (at, c) in line.char_indices() {
        let c_cost = cost(c);
        if spent + c_cost > MAX_PIECE_COST && at > start {
            bodies.push(Body::Wire {
                kind,
                line: line[start..at].to_string(),
                more: true,
            });
            start = at;
            spent = 0;
        }
        spent += c_cost;
    }
    bodies.push(Body::Wire {
        kind,
        line: line[start..].to_string(),
        more: false,
    });
    bodies
}
