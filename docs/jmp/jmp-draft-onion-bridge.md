---
jmp: TBD
title: Onion Channel Bridge over Nostr
author: sovtech
status: Draft
type: Standards Track
layer: Extension
created: 2026-11-18
requires: 0001, 0005
---

## Abstract

This specification lets a JoinMarket peer that cannot reach Tor use the onion directory channel. The peer runs
the ordinary onion channel, with its own handshake, its own nick authentication and lines signed for
`onion-network`, but instead of a TCP connection through Tor to a directory node it sends each wire message,
unchanged, inside a Nostr gift wrap to a **bridge**. The bridge holds one directory connection per bridged nick
and passes the messages through. It is a transport for the existing channel, not a new channel: directory
nodes and other peers see an ordinary peer that does not serve an onion (`NOT-SERVING-ONION`), and nothing in
JMP-0001 or JMP-0005 changes.

## Motivation

The onion directory channel is where JoinMarket's makers are: both joinmarket-clientserver and joinmarket-ng
meet on the same directory nodes, and they are onion services, reachable only through Tor. A peer in a browser,
on a phone without a Tor client, or in a deployment that only speaks Nostr cannot reach them. The Nostr message
channel does not help such a peer reach those makers until they run it too.

A bridge that translated between channels cannot exist: a private line is signed over its body and the
channel's signature domain (`hostid`), so a line signed for `nostr-network` is not valid on the onion channel
and the bridge cannot re-sign it without the sender's nick key. What a bridge can do is carry a peer's own
onion-channel traffic. The peer keeps its nick key, signs for `onion-network`, and runs the onion channel's
handshake and nick authentication itself; the bridge only moves bytes between Nostr and a directory
connection.

## Specification

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in RFC 2119.

### Roles

- **Client**: a JoinMarket peer that implements this transport. It holds its nick key.
- **Bridge**: a service with a long-term Nostr key (the bridge key) and a way to reach the directory nodes it
  serves (normally a Tor daemon). It never holds a client's nick key.
- **Directory node**: an unmodified onion directory node (JMP-0001, JMP-0005).

### Bridge announcement (kind 31404)

A bridge publishes one addressable event per network it serves, signed by the bridge key:

```json
{
  "kind": 31404,
  "content": "",
  "tags": [
    ["d", "mainnet"],
    ["directory", "<v3 onion>:5222", "<directory id for JMP-0005, if the node uses one>"],
    ["relay", "wss://relay.example"],
    ["admission", "pow", "24"],
    ["limits", "sessions=200", "per_directory=100", "lines_per_min=120", "bytes_per_min=200000"],
    ["expiration", "<unix time, at most 7 days ahead>"]
  ]
}
```

- `d` is the network name as the directories expect it in the handshake.
- Each `directory` tag names one directory node by its location string, exactly as the client will name it, and
  the identity it uses for nick authentication, if any. A bridge MUST NOT connect anywhere else.
- `relay` tags name where the bridge reads gift wraps addressed to it (at least one, at most five). It sends
  its own frames there too, and nowhere else.
- `admission` gives the cost of opening a session (see Admission). `limits` states the limits the bridge
  enforces, so a client can stay inside them.
- The kind numbers in this document are provisional, in the 21402/31402 range of the Nostr message channel.

### Tunnel frames

Every frame is a JSON object in the `content` of an unsigned rumor of kind 21404 with one `p` tag naming the
recipient, sealed and gift-wrapped as in NIP-59: the seal (kind 13) is signed by the sender's key (the tunnel
key or the bridge key) and NIP-44 v2 encrypted for the recipient, and the wrap (kind 1059) is signed by a
one-time key, carries a `p` tag for the recipient and a NIP-40 `expiration` at most 10 minutes ahead. The rumor,
the seal and the wrap carry the current time (no NIP-59 backdating: the receiver subscribes with `since`). A
receiver drops a rumor of another kind, or whose `p` tag is not its own key.

- The client's **tunnel key** is a fresh Nostr key per session. It MUST NOT be the nick key, and MUST NOT be
  reused for another session, so relays and the bridge cannot link a client's sessions through it.
- Frames from the client go to the bridge key on the bridge's relays; frames from the bridge go to the tunnel
  key on the relays the client named in `open`, which MUST be among the bridge's announced relays: a bridge
  never connects where a client points it.
- Each frame carries `"frame"`, its name from the table below, `"s"`, the session id (16 random bytes, lower-case
  hex, chosen by the client), and `"n"`, a sequence number per session and direction starting at 0: the
  client's `open` is 0, and so is the bridge's answer to it (`opened` or `close`); every later frame,
  `keepalive` included, takes the next number. A receiver MUST drop a frame whose seal is not signed by the
  session's tunnel key (after `open`) or by the bridge key, MUST drop duplicates (a gift wrap may arrive from
  several relays), SHOULD put frames back in order holding at most 64, none more than 64 ahead, and MUST close
  the session when a frame has been held for 30 seconds (a gap outlasted that, whatever came in order meanwhile).

| frame | direction | fields | meaning |
|---|---|---|---|
| `open` | client → bridge | `relays` (1 to 5 URLs), `directory` (one location string from the announcement), `network`, `nick`, `pubkey`, `proof`, `admission` | ask for a session, prove the nick and pay |
| `opened` | bridge → client | | the bridge has connected to the directory |
| `wire` | both | `type` (integer), `line` (string), `more` (boolean, optional) | one onion-channel message, unchanged, or a piece of one |
| `keepalive` | client → bridge | | the session is alive |
| `close` | both | `code` | the session ends; `code` is one of `done`, `refused`, `limit`, `idle`, `gap`, `directory`, `invalid` |

A frame that is not JSON, has a field this table names with the wrong type or form, or arrives in the wrong
state closes the session with `invalid`; fields the table does not name are ignored. A frame is at most 20,000
bytes of JSON.

A line too large for one gift wrap is split: each `wire` frame carries a piece of it, every piece but the last
with `"more": true`, all with the same `type`, in consecutive frames. A sender keeps each piece small enough that
its wrap's `EVENT` message stays within the Nostr message channel's 40,000-byte floor: counting each character
as it is escaped twice on its way into a rumor (`"` and `\` as 4 bytes, `\n`, `\r`, `\t`, backspace and form feed
as 3, other control characters as 7, anything else as its UTF-8 length), a piece costs at most 16,000. A receiver
joins the pieces and closes the session with `invalid` if a piece changes `type` or a joined line passes 65,536
bytes.

### Opening a session

1. The client sends `open`, paid as the announcement says (see Admission). The bridge MUST NOT answer, or keep
   anything for, an `open` that is not paid, whose rumor is dated more than 5 minutes from the bridge's clock,
   that names a relay the bridge did not announce, or whose rumor it has taken before (it remembers the rumor ids
   of paid `open`s for as long as their date is within the window). Answering for free would let anyone make the
   bridge work, publish and hold state at no cost; with no state between messages there is nothing to fill.
2. `proof` is a Bitcoin signed-message signature (as JMP-0005 uses) by the nick key over
   `jm-bridge-open-v2|<tunnel key hex>|<session id>|<rumor created_at>|<bridge key hex>|<directory>|<network>|<nick>|<pubkey>`,
   so it is good only for this session, from this tunnel key, at this time. The bridge answers `close` with
   `refused` for an unknown directory, another network, a bridge that is full, or a nick that already has a
   session to that directory through it, and with `invalid` when the signature does not check or `nick` is not
   the nick JMP-0001 derives from `pubkey`.
3. Otherwise the bridge connects to the directory and answers `opened`, or closes the session with `directory`
   when it has not reached it within 60 seconds. A client SHOULD wait for the answer longer than that, and MUST
   send `close` when it stops waiting. The bridge MUST read the client's frames while it connects, and end the
   session at a `close`, with no `opened` and nothing spent. It keeps any other frame until it has answered
   `opened`.
4. The client then sends its handshake as the first `wire` frame, written by the client itself, within 30
   seconds (the bridge closes the session with `invalid` otherwise). The bridge MUST check, without changing a
   byte of it, that it is a client handshake (`directory` false) for `nick` on the announced network with
   `location-string` equal to `NOT-SERVING-ONION` and no field but `app-name`, `directory`, `location-string`,
   `proto-ver`, `features` (booleans), `nick` and `network`, and otherwise close the session with `invalid`. It
   forwards it, and forwards the directory's answer. If the directory asks for nick authentication (JMP-0005),
   the challenge goes to the client and the client's proof to the directory; the transcript hashes the handshake
   line the client wrote, so it verifies unchanged.

### Passing messages through

The bridge forwards only these wire messages, and drops any other:

| from the client | from the directory |
|---|---|
| `PRIVMSG` (685), `PUBMSG` (687), `HANDSHAKE` (793, once, first), `NICK_AUTH_PROOF` (805, once, after a challenge) | `PRIVMSG` (685), `PUBMSG` (687), `DN_HANDSHAKE` (795), `NICK_AUTH_CHALLENGE` (803), `NICK_AUTH_RESULT` (807) |

- A `PRIVMSG` from the client MUST have the session's nick as its sender field, and a `PUBMSG` MUST start with
  `<nick>!PUBLIC`. The bridge drops anything else; it never carries a line in another nick's name.
- `GETPEERLIST` (791) and `PEERLIST` (789) are not forwarded: a bridged client cannot connect to peers directly,
  and a peer list would only tell it where others are.
- The bridge answers the directory's `PING` (798) with `PONG` (799) itself while the session is alive, so pings
  never cross Nostr.
- A line whose wire encoding, JSON included, is longer than 40,000 bytes is dropped in either direction; the
  session goes on.
- When the directory connection closes, the bridge sends `close` with `directory`; when the client sends `close`
  or stays silent, the bridge closes the directory connection.

### Keeping a session alive

From `opened` on, the client MUST send a frame at least every 60 seconds (`keepalive` if it has nothing else)
and the bridge MUST close a session that has been silent for 180 seconds (`idle`). A session lasts at most 6
hours, so that holding one keeps costing; a client that wants to stay longer opens a new one, with a new tunnel
key, and pays again. The bridge bounds each write to the directory and to its relays in time, so a peer that
stops reading cannot hold a session past these limits. Either end SHOULD send its next frame once one relay has
taken the last, without waiting for the others, so that a relay that never answers does not slow a session the
others carry. A connection to a relay may go and come back within a session: an end whose relays are all away
SHOULD keep its frame until one is back, for at least 15 seconds, before it gives the session up. It SHOULD then
also send again, as the same event, a frame that a relay had not answered when its connection went.

### Limits

A bridge MUST enforce, and state in its announcement:

- a total number of sessions, and a number per directory (a client cannot be told apart from another: its
  tunnel key is new each session and it names the bridge's own relays, so the admission cost is what limits
  one client);
- per session, a token bucket on lines and on bytes from the client (suggested: 120 lines and 200,000 bytes per
  minute, a burst of twice that), closing the session with `limit` when it is exceeded;
- per session, the same budget on what it passes from the directory to the client, dropping (not closing) what
  goes over it, public lines first, and checking every budget a line falls under before spending any: a public
  line goes to every session on the directory, so without this one peer's public messages would be multiplied
  by the number of sessions on the bridge's relays. The directory's handshake and the nick authentication pass
  once each, outside the budget, so the smallest budget still lets a session start;
- one session per nick per directory.

It SHOULD also bound the public lines it passes to all its sessions together, counting each copy (each is a
gift wrap on the relays), and the answers to `open` it publishes at once, dropping what goes over; a public line
may then reach some sessions and not others. It SHOULD keep its connections to one directory few enough that the
directory does not see it as abuse, and spread sessions over the directories it announces.

### Admission

A bridge charges for a session so that opening sessions costs the opener more than it costs the bridge, and it
charges before it does anything: the first frame of a session pays. `admission` in the announcement names the
method, and the client pays it in `open`:

- `pow <bits>`: the `open` rumor's id MUST have at least `<bits>` leading zero bits (NIP-13), and `admission` in
  `open` is `pow`. The rumor's content holds the nick proof, which signs the tunnel key, the session id and the
  rumor's date, so the work cannot be reused for another session or after the 5-minute window. Every bridge MUST
  support it. A bridge MAY ask for more bits as it fills (announcing them), since what one session costs is
  what limits how many one opener can hold.
- `token`: `admission` in `open` carries a bearer token the operator issued out of band (for example a Cashu
  token). A bridge MAY offer it, alone or as an alternative to proof of work. It checks the token before anything
  else, as it checks work, and answers nothing for one it did not issue or that is spent. It spends a session of
  the token only on a session it opens: once it has reached the directory, before `opened`, giving it back if
  every relay refused `opened` or stayed away. A bridge that cannot tell whether `opened` got out, or that stops
  between the spend and `opened`, keeps the spend: a crash costs at most the sessions being opened. It remembers
  the `open`s it spent on for as long as their dates are taken, across a restart too, so that a copy of an
  `open` (a relay may hand one to a restarted bridge) spends nothing. A refusal costs the token nothing, so a
  bridge MAY stop answering a token that makes many `open`s in a short time. A client sends a token only to the
  bridge that issued it: any bridge that reads one can spend it. A token that pays for several sessions links
  them at the bridge; work does not.
- `none`: only for a private bridge whose relays and key are not published.

### Unlinked messages

A peer that publishes a line from a throwaway nick so that it is not linked to its own (a maker's `!hp2`) does
so through a session of its own: a new tunnel key, session id and relay connection. The bridge sees both
sessions and their timing, as a directory sees both connections.

### Choosing bridges

A client SHOULD use more than one bridge, and SHOULD use the Nostr message channel as well where it can: a
single bridge, like a single directory, decides what its clients see.

## Backward Compatibility

Nothing changes for directory nodes or for peers that do not use a bridge. A bridged peer looks like any peer
that does not serve an onion: its handshake says `NOT-SERVING-ONION`, the directory relays its private messages,
and its lines are signed for `onion-network`. joinmarket-clientserver and joinmarket-ng need no change to trade
with it.

Only clients that implement this transport can be bridged. A joinmarket-ng peer on its Nostr message channel, or
any peer speaking only the Nostr channel, cannot reach the onion directories through a bridge, because its lines
are signed for `nostr-network` (see Motivation).

## Rationale

- **A transport, not a translation.** Re-signing lines would need the nick key. Carrying the client's own
  handshake, nick authentication and lines keeps the bridge unable to speak for the client.
- **One directory connection per nick.** joinmarket-ng's directory accepts a private line only from the nick
  that opened the connection it came on, so nicks cannot share a connection.
- **The bridge checks the sender.** JMP-0001 does not require a directory node to check that a private line's
  sender is the nick of the connection it came on. Checking it at the bridge keeps a bridge from becoming a way
  to send lines under other nicks, whatever the directory does.
- **A separate tunnel key.** The nick key stays a JoinMarket key only, used on Nostr only inside the seal of the
  Nostr message channel; the tunnel key is a throwaway transport key. The nick proof in `open` binds the two for
  the bridge, which sees the nick anyway.
- **Pings answered at the bridge.** A directory that pings its peers does so often enough that relaying pings
  over Nostr would cost more than the rest of an idle session; the tunnel's own keepalive tells the bridge the
  client is there.
- **Proof of work as the baseline.** It needs no account and no payment system, and every implementation can
  check it.
- **Payment first, one message.** An earlier version of this draft had the bridge answer a free `hello` with a
  nonce and keep it until a paid `open`. Anyone could then fill its table of waiting sessions, and make it
  publish an answer to each `hello`, for the price of a gift wrap. Binding the nick proof to the client's own
  tunnel key, session id and date instead of a bridge nonce lets the first message carry the payment, and the
  bridge keep nothing for one that does not.

## Security Considerations

**What the bridge learns:** what a directory node learns about each bridged nick: every private line's sender,
recipient, size and timing, and the contents of the plain-text steps (`!fill`'s order id, amount and
commitment, `!pubkey`); public messages; the nick's presence. In addition it learns the client's relay set and
the timing of its Nostr traffic. It does not learn the client's IP address, which only the client's relays see,
and, as long as it only relays what it is given, it cannot read the encrypted steps of a round, which are
encrypted end to end between taker and maker. A bridge that also adds or changes lines can do more than this
section says, as a directory node can: the draft does not claim otherwise.

**What the bridge cannot do:** sign a line as the client, change a line's body or sender without breaking its
signature, or complete nick authentication without the client. A line's command and recipient are not covered by
its signature, so a bridge can relabel those, as a directory can.

**What the bridge can do:** drop, delay or reorder the client's traffic; replay lines it has seen (as a
directory can; peers treat a line that does not fit their state as stray and ignore it); and show the client a
false view of the channel: offers and public messages from nicks it controls, since public messages on the onion
channel carry no signature. Fidelity bonds limit what such nicks can win; using several bridges and the Nostr
channel limits what one bridge can hide.

**Tokens** link the sessions they pay for, and the operator who issued a token out of band may know whom it went
to: a bridge that asks for tokens can link the nicks it carries for one client, round after round, a maker's
throwaway `!hp2` nick with its own, and maybe to a person. Work carries nothing that links sessions, so a client
that wants its nicks apart at the bridge uses a bridge that asks for work; that bridge still sees when each of
its sessions comes and goes, and may link them by that.

**Relays** see that a tunnel key and the bridge key exchange gift wraps, their sizes and their timing, and the
client's IP address. Per-session tunnel keys keep sessions apart; the relays the client chooses decide who sees
its address.

**Abuse of the bridge:** without the limits above a bridge is a free way into the onion network for anyone;
the fixed directory list, the fixed message types, the sender check, `NOT-SERVING-ONION` in every handshake,
the limits and the admission cost are each required.

**Directories** see many nicks arriving through the bridge. The bridge MUST reach each directory on a path of the
session's own (an isolated Tor circuit), or the directory could link all the nicks the bridge carries by their
shared circuit, including a maker's throwaway `!hp2` nick with its own. A directory that limits connections per
source cannot tell bridged peers apart; bridge operators SHOULD stay well inside what directories tolerate.

## Test Vectors

The vectors are in [`test-vectors/jmp-draft-onion-bridge.json`](test-vectors/jmp-draft-onion-bridge.json), and
`crates/vortex-ng-bridge/tests/vectors.rs` computes each value from the inputs there and checks it. The file holds
two lists of name and value pairs, all strings.

`inputs`:

- `nick secret`, `tunnel secret`, `bridge secret`, `directory nick secret`: 32-byte secret keys, in hex, each one
  byte repeated
- `session`: the session id; `created_at`: the `open` rumor's `created_at`
- `directory`: a v3 onion name in form only, with its port; `network`; `relay`; `work bits`: what `pow` admission asks
- `challenge`: the directory's JMP-0005 challenge

`vectors`, in this order. An `open`:

- `nick`, and `tunnel key` and `bridge key`, Nostr keys shown x-only; `nick pubkey`, the nick's compressed public key
- `open message`: what the nick proof signs; `open proof`: the `proof`
- `open frame`: the frame, the rumor's content
- `open nonce tag` and `open rumor id`: the rumor is kind 21404, `pubkey` the tunnel key, `created_at` from the
  inputs, that content, and tags `[["p", "<bridge key>"], <the nonce tag>]`. Counting the nonce up from 1, the one in
  the tag is the first that gives the id as many leading zero bits as `work bits` asks.

A frame's keys may come in any order; the rumor id covers the bytes sent, so it is the id of this content.

A handshake with nick authentication, after that `open`:

- `handshake sha256`: the SHA-256 of the client's handshake, the `line` of `client 1`
- `nick-auth message`: the ASCII bytes the client's JMP-0005 proof signs, a Bitcoin signed message by the nick key
  (JoinMarket-NG's domain `nick-auth-v1` follows the public key with no separator); `nick-auth signature`: its
  signature
- `bridge 0`, `client 1`, `bridge 1`, `bridge 2`, `client 2`, `bridge 3`: the session's frames in order (`client 0`
  is the `open`). Each `line` is the line the client or the directory wrote, unchanged; the directory's hello
  (`bridge 1`) is from a directory whose nick key is `directory nick secret`.

## Reference Implementation

vortex-ng, issue #48: `crates/vortex-ng-bridge` (the client's tunnel, which the onion channel uses as its way
to the directories, and the bridge service) and `crates/vortex-ng-node/tests/regtest_bridge.rs`, a CoinJoin on
regtest between a taker that reaches the directory only through a bridge and a maker connected to it directly.
The command line runs a bridge (`vortex-ng bridge`) and reaches directories through bridges (`--bridge`, an
`nprofile` of the bridge key and the relays where its announcement is found; with several, each directory goes
through one that announces it): `crates/vortex-ng-cli/tests/regtest_bridge.rs` takes a CoinJoin between a
bridged taker, a bridged maker and a maker connected directly. `crates/vortex-ng-bridge/src/tests.rs` trips
these limits against a relay and a directory in memory: the sessions in total and per directory, a client's
lines and bytes, the budget for what the directory sends (public lines first) and for public lines across
sessions, a line too long for the onion channel either way, `idle`, `gap`, a session's longest life, the
handshake's deadline, one session per nick, an `open`'s work and date, and a token's sessions, unknown and
spent tokens, a refusal, an unreachable directory, a client that gives up or an `opened` no relay takes, none
of which spends anything, a token's `open`s at a time, a relay that never answers beside one that works, and a
copied `open` that offers one, before and after a restart. No test trips the bound on answers to `open` on
their way or the deadline on each write. `vortex-ng bridge --tokens-file` asks for a token instead of work (it
does not offer both): `vortex-ng bridge tokens` mints them, 32 random bytes in hex each good for a number of
sessions, and the bridge keeps only their SHA-256 and a log of the sessions spent, with the id and date of each
`open` it spent on (`crates/vortex-ng-bridge/src/token.rs`). A client gives one per bridge with
`--bridge-tokens`.
