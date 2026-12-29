# 7. JoinMarket's onion directories and IRC beside Nostr

Date: 2026-11-18

## Status

Accepted. Supersedes ADR 0001's "No IRC, no onion directories, no direct peer sockets" and ADR 0002's
"vortex-ng is all-Rust (no C tor, no onion service), since there are no inbound connections". Everything else
in ADR 0001 and ADR 0002 stands. Work is tracked in GitHub issue #33 (milestone "Legacy channels").

## Context

ADR 0001 chose Nostr as the only message channel and named the cost: until joinmarket-ng ships the Nostr
channel, vortex-ng's market and the live JoinMarket market do not share liquidity. The project owner has now
asked for vortex-ng to work as legacy JoinMarket does, meaning joinmarket-clientserver, with its IRC and onion
directory channels, at the same time as Nostr, and to be able to bridge those channels to Nostr. His
statement of the situation: people still use joinmarket-clientserver.

What the two Python implementations run (code and release notes, not live measurements; nothing in this
project has connected to the live network):

- **joinmarket-clientserver v0.9.12** (2026-04-20, our pin), described in its release notes as "probably the
  final release of this implementation"; the repository is to be archived. Its default configuration runs
  the onion channel with five directory nodes **and** one IRC server, hackint, reached over Tor (`#joinmarket-pit`).
  All configured channels are used at once. Its message-channel code is the same as 0.9.11's, except that a
  received `!hp2` commitment must now be canonical hex before it is stored or announced.
- **JoinMarket-NG** (0.44.1, our pin): onion directories and direct onion connections only; it never
  implemented IRC. Its eight default mainnet directory nodes include the five above, so both implementations
  meet on the same directories.

So a joinmarket-clientserver user on defaults is on the onion directories and on IRC together, and a
JoinMarket-NG user is on the onion directories. No source read gives numbers of makers or volume.

Message channels share JMP-0001's private-message line, `from!to!command body pubkey signature`, signed by
the nick key over `body + hostid`. The `hostid` is `nostr-network` on Nostr, `onion-network` on the onion
directories, and on IRC a value the server announces. The signature covers neither the command nor the
recipient. On Nostr the gift wrap's seal authenticates the sender as well; on the other channels a sender is
only as trustworthy as the directory or server that forwarded the line.

## Decision

1. vortex-ng implements JoinMarket's onion-directory channel and IRC channel, wire-compatible with
   joinmarket-clientserver v0.9.12 and, for the onion channel, with JoinMarket-NG, and runs any combination
   of Nostr, onion directories and IRC at once. Onion directories come first (they reach both
   implementations' users), IRC directly after.
2. **Several channels at once** follows rules of its own rather than joinmarket-clientserver's collection:
   - A maker keeps one nick on every channel, as JoinMarket does. A session belongs to the channel its
     `!fill` arrived on; that nick's lines on other channels are ignored while the session lives.
   - A taker uses a different nick on each channel, so a maker never has to choose which channel to answer on,
     and the taker's channels cannot be linked through its nick. Within one round they can be linked anyway:
     every maker in it gets the same commitment and encryption key, and in the end the same transaction
     (issue #52). Keeping a separate key per maker would not change that, as the transaction is the same.
   - A line is verified against the `hostid` of the channel it arrived on. Routes are learned only from
     verified private lines, never from unsigned public ones. The strict nick check is used everywhere.
3. **No legacy channel is switched on before the maker and taker tolerate stray lines.** A line that verifies
   but does not fit the round (a duplicate, a line re-sent from another exchange) is ignored, never a reason to
   end the round. On channels without sender authentication, a received `!error` is logged, not acted on.
4. **Tor.** The legacy channels reach `.onion` hosts through a Tor daemon's SOCKS port (`--proxy`), each nick
   under its own SOCKS credentials, since the in-process Tor client is built without onion support. Whether
   arti's onion support can replace the daemon was investigated in issue #49: not yet (addendum below). A
   taker connects directly to the makers it chose that serve an onion, each connection on a circuit of its
   own, and falls back
   to directory relay for a maker it cannot reach or whose connection drops (issue #45). A maker can serve
   an onion of its own, the project's first inbound listener (issue #46): published through Tor's control
   port with `SAFECOOKIE` authentication, or one the operator's Tor already forwards to it. Takers of both
   reference implementations reach such a maker directly on regtest. While a maker's session waits for
   `!auth`, its answers follow the taker's latest line, and a repeated `!fill` is answered again with the same
   `!pubkey` (a few times at most), so a copy handed over by someone who saw it does not keep the taker from
   its answer. From `!auth` on, the session moves to another route only with a step encrypted for it, which
   only the taker can write. `vortex-ng maker --serve-onion` serves an onion the
   operator's Tor forwards; publishing one through the control port is not offered by the commands until it
   has been tried against a real Tor daemon (issue #52).
5. **IRC's signature domain** comes from the server. vortex-ng takes it once per connection, checks its length
   and characters, compares it with the value configured for that server, and freezes it; a channel whose
   domain could be confused with another active channel's does not start. TLS certificates are checked for
   ordinary host names; onion hosts are reached through Tor. IRC reassembly is bounded in size and time.
6. **Bridge**, after the above: a relay that lets a client without Tor use the onion directories, defined as a
   transport for the unchanged onion channel carried in Nostr gift wraps, specified as a draft in `docs/jmp/`
   and read by the owner before any code is written. Clients that do not implement the transport cannot be
   bridged.
7. **Live networks.** All of this is built and tested on regtest in throwaway VMs, against
   joinmarket-clientserver v0.9.12, JoinMarket-NG and a local IRC server. The public directory nodes, the public
   IRC servers, signet and mainnet are used only on the owner's explicit go. Mainnet wallets stay refused.
8. **Choosing channels.** `orderbook`, `maker` and `coinjoin` take `--relays`, `--directories` and `--irc` side
   by side and need at least one; none is on by default. `--directories` and `--irc` are refused on every
   network but regtest in this pre-release. Outside regtest they also need `--proxy`, a rule the commands
   already check, so it stands when the regtest limit is lifted. `orderbook` shows the channel each offer came
   from. The command help and the README state the table below.

## Consequences

What each channel shows, and to whom:

| channel | the operator sees | others on the channel see |
|---|---|---|
| Nostr (ADR 0002) | the recipient's key and timing of private messages; public messages | offers, `!orderbook`, `!hp2` |
| onion directories, relayed (`NOT-SERVING-ONION`) | every private line's sender, recipient, size and timing; the encrypted steps stay encrypted from an operator that only reads them, but `!fill` (order id, amount, commitment) and `!pubkey` are in clear text | public offers, `!orderbook`, `!hp2`; a nick's presence |
| onion directories, a taker connected directly | that two nicks are in contact (the maker's offer to the taker), none of the rest of their round, except a `!fill` the taker sends through the directories before it connects, as some do, with the maker's `!pubkey`, and the answers of a maker that replies through the directories anyway, as some do, `!pubkey` in clear text | the same |
| IRC | everything a directory sees, plus the server's own logs | the same as on onion |

- The table describes an operator that reads. One that also adds or changes lines can do more, because the
  signature covers neither the command nor the recipient (Context); how far that goes, and what to do about it,
  is tracked in issue #52.
- A maker's single nick, and the nick key's public key that every private line carries, link its presence on
  all its channels. That is JoinMarket's existing behaviour; vortex-ng documents it rather than changing it.
- The legacy channels add a dependency on a Tor daemon for anything beyond regtest, which ADR 0002 avoided.
- The drivers in `vortex-ng-node` become generic over a message channel; Nostr keeps its behaviour and its
  tests.
- The Nostr channel draft's rule that a nick key is used nowhere else now reads: nowhere outside JoinMarket's
  message channels; a maker may use its nick on other JoinMarket channels, a taker should use a different
  nick on each.

## Addendum: in-process Tor for onions (issue #49, 2026-11-24)

Investigated on arti 0.47, our pin then, by building the workspace in a throwaway VM with arti-client's
`onion-service-client`, `onion-service-service` and `vanguards` features added to the opt-in `tor` feature, and
running `cargo deny` on the result.

- **Connecting to onions** (`onion-service-client`, a stable feature) builds and adds one crate, `tor-hsclient`
  (MIT or Apache-2.0). `cargo deny` finds nothing new, and arti accepts onion addresses by default.
- **Hosting an onion** (`onion-service-service`, also stable) builds and adds five more: `tor-hsservice`,
  `growable-bloom-filter`, `k12`, `serde_bytes` and `xxhash-rust`. The last is under the Boost licence
  (BSL-1.0), which `deny.toml` does not allow yet. Two of its properties matter for a maker. The proof-of-work
  defence against floods of introduction requests (`hs-pow-full`) is behind arti's `experimental` flag and links
  LGPL code. And a service's keys go to arti's keystore on disk unless the experimental ephemeral keystore is
  used. C Tor has had that defence since 0.4.8, and `ADD_ONION` gives a service whose keys are never written.
- **Long-lived connections.** A failed circuit ends the streams on it; the onion channel already treats that
  as a dropped connection and reconnects to each directory with back-off (5 seconds, doubling to 10 minutes).
  What has not been tried is arti reaching an onion directory at all: that needs a Tor network, either the live
  one (decision 7: the owner's call) or a private test network in a VM, which needs C Tor's relays.

Decision: keep the Tor daemon, for both directions, for now. Connecting through arti is the next step when it is
wanted: `onion-service-client` in the `tor` feature, so the legacy channels can reach `.onion` hosts without a
daemon, once there is a Tor network to test it on. A maker's onion stays with the operator's Tor
(`--serve-onion`, or later the control port) until arti's proof-of-work defence leaves `experimental`.

## Addendum: where a line came from, and how long an announcement is believed (issue #52, 2026-11-25)

A line's signature covers neither its command nor its recipient (Context), so on a channel where a directory or
a server forwards lines, anyone on the path can deliver a line a peer once signed. Four changes narrow what that
can do to a round, none of which changes what a peer sends.

- **A maker is heard on the channel its `!fill` went out on.** A taker has a different nick on each channel and a
  maker answers where it was filled, so the same maker's lines on another channel are somebody else's.
- **First-hand and relayed keys have tables of their own.** `Channel::first_hand` says a line can only have been
  written by the peer it names: on Nostr (the seal names the writer), and on a direct onion connection (no
  directory can add a line to it). It is not `Channel::authenticates`, which a direct onion connection fails,
  because a directory chose whom the taker connected to. A taker answers a maker's `!pubkey` from each route
  kind separately: the first sixteen relayed ones, as before, and the newest four first-hand ones. A maker that
  starts the exchange again (joinmarket-clientserver's does when it gets a `!fill` twice) answers with a new key
  and only that one is live, which is why the newest are kept. Relayed keys can no longer crowd out the maker's
  own.
- **The `!fill`s go out together.** One at a time, each waited out the route's round trip, so the last maker
  heard of the round long after the first. All makers hear of it at once, and a participant that is against the
  round gets no head start.
- **Taker: `Taker::require_first_hand`** answers a `!pubkey` only when it came first-hand. It is off by default,
  because it would leave out every maker that answers through a relay whatever route the `!fill` took
  (JoinMarket-NG's makers), and joinmarket-clientserver's on IRC.

**A maker believes an announced commitment only after a delay** (`MakerConfig::announced_grace`, 300 seconds). A
`!fill` shows its commitment in plain text to whoever carries it, an `!hp2` announcement is unsigned and free to
send, and a maker refuses a `!fill` whose commitment it has heard announced. So whoever sees a round's `!fill`
can announce its commitment before the other makers have read theirs, and they refuse it. A round's `!fill`s go
out together and its honest announcements follow the first `!ioauth`, so a commitment announced moments before a
`!fill` is, in practice, that `!fill`'s own. What the refusal is for is a taker using a commitment again: it
limits how many probing rounds one coin buys, since each coin has three commitments (a `wsh0` coin six: three
for each of its two keys) and each probe uses one. That is untouched in the case that matters: a maker still
refuses a commitment it verified itself at once, one loaded from an earlier run, and any announcement older than
the window.

What the window costs: a commitment can be used against makers, one after another, for up to the window after
its first announcement. It could already be used against every maker at once, within seconds, by sending all the
`!fill`s together, so the window adds a slower way to reach the same makers and no more makers; the cost to the
prober, a coin's commitment, is the same. A maker can set the window to `0` to refuse at once, as before. The
two harnesses that check that every maker refuses an announced commitment set it to 2 seconds for the vortex-ng
maker they run, since they probe 5 seconds after the announcement.

Left as it was: a maker keeps one waiting session per commitment. Letting several wait (so that a throwaway
`!fill` could not hold the commitment) would let a copy under another nick see the maker's coins on the same
proof, which that rule exists to stop.
