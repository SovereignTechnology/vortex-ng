# 6. joinstr as a second protocol

Date: 2026-11-15

## Status

Accepted

## Context

joinstr (gitlab.com/invincible-privacy) is the other coinjoin protocol coordinated over Nostr. Cameron wants
vortex-ng compatible with it. It is not JoinMarket over another transport:

| | JoinMarket (ADR 0001) | joinstr v1 |
|---|---|---|
| shape | a market: makers post offers, a taker pays them | a pool: one creator, N peers, one denomination, nobody is paid |
| discovery | offers (kind 31402), `!orderbook` | `new_pool` (kind 2022), signed by the pool's own key |
| messages | NIP-59 wraps of signed JMP-0001 lines, NaCl inside | NIP-04 to the pool key; once admitted, every peer holds the pool's private key and posts as it |
| inputs | any size, with change | one coin worth the denomination plus 500 to 5000 sats, no change |
| signing | `SIGHASH_ALL`, after seeing the whole transaction | one registration each, `SIGHASH_ALL \| SIGHASH_ANYONECANPAY` over the agreed outputs; anyone combines |
| sybil defence | fidelity bonds, PoDLE | optional aut-ct proof of an unrelated UTXO |
| failure | maker replacement | a recovery round: outputs re-registered under a linkable ring signature, inputs re-signed |

A JoinMarket maker cannot fill a joinstr pool and a joinstr peer cannot take a JoinMarket offer: the messages,
the trust model and the signatures differ. There is nothing to bridge.

## Decision

- vortex-ng speaks joinstr v1 as a **second protocol**, beside JoinMarket and sharing its wallet, chain backend,
  Nostr client and Tor. ADR 0001's rule is untouched: JoinMarket code paths do not change, and nothing of
  joinstr leaks into a JoinMarket round.
- The protocol lives in `vortex-ng-joinstr`, with no I/O, as `vortex-ng-core` does for JoinMarket. It is written
  to joinstr's `NIP.md` "Wire rules" and to `joinstr-difffuzz`'s `findings/RULES.md` (R1 to R8), at the
  revisions in `docs/upstream-pins.md`. Where those leave a detail open the Electrum plugin decides, as
  RULES.md says.
- rust-joinstr is read as a second reference and not linked: it brings its own wallet, Electrum client and
  Nostr client, and older pins.
- Conformance is shown the way joinstr's own clients show it: vortex-ng becomes an adapter in
  `joinstr-difffuzz`, the differential fuzzer that holds seven implementations to the same behaviour.
- The reference clients are Python and every client must derive the same numbers, so Python's arithmetic is
  reproduced exactly (`round` to even, `int` truncation, floor division, `==` across number types,
  `json.dumps` text): `vortex-ng-joinstr::pyjson` and `::rules`.
- Both roles are supported (joining and creating pools), the recovery round, and aut-ct through a local
  `autct-api` daemon. Pools whose transport is `vpn` are left out: vortex-ng reaches relays over Tor only, as
  joinstr-kmp and floresta do.

## Consequences

- joinstr's privacy properties are joinstr's, and users must be told where they differ from a JoinMarket round:
  - NIP-04 hides message content only; relays see when somebody writes to which pool key.
  - Whoever runs the pool's relay can join the pool, and then reads the messages as well as carrying them. An output
    and an input that came over one connection, or from one address, would be the same peer's. So every message in the
    pool goes out over a connection and a Tor circuit of its own, apart from the one the peer listens on, as the
    Electrum plugin's do too. Those after the output each wait for a time drawn at random first: an input for 20
    seconds to a minute, about as long as it takes to pick a coin, an output registered again for up to half a minute,
    a signature for up to ten seconds. An input also carries the transaction its coin comes from, as Electrum's do.
    Without Tor (`--direct`) the address gives it away all the same.
  - Such a relay still learns something by timing: an output follows shortly after the connection that listens for it,
    and a relay that keeps the last output from one peer for a while sees whose input comes later than the others'. It
    can also keep the others' inputs from a peer until only its own are left beside that peer's in a recovery round, and
    then knows whose the new output is. vortex-ng cannot prevent either.
  - The relay can tell messages of one program from those of another by how they are delivered. When a pool has only
    one vortex-ng peer, that is enough to know which output and which input are its own. The pool commands say so before
    they ask whether to go on.
  - Every message carries its sender's clock, so one that is some seconds off marks all that its owner sends.
    vortex-ng sends the exact time, as joinstr's clients do: a made-up one would mark a peer too.
  - Every admitted peer holds the pool's private key, so any peer can read every pool message and can forge
    messages from "the pool". The protocol's checks (credentials bound to the announcement, registrations
    that must sign identical outputs, the peer's own refusal to overpay) are what protect a coin, not the
    channel.
  - There is no change output: a wallet needs a coin of the right size first, and making one is an on-chain
    step of its own.
  - Without aut-ct a pool has no sybil defence at all.
- An admitted peer can post any input, and one bad input makes the whole transaction invalid. vortex-ng skips a
  registration it cannot use, as R4.5 has it, and goes on with the others:
  - one whose coin the node does not have as it was registered: spent, never there, or of another value or script.
    An unconfirmed coin is not there either, because its owner can still replace the transaction it comes from, and
    not every node has it. The rules do not say so;
  - one whose nSequence is a relative lock time (R6.2 names another), or whose script the round already spends;
  - one whose script an output of the round pays, but only for that round's own transaction. The recovery round has
    other outputs, and counting it there keeps anybody from putting a peer out by paying to the address of its coin;
  - one whose signature it cannot check. It checks P2WPKH and P2TR key spends. The rules do not limit the coin
    types, so a round with another kind can finish among the other clients and not here.
- Registrations count in both versions of PSBT. The rules name none. Bitcoin Core makes version 2 (BIP 370) since its
  release 32, and joinstr's command line client sends what its node has made. vortex-ng sends version 0, which every
  client reads.
- A round that fails says how far it came and what was skipped, with the reasons (R7.3).
- The pool commands put in P2WPKH coins only (the wallet's `sw0` pit), because nearly all the coins in a pool are of
  that kind: those of an ordinary Electrum wallet are. One of another kind would most likely be the only one in the
  transaction, and so would the output of that kind be: everybody could see for ever that they belong together. Nor do
  they put in a coin that comes from a transaction of more than 22 KiB. That transaction is shown with the coin. In the
  recovery round of a large pool the message that shows it would get too long for relays, and one without it would
  stand out as ours.
- An input is signed for the outputs that its owner counts. If nobody else counted the same ones, it would show
  everybody which of them is its owner's. The first outputs that the relay got count, as many as the pool has places.
  So:
  - vortex-ng reads all that the pool's key has ever sent, whatever date it carries.
  - It sends nothing, not even its output, in a pool where it sees a deletion, a message that expires before the pool
    closes, or many more messages than the peers have to send (over ten for each of them, or 400 in all), whether they
    can be read or not. Whoever holds the pool's key can do that, and a pool that is full could look open then.
    joinstr's clients neither delete a message nor let one expire.
  - Its input waits until its own output has come back from the relay. If the last place was taken before that, the
    pool is full without it.
  - Then its input waits for its time, and before it goes out vortex-ng reads all that has reached it by then. When one
    of these things has come up, or somebody has registered a coin for other outputs, the round ends for it, and its
    input is called back if the relay has not taken it yet. The round also ends when one output too many came within 20
    seconds of the last one: not everybody may have been sent the two in that order. As a rule no vortex-ng peer's
    input is out by then. A connection that is dead without its knowing can hide something all the same.
- When the connection was lost, or the relay has ended the subscription, neither its output nor its input goes out, and
  no recovery round begins, before the relay has sent what it has. What is on its way by then still goes out, and so
  does what it says in a recovery round that has begun. A relay sends what it has stored in another order, the newest
  first as a rule, so its input stays back when there are more outputs than places by then. The others may have waited
  for the relay too, so everybody has two minutes for an input again, as long as the last two minutes of the round are
  left for the recovery round.
- What keeps its input back may have kept back another peer's, who would be missing in the ring of the recovery round
  then. So when its own input is out already, vortex-ng starts no recovery round after a deletion, a message that
  expires too early, too many of them, an output too many, or a coin registered for other outputs. The same holds when
  the relay was asked to forget the pool's key (NIP-62): it may take nothing more from that key then, not even the
  input of a peer. A relay need not show everything it was sent, and nobody notices a message that it never took, so
  some can still be missing.
- Once its input is out a peer asks its node every few seconds about its own coin. Another peer may have finished the
  round with a message that never arrived here: the transaction is then found on the chain, that of the recovery round
  too. A coin that something else has spent ends the round after a minute.
- The recovery round is due 30 minutes after the last output, or when the pool closes if that is sooner, but not before
  everybody has had two minutes for an input. Users of joinstr's Electrum plugin pick their coin by hand once all the
  outputs are in, and the plugin waits as long for them. A peer that waited for less would be left with a small ring.
  The first round stays open meanwhile: an input that comes later still completes it.
- In the recovery round vortex-ng registers a new address, not the one it registered first. R8 does not say which.
- A key of vortex-ng signs in the recovery round of one pool only. `<wallet>.claims` keeps which keys have done so, for
  good, and a pool command takes no coin of such a key, nor one whose key belongs to a coin that another command is
  using. The record is made before the signature, and a key that is in it already does not sign. A wallet restored from
  its words has it only if its lines are put back.
- The ring of the recovery round is made of the coins each peer's own node shows, and the round completes only among
  peers with the same ring. So the pool commands refuse a node whose best block is more than three hours old, and every
  coin is judged again just before that round starts. The relay is asked something first, because a connection can be
  dead for two minutes before that shows, and an input be missing here that the others have. If the relay does not
  answer for two minutes though it is connected, the round starts all the same. For the coins the node has half a
  minute. If it answers nothing, the coins stay as they stand. If it answers about some of them only, there is no
  recovery round for us: whoever makes coins up can keep it busy, and a ring without those of the others would show
  whose the new output is. A peer of another client who registered an unconfirmed coin is in its own ring and not in
  ours, so that round cannot complete. joinstr's own clients offer no such coin.
- Any peer can end a round: by registering a coin and saying nothing in the recovery round, which needs everybody in
  its ring, or by any of the things after which vortex-ng starts none. It puts up with that, because the fewer there
  are in the ring, the more its signature tells about whose the new address is, and a round can be tried again. For the
  same reason it reads all that has come before it makes the ring. Nor does it start that round when more coins are
  registered than the pool has peers: somebody with many places could have each of the others make a ring of all theirs
  and one more. And it does not when the fee, which is higher for each peer than the first round's, would be over the
  limit (R7.4), or when all the others have begun the round with a ring of all the coins it counts but its own: they
  would not take its signature. The first round stays open then as well.
- vortex-ng takes no part in a pool for more than 100 peers, where joinstr sets no maximum (R1.4): the work of a
  recovery round grows with the square of the peers. Nor does it in one that closes more than a day from now (R1.6 has
  no maximum either), because the coin is held until then.
- As a pool's creator it answers no join request once every output is registered, because the pool is full then, nor
  once the pool has closed (R1.6). R2.2 says whom a creator answers, not until when. Until then it answers beside the
  round and not in it, one request at a time, because an aut-ct proof takes seconds to check and anybody can send one.
  It lets in no more at a time than there are places left, and nobody while the relay is away. Whoever is let in has a
  minute and a half for an output, and then the place is another one's. In all it lets in no more than four for each
  peer of the pool. After that nobody gets in any more, though the pool stays open. Credentials that the relay has not
  taken by the time the pool is full, or has closed, go no further.
- As a joiner it believes a refusal only when no credentials came while it waited: every peer has the pool's key, and
  can refuse in the pool's name.
- vortex-ng follows joinstr's wire rules even where it would choose differently, and reports disagreements
  upstream (after Cameron has read them) instead of diverging.
- joinstr and its fuzzer are MIT; test vectors derived from them are used under that licence.

## Addendum: a JoinMarket maker and joinstr pools on one wallet (issue #51, 2026-11-24)

`vortex-ng pools`, `pool join` and `pool create` take part in joinstr pools from a wallet's own coins, and may
run while `vortex-ng maker` serves the same wallet. Two processes on one wallet must not put one coin into two
transactions, and must not hand out one address twice: each process derives the wallet afresh from the chain,
so both would start at the same next address.

- They share `<wallet>.claims`, read and written under a file lock: each coin a process holds, with
  a random token naming the process and a time the hold runs out, and the highest address index handed out on
  each chain (pit, mixdepth, receiving or change), which a wallet is moved past before it hands out the next,
  however many were handed out before. A maker holds the coins it shows a taker for a session's lifetime, and
  for ten minutes once it has signed, when the taker can send the transaction at any time; a `coinjoin` holds
  its coins for its round, a pool until twenty minutes after its close, since its round can go on for the first
  ten. Coins someone else holds are not offered, counted in a maker's liquidity, or chosen. A coin whose round
  reached the node stays held until its hold runs out, by when the node shows it spent.
- A signed input can be used by whoever has it for as long as its coin is unspent, so such a hold outlives a round that
  did not finish (issue #73). It is taken before the signature leaves, so it stands when the command is stopped or
  killed, and a later, shorter one does not cut it. A pool's is taken before anything is sent: a command that is
  stopped before its input is out leaves the coin held as well. No time is certain. An honest taker is done within a
  maker's ten minutes, also one that opens a channel in the round. A stranger that asks for a signature and sends
  nothing keeps the coin that long from other commands on the wallet, up to three times with each coin of its own: from
  a `mix` that goes on with it, and from a maker that was started again, which cannot tell its earlier run's holds from
  another command's.
- The file is replaced whole, by a new one renamed into its place, so a failed write or a crash loses no claim. The new
  one belongs to the user the old one did, and the first one, like that of `<wallet>.podle`, `.commitments` and
  `.avoid`, to the wallet file's user, so a command run as root does not lock the others out. The directory must be
  writable, not only the file: a maker checks that before it offers anything.
- The maker crate still does no I/O: it reaches the file through a `WalletClaims` trait.
- No mixdepth is reserved for pools: a pool takes a coin of the right size from the mixdepth it is told, and
  pays the next one, as a JoinMarket round does. A coin of the right size comes from a `coinjoin` of that
  amount, which leaves one in the next mixdepth.
