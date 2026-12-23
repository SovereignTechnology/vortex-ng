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
  `autct-api` daemon. Pools whose transport is `vpn` are listed and not joined: vortex-ng reaches relays over
  Tor only, as joinstr-kmp and floresta do.

## Consequences

- joinstr's privacy properties are joinstr's, and users must be told where they differ from a JoinMarket round:
  - NIP-04 hides message content only; relays see who writes to which pool key and when.
  - Every admitted peer holds the pool's private key, so any peer can read every pool message and can forge
    messages from "the pool". The protocol's checks (credentials bound to the announcement, registrations
    that must sign identical outputs, the peer's own refusal to overpay) are what protect a coin, not the
    channel.
  - There is no change output: a wallet needs a coin of the right size first, and making one is an on-chain
    step of its own.
  - Without aut-ct a pool has no sybil defence at all.
- An admitted peer can post any input, and one bad input makes the whole transaction invalid. vortex-ng skips a
  registration it cannot use, as R4.5 has it, and goes on with the others:
  - one whose coin the node does not have as it was registered (spent, never there, another value or script);
  - one whose nSequence is a relative lock time (R6.2 names another), or whose script the round already spends or
    pays;
  - one whose signature it cannot check. It checks P2WPKH and P2TR key spends. The rules do not limit the coin
    types, so a round with another kind can finish among the other clients and not here.
- vortex-ng takes no part in a pool for more than 100 peers, where joinstr sets no maximum (R1.4): the work of a
  recovery round grows with the square of the peers.
- As a pool's creator it answers no join request once every output is registered. The pool is full then, and
  checking an aut-ct proof would hold up the round. R2.2 says whom a creator answers, not until when.
- vortex-ng follows joinstr's wire rules even where it would choose differently, and reports disagreements
  upstream (after Cameron has read them) instead of diverging.
- joinstr and its fuzzer are MIT; test vectors derived from them are used under that licence.

## Addendum: a JoinMarket maker and joinstr pools on one wallet (issue #51, 2026-11-24)

`vortex-ng pools`, `pool join` and `pool create` take part in joinstr pools from a wallet's own coins, and may
run while `vortex-ng maker` serves the same wallet. Two processes on one wallet must not put one coin into two
transactions, and must not hand out one address twice: each process derives the wallet afresh from the chain,
so both would start at the same next address.

- They share `<wallet>.claims`, read and written under an exclusive file lock: each coin a process holds, with
  a random token naming the process and a time the hold runs out, and the highest address index handed out on
  each chain (pit, mixdepth, receiving or change), which a wallet is moved past before it hands out the next,
  however many were handed out before. A maker holds the coins it shows a taker for a session's lifetime, a
  `coinjoin` for its round, a pool for the pool's. Coins someone else holds are not offered, counted in a
  maker's liquidity, or chosen. A coin whose round reached the node stays held until its hold runs out, by
  when the node shows it spent.
- The maker crate still does no I/O: it reaches the file through a `WalletClaims` trait.
- No mixdepth is reserved for pools: a pool takes a coin of the right size from the mixdepth it is told, and
  pays the next one, as a JoinMarket round does. A coin of the right size comes from a `coinjoin` of that
  amount, which leaves one in the next mixdepth.
