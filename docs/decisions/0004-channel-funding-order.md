# 4. Channel funding: the taker opens, and signs last

Date: 2026-11-09

## Status

Accepted (normative text: `docs/jmp/jmp-draft-channel-funding-outputs.md`)

## Context

A Lightning funder must not let its funding transaction confirm before it holds the peer's `funding_signed`:
otherwise its coins sit in a 2-of-2 with no refund path. In a coinjoin, the funding txid is only fixed once the
transaction's inputs and outputs are fixed, and all participants sign the same transaction.

In JoinMarket the taker builds the transaction, collects every maker's `!sig`, then signs its own inputs and
broadcasts. All inputs are segwit, so the txid is known from the unsigned transaction.

External funding support (checked 2026-11-09): LND (psbt_shim with `no_publish`, `psbt_verify` with
`skip_finalize`, `TAPROOT=7` channels, private only), Core Lightning (`fundchannel_start/complete/cancel`, no
taproot), LDK (`unsafe_manual_funding_transaction_generated`, no taproot). Eclair and ldk-node have no API for
it. A remote LND drops a stalled open after 10 minutes and accepts one pending channel per peer by default.

## Decision

- Only the taker's equal-amount output can be a channel funding output. Makers need no change: they see an
  output of the pit's script type.
- Order: open the pending channel and learn the funding script; run the JoinMarket round; after every
  maker's `!sig`, hand the unsigned transaction to the Lightning node; receive `funding_signed`; only then
  sign the taker's inputs and broadcast (or `!push`).
- Taproot channels go in `tr0`; regular channels go in `wsh0`. Channels are unannounced by default.
- One `ChannelFunder` trait with LND, Core Lightning and LDK backends. Eclair and ldk-node get upstream PRs
  for external funding; both can already be the remote peer.

## Consequences

- Only the taker can strand a pending channel, and only by aborting after `funding_signed`; it then cancels its
  own pending open.
- The round has a deadline: from the Lightning node's `accept_channel` to `funding_signed` must fit the
  peer's reservation timeout.

## Addendum (2026-12-01): measured on LND, public channels, and bipnip's cycle

**Measured** (spike on LND v0.21.8, regtest; `tools/lnd-spike`):

- `OpenChannel` with `psbt_shim{no_publish}`, then `FundingStateStep.psbt_verify{skip_finalize}`, with a
  transaction of three equal P2TR outputs, the funding output one of them, opens a private taproot channel of
  LND's production type `TAPROOT` once it is signed and broadcast outside the open. In the spike the opening
  node's own wallet built and funded that transaction (`wallet psbt fund`), so it shows the order of the calls,
  not a transaction with inputs the node does not know. The older `SIMPLE_TAPROOT` (lncli `taproot-staging`)
  works the same; use `TAPROOT`.
- LND refuses an announced taproot channel ("taproot channels must be private"). An announced anchors channel
  funded the same way gets a P2WSH funding output and is announced.
- `shim_cancel` before `psbt_verify` leaves nothing pending. After `psbt_verify`, `AbandonChannel` with
  `pending_funding_shim_only` is refused ("not externally funded or not pending": LND goes by the channel's thaw
  height there, which only a `chan_point_shim` can set, never a PSBT shim), and it works with
  `i_know_what_i_am_doing`. The peer keeps its side pending until its own timeout. The draft's LND row now says so.
- A taproot channel's cooperative close to a delivery address is one input with one 64-byte key-path
  signature: on chain it is any single-key taproot spend.

**Public channels.** Unannounced stays the default and the draft's SHOULD stands. An announced channel is an
anchors channel in a `wsh0` round, opened only when asked and after the warning the draft requires. No
JoinMarket implementation has the `wsh0` pit, so such a round's makers are vortex-ng makers.

**bipnip's CoinJoin channel cycle** (bipnip ADR 0012; diagram in `docs/img/coinjoin-cycle.svg`) is what this is
for: a mix plan before the open (`mix --rounds N`, leaving out makers already used), the open as decided above,
and the close paid to a fresh vortex-ng address and mixed again (ADR 0008). `vortexd` serves the open to bipnip
over the executor contract in bipnip's `docs/executor-api.md`, and is to serve the other steps (ADR 0009).
