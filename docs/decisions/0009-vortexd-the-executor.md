# 9. vortexd: channel opens for another program

Date: 2026-12-23

## Status

Accepted. `OpenIntent` is built, on regtest, signet and testnet: mainnet stays refused. The other requests of the
contract are not.

## Context

bipnip agrees who opens which Lightning channel to whom, and asks an executor for the funding transaction. Its
`docs/executor-api.md` is the contract for that: one JSON request per connection on a unix socket, then a line for the
state the request is in whenever that has changed. vortex-ng adopts it with this record. The two projects share no code, and either can be
released alone.

`vortex-ng coinjoin --open-channel` (ADR 0004) already runs such a round, watched by a person. A daemon has nobody to
read "do not abandon this channel" and act on it, so it has to know, at any moment and after any crash, which of two
things is true of a pending channel:

- its funding transaction never went out and never can, so the channel must be abandoned;
- its funding transaction may be out, so the channel must stay until that confirms or can no longer.

Taking the second for the first loses the channel's coins. Taking the first for the second leaves a dead channel
pending, which costs a retry.

Whoever asked needs the same answer. A request has a deadline, and once that has passed without a channel bipnip opens
one in another way. A transaction that went out after bipnip was told "not yet" would open a second channel.

## Decision

- **One daemon, `vortexd`, for one wallet, one LND node and one Bitcoin node.** It runs the rounds of
  `vortex-ng-round`, as the command does: there is no second implementation of a round. Rounds run one after another.
- **It writes down each step before it takes it.** Each request has a file in `<wallet>.intents/`, replaced whole and
  synced: before the peer is asked to sign, once it has signed, and, with the signed transaction, before that is
  broadcast or kept anywhere else. Only the owner's Bitcoin node has seen it by then, asked whether it would take it. If
  the file cannot be written, the step is not taken. A file that cannot be read stops the daemon at its start.
- **So these files alone say whether a transaction may be out.** What the daemon does about a round that stopped,
  however it stopped, follows from them:

  | in the request's file | then |
  |---|---|
  | the peer was never asked | `failed` |
  | the peer was asked, and there is no signed transaction | it never went out and never will: the channel is abandoned, then `failed` |
  | there is a signed transaction | it counts as sent: `broadcast`, sent again while the node does not know it, and followed |

  Two checks stand behind the second row, for a file that is older than what happened (put back from a backup, say): if
  the round's own copy, `<wallet>.funding-<txid>.hex`, is there, or if the Bitcoin node knows the output, there was a
  transaction after all. The channel stays then, and the log asks for a person. A transaction that the round wrote down
  but did not get to keep is kept there by the daemon before the daemon sends it. That does not go for every transaction
  that is out: whoever asked has it from the `broadcast` line on and may send it sooner, and one that is deep enough in
  the chain is `confirmed` even if its copy could not be written. So the copy is a second look, and never a reason to
  think that there was none: that is for the request's file to say.
- **What is not certain is not told.** Whoever asks gets an `error` line without a state, and no round starts:
  - after a failed write, when the disk may hold the old version or the new one, until it has been written again. Before
    that, no channel is abandoned that the disk may have a transaction for: a later start could find it, and send it;
  - after a start, for a request in the second row, until the two checks are made, and for as long as one of them finds
    something.
- **The deadline is looked at where `broadcast` is written.** A round comes to `broadcast` only while more than a minute
  is left, and nobody is told anything about the request between that look and the write. So an earlier state that is
  told after the deadline is the last word: nothing went out, and nothing will. That it was told then is written down
  first, and holds from there on: a clock that is set back, or that is behind after a restart, does not bring the round
  back.
- **It abandons only a channel that LND lists as waiting for its funding transaction**, so a mistake here cannot touch
  a channel that is open. That takes one more LND permission than the command needs, `PendingChannels`, and the daemon
  does not start without it. A round lets go of the channel it has just opened itself, as the command does.
- **It takes only the LND node that was asked for a channel at its word that the channel is gone.** Another one, with
  which the daemon was started by mistake, knows of no such channel either. So a request's file has a hash of the node's
  identity from before the peer is asked. With any other node the channel counts as still there, and the log says why.
- **`confirmed` and `conflicted` are read from blocks**, from a hundred below the tip at the round's start: the
  transaction itself, or another one that spends one of its inputs, once it is `conflict_confirmations` deep. A block
  that leaves the chain takes what it held with it. No transaction index is needed, but every block since then is. A
  node that has pruned one is still given the transaction, and the log says what is missing.
- **A state is told only when it is true of the disk**: `broadcast` before the call that sends, since from there on the
  answer is unknown; `failed` and `conflicted` after the channel is gone, since whoever asked may open another one the
  moment it reads them.
- **That a transaction is given up is written down before its channel is let go.** From then on it is never sent again,
  not by the next start either, even if the other transaction that took its place has left the chain by then: LND may
  have let go of the channel already, and what the transaction pays would be lost.
- **A channel is let go, and `conflicted` told, only while a conflict is that deep in the chain.** LND can be away when
  it comes to that, and the chain can change before it is back. Nothing keeps the transaction from confirming then, and
  whoever asked has it too. So the channel stays, if it is still there, the request stays at `broadcast`, its coins are
  held, and the log says why, until a conflict is deep enough again. If the transaction itself is in a block by then,
  the log asks for a person: only LND can say whether the channel is still there. If it is not, that person ends the
  request, and the README says how: no state of the contract tells of a channel that is lost, and the daemon does not
  tell `conflicted` for it by itself. The chain is looked at once more when LND has answered, right before the channel
  goes, and again when it is gone, right before `conflicted` is told: a channel whose transaction has confirmed does not
  wait at LND any more, either. No look can rule out a change in the moment after it: that is part of the risk that
  `conflict_confirmations` is chosen for.
- **The owner's limits come first**: the largest channel, the most a round may cost and the number of channels in any 24
  hours are options without a default. A request over one of them is refused. One that still waits when the daemon is
  started again with lower ones is looked at once more: if its channel or its fee is too large now, or the number a day
  is 0, it is not run, and has `failed`. The number a day is counted when a request comes in, and not again. A request
  that failed before its peer was asked does not count.
- **No round takes a coin of a transaction that may be out.** The wallet reads only blocks, so such a coin looks
  unspent to it, and a round that spent it would take the other request's channel away. The daemon holds these coins in
  `<wallet>.claims` for ten minutes at a time, from when the transaction is written down, renewed whether or not a node
  answers. It takes the holds anew before every round, the first after a restart included. If it cannot, the round does
  not start. The round is told of these coins as well, and leaves them alone even if a hold has run out by the time it
  chooses its own.
- **The socket is for its owner**: mode 600, in a directory nobody else can enter, and the other end must run as the
  same user. A request's fields are all required and none may be unknown.
- **Mainnet is refused**, as everywhere in vortex-ng.

Five things the contract left open are settled here, and bipnip's copy is to say them too:

- **Asking again with the same `intent_id` and the same fields takes the request up where it is**, after a lost
  connection or a restart of either side. The first line back is the present state, with all that is known by then.
  The same id with other fields is an error, and starts nothing.
- **Once the deadline has passed, whoever asked asks again and goes by the first line.** `accepted`, `pending_channel`
  and `failed` say that nothing went out and nothing will. A `broadcast` line can have been lost with its connection, so
  no answer is not an answer.
- **A line with `error` and no `state` says nothing about the id**: a request may be running under it, or run later. It
  has no `intent_id` if none could be read, or if the request is of a kind that has no states. A request that is refused
  while another connection's is still being read gets one too, since that may be the same request, sent before and given
  up on: whoever asked asks again. Whoever sends a request again while an earlier connection still waits for its answer
  goes by the answer on the later one: `failed` on the earlier one does not speak for that.
- **`confirmed` comes at the depth at which a conflict ends the request**, `conflict_confirmations`. Until then the
  daemon goes on: if the block goes, it sends the transaction again, and it holds the coins all the while.
- **A request that is refused is not remembered.** The same one, sent again later, is looked at anew. So whoever goes
  another way after a refusal never sends that id again.

## Consequences

- Whoever can use the socket can spend the wallet's coins on channels to any node, up to the limits. It is one user's
  tool, not a service.
- A request is answered `failed` when nothing went out, whatever the cause: no makers, a node that is down, a peer that
  refuses. `vortexd` does not try again by itself.
- No request comes to `broadcast` in the last minute before its deadline, or after it. The sending itself can come
  later: a daemon that was stopped between the two sends the transaction when it is back.
- `failed` can take eight minutes when the round ends, or the daemon stops, after the peer was asked and before it was
  seen to sign: the peer's signature can still arrive at LND in that time, and the channel with it. LND never gives up
  such an open by itself, so a peer that signs even later leaves a pending channel behind. Nobody pays for it and it
  holds no coins. With the request's file at `failed`, it can be abandoned by hand.
- An open that the peer has accepted, but was not asked to sign for yet, is not in the request's file. If the daemon is
  killed there, or the LND node is away when the round lets go of it, the request has `failed`, and LND keeps that open
  until it restarts or loses the peer. It holds no coins.
- What is `confirmed` or `conflicted` stays so. If the chain changes deeper than `conflict_confirmations` after that, a
  channel that was let go does not come back, and the daemon does not send a transaction again. It cannot take back the
  copies that are out, though: it gave one to whoever asked, and any node that saw the transaction has one. Whoever
  asked must not send it after `conflicted`, and picks the number for what it would cost if somebody did. A change that
  reaches more than a hundred blocks below the round's start can hide a conflict from the daemon. The request then stays
  at `broadcast`, and the log says that the node does not take its transaction.
- The peer is not told that a channel was let go. One that had signed keeps its side pending for up to 2016 blocks if it
  runs LND, and by default takes no other open from the same node meanwhile. One that had only accepted the open may
  refuse another for about ten minutes.
- A transaction that cannot be kept beside the wallet (a full disk, say) is not sent until it can be. Its request stays
  at `broadcast`, and the log says why.
- A signed transaction that no node accepts, and no conflict makes impossible, keeps its request at `broadcast`. Its
  coins are held from other rounds for as long as the daemon runs. While it is down they are free again within ten
  minutes, and another command on the wallet could spend them.
- `<wallet>.intents/` is as good as the channels in it: a file that is deleted, or put back as it was before, makes the
  daemon forget a transaction that may be out.
- Coins come from the vortex-ng wallet only. `fund_from: "node"` is refused: LND's coins cannot yet pay for a channel
  opened inside a round.
- `MixIntent`, `RemixIntent`, `Address` and `RingIntent` are refused by name until they are built.
