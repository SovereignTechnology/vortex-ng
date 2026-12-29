# 9. vortexd: channel opens and mixes for another program

Date: 2026-12-23

## Status

Accepted. `OpenIntent`, `MixIntent`, `RemixIntent` and `Address` are built, on regtest, signet and testnet: mainnet
stays refused. `RingIntent` is not.

## Context

bipnip agrees who opens which Lightning channel to whom, and asks an executor for the funding transaction; and for
mixing the coins before that, and after the channel is closed. Its `docs/executor-api.md` is the contract for that: one
JSON request per connection on a unix socket, then a line for the state the request is in whenever that has changed.
vortex-ng adopts it with this record. The two projects share no code, and either can be released alone.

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
  transaction itself, or another one that spends one of its inputs, once it is `conflict_confirmations` deep, or five
  blocks for a mix. A block that leaves the chain takes what it held with it. No transaction index is needed, but every
  block since then is. A node that has pruned one is still given the transaction, and the log says what is missing.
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
  A mix has no channel that could be gone, so its conflict ends it in one step.
- **A mix is rounds in a row, and each spends what the one before it paid this wallet, and nothing else.** The first
  sweeps the mixdepth it is given, or spends the one coin a `RemixIntent` names; from there on the journal says where
  the coin is, how many rounds are behind it, and when the next one may start. That time is drawn once and written
  down, so a restart neither shortens the wait nor starts it again.
  - A round is `confirmed` at five confirmations, which makers want of the coin a round commits to, and `conflicted` at
    five.
  - A round that stops before its transaction is written down ends the mix as `failed`. It is not tried again: whoever
    asked knows from the last line where the coins are.
  - The fee limit is shared out equally among the rounds.
  - What a mix is to start from, one coin or whatever lies in a mixdepth, is looked for for an hour before the mix has
    failed: what a channel's close pays may not have reached the Bitcoin node yet, and a block that leaves the chain
    takes what it held with it for a while. What is there, but held by another command or another request, is waited for
    until the deadline. While that node is still reading blocks, nothing is concluded from it, and no round of a mix
    starts: it may not know the makers' coins yet either.
  - `failed` with the reason `deadline` is said as soon as no further round could be out in time.
- **Rounds run one after another, and a mix that waits holds nobody up.** Of the requests that wait, channels go first,
  since somebody waits at the other end of each: also one that is asked for while the daemon goes through the mixes,
  each of which can take it a while, since it reads the wallet's blocks to see what lies in a mixdepth.
- **No round takes a coin that another open request needs.** The wallet reads only blocks, so a coin that a waiting
  transaction spends looks unspent to it, and a round that spent it would take the other request's channel away. The
  daemon holds these coins in `<wallet>.claims`: all that a transaction that may be out spends, from just before it is
  written down, what that pays a mix, and the coin a mix starts from or goes on with.
  - Each request holds them under a name of its own, not under the running program's: its rounds, whatever looks after
    it between them, and the daemon after a restart are one holder.
  - They are held for three days, begun anew every three hours whether or not a node answers, so that they are still
    held when the daemon was down over a weekend. They are let go with the request's last word, or as soon after it as
    the disk allows, and not held anew after it.
  - They are held anew before every round, the first after a restart included. If they cannot be, none starts: the
    request for a channel has `failed`, and a mix waits.
  - A round is told as well which coins the transactions of the other requests spend, or pay a mix, and leaves them alone
    even if a hold has run out by the time it chooses its own.
  - A start holds them before its socket is there, and ends if it cannot. So whoever waits for the socket before the
    next command on the wallet loses no coin of a mix to it, even if the claims file was lost.
  - What a mix is to sweep from a mixdepth is not held before its first round, nor what is to pay for a channel before
    the round that opens it. That round takes what is left there by then.
  - A round also leaves out every coin of its mixdepth that the Bitcoin node knows as spent, by whatever program.
- **An address is written down before it is told**, and the same `intent_id` gets the same one again. No other request
  does, and no round pays there, even if the wallet's claims file was lost, which counts the addresses for every
  command: the journal has the place of each one in the wallet, and the daemon counts that file up to the last of them at
  its start, before it makes another one and before a round starts. A new one is not given out while the Bitcoin node is
  still reading blocks, which may pay it.
- **There are at most 20 new addresses in any 24 hours**: a wallet restored from its words alone looks 1,000 unpaid ones
  ahead, so a program that asks for one after another by mistake needs weeks to hide a coin from it. One that was made but
  could not be written down is told to nobody. It stays the one for its `intent_id` for as long as the daemon runs, and
  counts like the others, once more if it is told a day later. No round gets that `intent_id`, nor one whose address is
  being made. The limit is for a program that asks too often, not for a disk that fails: an address is not counted if
  the wallet's claims file moved past it and could not be synced, or if the daemon ended before it was written down.
  With the claims file, a restored wallet looks past those too.
- **The owner's limits come first**: the largest channel, the most a round may cost and the number of channels in any 24
  hours are options without a default. One more option allows so many rounds of mixes in any 24 hours, none if it is not
  given. A request over one of them is refused. One that still waits when the daemon is started again with lower ones is
  looked at once more: if its channel or its fee is too large now, or its number a day is 0, it is not run, and has
  `failed`. The numbers a day are counted when a request comes in, and not again: a mix with all its rounds, whenever
  they run. What came to nothing does not count: a channel whose peer was never asked, or the rounds of a mix that sent
  nothing before it ended.
- **Sixteen requests for channels and sixteen mixes can be open at once.** They are counted apart, so that mixes, which
  can wait for days, take no channel's place.
- **The socket is for its owner**: mode 600, in a directory nobody else can enter, and the other end must run as the
  same user. A request's fields are all required and none may be unknown.
- **Mainnet is refused**, as everywhere in vortex-ng.

Some things the contract left open are settled here, and bipnip's copy is to say them too:

- **Asking again with the same `intent_id` and the same fields takes the request up where it is**, after a lost
  connection or a restart of either side. The first line back is the present state, with all that is known by then.
  The same id with other fields is an error, and starts nothing.
- **Once the deadline has passed, whoever asked asks again and goes by the first line.** `accepted`, `pending_channel`
  and `failed` say that nothing went out and nothing will; of a mix, they and `confirmed` say that no further round
  will. A `broadcast` line can have been lost with its connection, so no answer is not an answer.
- **A line with `error` and no `state` says nothing about the id**: a request may be running under it, or run later. It
  has no `intent_id` if none could be read, or if a request of a kind that has no states is wrong in itself. For an
  `Address` it is the only answer besides the address. A request that is refused while another connection's is still
  being read gets one too, since that may be the same request, sent before and given up on: whoever asked asks again.
  Whoever sends a request again while an earlier connection still waits for its answer goes by the answer on the later
  one: `failed` on the earlier one does not speak for that.
- **`confirmed` comes at the depth at which a conflict ends the request**: `conflict_confirmations`, or five blocks for a
  mix. Until then the daemon goes on: if the block goes, it sends the transaction again, and it holds the coins all the
  while.
- **A request that is refused is not remembered.** The same one, sent again later, is looked at anew. So whoever goes
  another way after a refusal never sends that id again.
- **A mix's lines carry the round they tell of (`round`), its transaction (`txid`), and where the coins are
  (`mixdepth`)**, the last on every line but `accepted` and `broadcast`, and not on the `failed` of a `RemixIntent`
  whose coin was never found. On `failed` and `conflicted` every round before that one is confirmed. The last round's
  confirmation is told as `done`, not twice.
- **A mix takes at most ten rounds, a day between two, and a week in all**: a maker that was in a round is left out for
  a week, so of a longer one nobody could say that no maker saw two rounds. If its deadline is more than a week away
  when a round is due, the computer's clock is behind (after a start without a network, say). No round starts then, and
  after an hour of that the mix has `failed`. Between the rounds of a `RemixIntent`, which names no gap, are 5 to 30
  minutes.

## Consequences

- Whoever can use the socket can spend the wallet's coins on channels to any node, and on fees, up to the limits. It is
  one user's tool, not a service.
- A request is answered `failed` when its round sent nothing, whatever the cause: no makers, or a peer that refuses.
  `vortexd` does not try again by itself. If the Bitcoin node does not answer when a round is due, a channel has failed
  too, and a mix waits for the node.
- No request comes to `broadcast` in the last minute before its deadline, or after it. The sending itself can come
  later: a daemon that was stopped between the two sends the transaction when it is back.
- `failed` can take eight minutes when the round ends, or the daemon stops, after the peer was asked and before it was
  seen to sign: the peer's signature can still arrive at LND in that time, and the channel with it. LND never gives up
  such an open by itself, so a peer that signs even later leaves a pending channel behind. Nobody pays for it and it
  holds no coins. With the request's file at `failed`, it can be abandoned by hand.
- An open that the peer has accepted, but was not asked to sign for yet, is not in the request's file. If the daemon is
  killed there, or the LND node is away when the round lets go of it, the request has `failed`, and LND keeps that open
  until it restarts or loses the peer. It holds no coins.
- What is `confirmed` or `conflicted` stays so. If the chain changes deeper than that number after it, a channel that was
  let go does not come back, and the daemon does not send a transaction again. It cannot take back the copies that are
  out, though: it gave one to whoever asked for a channel, and any node that saw the transaction has one. Whoever asked
  must not send it after `conflicted`, and picks the number for what it would cost if somebody did. A change that
  reaches more than a hundred blocks below the round's start can hide a conflict from the daemon. The request then stays
  at `broadcast`, and the log says that the node does not take its transaction or, if that was given up before, that no
  other one is deep enough in the chain now.
- The peer is not told that a channel was let go. One that had signed keeps its side pending for up to 2016 blocks if it
  runs LND, and by default takes no other open from the same node meanwhile. One that had only accepted the open may
  refuse another for about ten minutes.
- A channel's transaction that cannot be kept beside the wallet (a full disk, say) is not sent until it can be. Its
  request stays at `broadcast`, and the log says why.
- A signed transaction that no node accepts, and no conflict makes impossible, keeps its request at `broadcast`. Its
  coins are held from other rounds for as long as the daemon runs, and for close to three days longer. After that
  another command on the wallet could spend them.
- `<wallet>.intents/` is as good as the channels in it: a file that is deleted, or put back as it was before, makes the
  daemon forget a transaction that may be out.
- Coins come from the vortex-ng wallet only. `fund_from: "node"` is refused: LND's coins cannot yet pay for a channel
  opened inside a round.
- A close pays into mixdepth 0, where a `MixIntent` from there sweeps it together with whatever else is in it, and
  links the two. Whoever wants the close mixed alone sends a `RemixIntent` for it.
- Any coin of the wallet can be remixed, not only what a close paid: a taproot close looks like any other payment.
- Two requests for the same coin are both taken on, and the one that holds it first gets it. A `RemixIntent` holds its
  coin for as long as it is open. A round that opens a channel, or sweeps a mixdepth, chooses its coins before it
  connects to the makers' channels and holds them after that: if one of them is taken in between, its request has
  `failed`, and can be sent again under a new id. A `RemixIntent` that finds its coin held waits, and fails an hour
  after the coin was spent.
- `RingIntent` is refused by name until it is built.
