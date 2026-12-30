# vortex-ng

JoinMarket's coinjoin protocol over Nostr, beside JoinMarket's own onion directories and IRC, with Lightning
channel opens, in Rust.

vortex-ng is the successor to [LnVortex](https://github.com/ln-vortex/ln-vortex) (archived 2022), rebuilt
around JoinMarket's maker/taker market instead of a central coordinator:

- **JoinMarket semantics, Nostr transport.** The protocol layer (commands, NaCl sessions, PoDLE, fidelity
  bonds, per-pit transaction rules, maker and taker checks) follows JMP-0001 and the JMP extensions exactly.
  The message channel is Nostr relays. No coordinator.
- **Beside JoinMarket's own channels (regtest only so far, ADR 0007).** The onion directory nodes that
  joinmarket-clientserver and JoinMarket-NG use, and joinmarket-clientserver's IRC, at the same time as Nostr,
  so vortex-ng can share their market; then a bridge for clients without Tor. Tracked in issue #33.
- **Three pits.** `sw0` (P2WPKH, JMP-0001), `tr0` (taproot, JMP-0010), and `wsh0` (P2WSH 2-of-2, shaped
  exactly like a Lightning funding output; draft in this repo).
- **Lightning channel opens inside the coinjoin (LND, regtest only so far).** A taker's equal-amount output is the
  funding output of a private taproot channel (in `tr0`) or of an anchors channel, private or public (in `wsh0`);
  makers see an ordinary output of the pit's type: `coinjoin --open-channel`, under "Command line". It uses LND's
  PSBT funding shim (tested on v0.21.8); Core Lightning and LDK later. Any implementation can be the peer of an
  anchors channel; a taproot channel's peer must support simple taproot channels (LND does).
- **CoinJoin from a channel close.** A coin a Lightning channel close paid your wallet is recognised from
  the transaction that created it (a mutual close, a force close, or the sweep of one), and
  `coinjoin --from-closes` spends those coins and no others, so they are not merged with coins of another
  history. `coinjoin --from-lnd` does it from an LND node's own wallet, the node signing (ADR 0008). Closing is
  the moment a node's coins are easiest to link; this mixes them right after.
- **Upstreamable by construction.** Every protocol piece JoinMarket lacks is written as a JMP draft
  (`docs/jmp/`) for [joinmarket-ng](https://github.com/joinmarket-ng/joinmarket-ng) to adopt.

**Status: pre-release. CoinJoins work on regtest, over Nostr, and interoperate there with JoinMarket-NG. It is
unaudited: mainnet wallets are refused. Do not use it with real funds.**

## Documents

| | |
|---|---|
| `docs/decisions/` | Architecture decision records |
| `docs/jmp/jmp-draft-nostr-message-channel.md` | JoinMarket over Nostr: offers, public and private messages, relays, Tor |
| `docs/jmp/jmp-draft-wsh0-pit.md` | The `wsh0` pit for regular Lightning channel opens |
| `docs/jmp/jmp-draft-channel-funding-outputs.md` | A taker's coinjoin output as a Lightning funding output |
| `docs/upstream-pins.md` | The JoinMarket revisions vortex-ng is compatible with |

## Crates

| crate | role |
|---|---|
| `vortex-ng-core` | Protocol logic with no I/O: codec, nicks, offers, PoDLE, bonds, per-pit rules |
| `vortex-ng-channel` | The message-channel trait the drivers run over (Nostr, onion directories, IRC), and several at once |
| `vortex-ng-nostr` | The Nostr message channel |
| `vortex-ng-onion` | JoinMarket's onion directory channel |
| `vortex-ng-irc` | JoinMarket's IRC channel |
| `vortex-ng-bridge` | The onion channel carried over Nostr to a bridge: the client's tunnel and the bridge service (draft, regtest only) |
| `vortex-ng-wallet` | JoinMarket-compatible wallet (mixdepths per pit, fidelity bonds) |
| `vortex-ng-chain` | Chain backend over Core-compatible JSON-RPC (Bitcoin Core or rbitcoin) |
| `vortex-ng-ln` | LND: a node's coins and signatures for CoinJoins from its wallet, and channels opened inside a round |
| `vortex-ng-maker`, `vortex-ng-taker` | The two roles |
| `vortex-ng-round` | A taker's rounds on a wallet file: its coins, its channel, and the files the commands on one wallet share |
| `vortexd` | The daemon: channels opened inside rounds, and mixes, for a program that asks over a local socket (bipnip's executor) |
| `vortex-ng-cli` (binary `vortex-ng`) | The command line |

## The CoinJoin channel cycle

![The CoinJoin channel cycle: mixing, channels funded inside CoinJoins, a Mostro trade, closes mixed again](docs/img/coinjoin-cycle.svg)

Phases 1, 2 and vortex-ng's part of phase 4 are built, the rest is planned. The cycle is what vortex-ng is for in
[bipnip](https://github.com/SovereignTechnology/bipnip): every on-chain step of a Lightning trade's life. Coins are
mixed in `tr0` rounds, each with makers no earlier round used (phase 1: `mix --pit tr0`, see "Command line"). A
channel is funded as the taker's own equal output of a round, one round per channel (phase 2: `coinjoin
--open-channel`). The trade is to run over those channels on a Mostro instance (phase 3): between LND v0.21.8 nodes
in a lab, a payout by hop hint crossed a private taproot channel, and one by blinded path failed. Each channel's
cooperative close is to pay a fresh vortex-ng address, and that coin to be mixed again (phase 4). bipnip's ADR 0012
has the decisions and options; `vortexd` opens the channels, hands out those addresses and runs the mixes for it (see
"The daemon").

## Roadmap

M0 bootstrap + specs · M1 core (all pits, PoDLE, bonds, codec, test vectors) · M2 `sw0` over Nostr, interop
with joinmarket-ng · M3 `tr0` · M4 Lightning backends, `wsh0`, channel-funding outputs · M5 tumbler, channel
rings (JMP-0014), credential market (JMP-0012/13) · M6 external funding for Eclair and ldk-node upstream.

## Command line

`vortex-ng` has the wallet commands, `orderbook`, `maker`, `coinjoin`, `balance`, `coins` and `lnd-coins`,
`pools`, `pool join` and `pool create` for joinstr pools, and `bridge`, which carries JoinMarket's onion
directory channel over Nostr for peers that cannot reach Tor.

```
vortex-ng wallet new          --wallet <file> --network <network> [--words 12|24] [--birthday <height>]
vortex-ng wallet restore      --wallet <file> --network <network> [--mnemonic-file <file>]
                              [--bip39-passphrase | --bip39-passphrase-file <file>] [--birthday <height>]
vortex-ng wallet info         --wallet <file>
vortex-ng wallet addresses    --wallet <file> [--pit sw0|tr0|wsh0] [--mixdepth 0-4] [--count <n>] [--change]
                              [--new]
vortex-ng wallet bond-address --wallet <file> --locktime <YYYY-MM>
vortex-ng orderbook --network <network> where [--pit sw0|tr0|wsh0] [--wait <seconds>] [node]
vortex-ng maker     --wallet <file> where node (--fee-rel <fraction> | --fee-abs <sats>)
                    [--pit sw0|tr0|wsh0] [--txfee <sats>] [--min-size <sats>] [--max-size <sats>]
                    [--upkeep <seconds>]
vortex-ng coinjoin  --wallet <file> where node (--amount <sats> | --sweep) [--makers <n>]
                    [--min-makers <n>] [--mixdepth 0-4] [--destination <address>] [--pit sw0|tr0|wsh0]
                    [--fee-rate <sat/vB>] [--max-maker-fee <sats>] [--wait <seconds>]
                    [--allow-bondless-fees] [--strict-routes] [--avoid-used] [--min-confirmations <n>]
                    [--from-closes | --from-lnd lnd [--merge-closes]] [--yes]
vortex-ng mix       --wallet <file> --password-file <file> where node --rounds <n>
                    [--from-mixdepth 0-4] [--gap <min>-<max>] [--makers <n>] [--pit sw0|tr0|wsh0]
                    [--fee-rate <sat/vB>] [--max-maker-fee <sats>] [--wait <seconds>]
                    [--allow-bondless-fees] [--strict-routes] [--yes]
vortex-ng balance   --wallet <file> node [--pit sw0|tr0|wsh0]
vortex-ng coins     --wallet <file> node [--pit sw0|tr0|wsh0] [--mixdepth 0-4] [--closes-only] [--outpoints]
vortex-ng lnd-coins --network <network> lnd [--closes-only] [--outpoints]
vortex-ng bridge    --network <network> --relays <url[,url...]> --directories <host:port[,...]>
                    --key-file <file> [--pow <bits> | --tokens-file <file>] [--sessions <n>]
                    [--per-directory <n>] [--lines-per-min <n>] [--bytes-per-min <n>]
                    [--proxy <address> | --direct]
vortex-ng bridge tokens --key-file <file> --tokens-file <file> --out <file> [--count <n>] [--sessions <n>]
```

`where` is at least one of these, and none is on by default:

- `--relays <url[,url...]>`: Nostr relays. Outside regtest, `orderbook`, `maker` and `coinjoin` read each relay's
  NIP-11 document first, through Tor like the nicks (unless `--direct`) and on a path no nick uses. A relay is
  not used if it sends no document, if its document does not list NIP-40, or if it states limits the channel's
  events do not fit. Those limits are the draft's relay requirements: 40,000-byte messages, 39,000-character
  content, 4 subscriptions, 32 tags, and no AUTH, payment, restricted writes or proof of work. Use at least three
  relays run by different operators.
  The pool commands (joinstr, another protocol) use their relays as given. A relay named twice is used once.
  A maker or taker also names the relays it reads, and answers to it go there: at most four of them, those you
  named too first, and of the others no more than two for what anybody can ask a maker for. None is on this machine
  or its own network (`ws://localhost`, a private address; with `--direct` also an address of this machine's own, or
  a name that leads to one) unless you named it; on regtest such relays are allowed.
  This machine's clock has to be right to within ten minutes, and no more than a minute fast: relays may refuse
  what is dated further ahead. Messages dated more than ten minutes from it are dropped, here and by the others; an
  offer only when it is dated further ahead.
- `--directories <host:port[,...]>`: JoinMarket's onion directory nodes. A directory node that is not a v3 onion
  may be written `host:port#id`, with the identity its nick authentication names (JMP-0005); an onion's follows
  from its name. A command then names that identity in its nick proof when the directory node asks for one (the
  proof binds the nick to that label; it does not make the node prove it holds the identity, and a node that
  asks for no proof gets none, as with onions), `vortex-ng bridge` announces it, and through `--bridge` only the
  bridges that announce it are used for that node. A location given twice is taken once, with the identity given
  in either place; two different identities for one location are refused. Without `#id`, the first
  `--bridge` that announces the node decides its identity; a later one that announces another is not used for
  it, with a word on stderr.
- `--bridge <nprofile[,...]>`: one to four bridges (`docs/jmp/jmp-draft-onion-bridge.md`) that carry the onion
  directory channel over Nostr, for a machine that cannot reach Tor. Every directory node is then reached
  through a bridge that announces it, a different one for each connection in turn, and the next one when a
  connection through one fails. Without `--directories`, all the directory nodes the bridges announce, up to
  sixteen (with more, the command stops: name the ones to use). That takes the bridges' word for which
  directory nodes there are, so name them to decide that yourself. Only the relays an `nprofile` names are
  used for that bridge's sessions, whatever else it announces. A nick behind a bridge connects to nobody else,
  so `maker --serve-onion` is refused with it. A bridge that asks for a token is used only with
  `--bridge-tokens <file>`: a file only you can read, one line per bridge with its key and token, as its
  operator hands them out. Each token goes to its own bridge only, and pays for every session through it, so
  that bridge can link all your nicks there (a maker's throwaway `!hp2` nick with its own), and its operator
  may know whom the token went to. Bridges that ask for work have no token to link nicks by, though any bridge
  still sees when each session comes and goes.
- `--irc <host:port[,...]>`: JoinMarket's IRC pit, as joinmarket-clientserver uses it. IRC uses TLS with
  certificate checks unless the host is an onion (Tor encrypts it) or loopback. `irc://host:port` asks for plain
  text and works on regtest only.

`--directories`, `--bridge` and `--irc` work on regtest only in this pre-release and are refused on any other
network (ADR 0007). Outside regtest `--directories` and `--irc` also need Tor, so they refuse `--direct`;
`--bridge` is for machines without it. On several channels at once a
maker uses one nick on all of them and a taker a different nick on each, and a round stays on the channel its
`!fill` came on. An IRC server whose signature domain (its `NETWORK` name) could be mistaken for another
channel's is refused.

`maker --serve-onion <name>.onion:<port>` (with `--directories`, not `--bridge`) serves a v3 onion service that your Tor daemon
already forwards to `127.0.0.1:<port>` (in torrc, `HiddenServiceDir` and `HiddenServicePort <port>
127.0.0.1:<port>`). The maker listens there and names it to the directory nodes, so a taker can connect to it
directly and keep the rest of the round off the directories. Publishing an onion through Tor's control port is
not offered by the commands yet.

What each channel shows, and to whom (ADR 0007 has the reasons):

| channel | its operator sees | others on it see |
|---|---|---|
| Nostr relays | the recipient key and timing of private messages; public messages | offers, `!orderbook`, `!hp2` |
| onion directory nodes, relaying (a maker that serves no onion: a vortex-ng maker without `--serve-onion`) | every private line's sender, recipient, size and timing; the encrypted steps stay encrypted from an operator that only reads them, but `!fill` (order id, amount, commitment) and `!pubkey` are plain text | offers, `!orderbook`, `!hp2`; a nick's presence |
| onion directory nodes, when a taker connects to a maker's onion directly | that the two nicks are in contact (the maker's offer to the taker), none of the rest of their round, with two exceptions: a taker that sends its `!fill` through the directories before it connects, as some do, shows them that `!fill` and the maker's `!pubkey`; a maker that answers through the directories anyway, as some do, shows them its answers, `!pubkey` in plain text | the same |
| an IRC server | everything a relaying directory node sees, in its own logs | the same as on the directories |
| a bridge (`--bridge`) | for each nick it carries, what a relaying directory node sees, plus the relays that nick's tunnel uses and the timing of its messages there; not the nick's address, which only those relays see | what they see on the directories |

The table describes an operator that reads. A relaying operator that also adds or changes lines can do more,
because a line's signature covers neither its command nor its recipient; how far that goes, and what vortex-ng
can do about it, is tracked in issue #52.

`vortex-ng bridge` runs a bridge: it announces itself on its relays (one to five), reaches only the
directory nodes `--directories` names, with one connection per nick it carries, each on a Tor circuit of its
own (directly on regtest), and passes lines through within the limits it announces. Public lines have one
more limit, not announced: 600 copies a minute to all its clients together, each session a line goes to
counting once. Past it a copy is dropped and never sent later, so a public line (an offer, or a taker's
commitment) can reach some of the bridge's clients and miss others, on any directory. The bridge's key is
made in `--key-file` the first time, readable by its owner only, and kept there. At start it prints the
`--bridge` value clients give, an `nprofile` of its key and relays. Opening a session costs `--pow` bits of
work (default 24); vortex-ng's clients do up to 28 and leave out a bridge that asks for more. A bridge started
again does not answer the `open`s its relays held for it when it subscribed, since it cannot tell which it
answered before it stopped: a client whose `open` went out while the bridge was down gets no answer, and that
try fails after about 90 seconds (vortex-ng's clients go on to their next bridge; a later attempt sends a new
`open`). For its first ten minutes it counts on each relay saying when it has sent all it held (EOSE, as relays
do): it takes no `open` from one that does not until then (an open session's frames still come through), and none
at all if its relays held more than 100,000 `open`s its terms admit (each counted once, however many wraps carry
it; a token pays for those it sets aside from its 16 attempts). An `open` sent while it starts can go unanswered
even through a relay that has caught up, when a slower relay hands it over first; that try fails the same way. Past
100,000 it remembers none of those it drops, so a later copy of one can still open a session after the ten minutes,
while its date is within five minutes of the bridge's clock.

With `--tokens-file <file>` instead, a session costs one session of a token the operator issued.
`vortex-ng bridge tokens` mints them: `--count` tokens (default 1), each good for `--sessions` sessions (default
1), written to `--out`, a new file only its owner can read, one line per token (the bridge's key and the token)
to hand to one client. The tokens file keeps only each token's SHA-256 and how many sessions it was issued for;
a running bridge reads it again when it changes, so new tokens work at once and taking a line out revokes that
token; a file it cannot read as one (a bad line, writable by others, owned by another user, or with a second
name) accepts no token until it is fixed, and the bridge says so. Both files must sit in a directory, and below
directories, that only you or root can change (sticky ones like `/tmp` aside). A last line without its newline is one `bridge tokens` is still
writing: the bridge skips it and goes on, so cutting a line short does not stop the others. The sessions spent go
in `<tokens-file>.spent`, made with a new tokens file and written to disk before the bridge says a session is
open, with the id of each `open` spent on, so a restart neither gives a session back nor spends one twice. Keep
the two together: neither the bridge nor `bridge tokens` goes on with a tokens file that issues tokens and has
lost its log, and restoring an older log gives back the sessions spent since. Stop the bridge before moving,
replacing or restoring the log: one put in its place while it runs makes it accept no token until restarted. A
log that others could write, even for a while, may have been opened by them then, and a descriptor opened then
writes whatever is put in that file later: with the bridge stopped, restore a copy made before into a new file only
you can read and write, in the same directory, and rename it over the log (never copy over the log in place); or
start a new tokens file.
Only a session that opens costs one: a token's session is held while the bridge reaches the directory, given back
if it cannot or the client gives up meanwhile, and given back again (a `refund` line in the log) if every relay
refused the bridge's `opened` or stayed away. It stays spent if the bridge does not learn whether `opened` got out
(a relay did not answer in time, or its connection went before it did), or stops between writing the spend and
sending `opened`, or stops while a refund it owes is not written yet (a log that did not take it then is written
to at the next look that finds it fit): a crash costs at most the sessions opening at that moment and the
refunds still owed, and the restarted bridge does not answer those `open`s again. A refusal costs nothing,
though a token gets no answer past sixteen `open`s in a ten-minute window that starts with its first, and a
token the bridge did not issue or that is spent gets no answer.

A maker's single nick, and the nick key its private lines carry, link its presence on all its channels, as in
JoinMarket. A taker's nicks differ per channel, so they cannot be linked from one round to the next; within
one round the makers can link them, since every one of them sees the round's commitment and transaction.

`node` is `--rpc-url http://<host>:<port>` with `--rpc-cookie-file <file>` (or `--rpc-user <name>` and
`--rpc-password-file <file>`): a Bitcoin Core compatible node on the wallet's network. It is asked over plain HTTP
only, and its login does not go into the URL. A proxy in front of it has to say how long each answer is, to leave the
connection open after it, and to pass every call on that connection to the same node. An onion address is refused, here
and for LND, because its name would go to the system's DNS: give the local end of a tunnel to it.

- The wallet file holds the seed words encrypted under a password (Argon2id, AES-256-GCM-SIV; the format is
  in `crates/vortex-ng-wallet/src/file.rs`). It is created with mode 0600 and never overwritten.
- Passwords and seed words are asked on the terminal without echo, or read from a file only its owner can
  read (`--password-file`, `--mnemonic-file`). They are never taken from the command line or the environment.
- Networks: `regtest`, `signet`, `testnet4`, `testnet`. Mainnet wallets are refused in this pre-release.
- The words restore in joinmarket-ng too: same derivation paths (see `vortex-ng-wallet`).
- Keep the lines of `<wallet>.claims` with your backup, all but the `coin` ones
  (`grep -v '^coin ' <wallet>.claims`; a new wallet has none yet), and copy them again after rounds, listings
  and addresses that `vortexd` gave out. The words bring the coins back, up to 1,000 addresses past the last one
  that was paid on each chain. But they cannot tell which addresses were handed out, nor which coins may not go
  into another pool (below). Without the newest of these lines a restored wallet hands some addresses out
  again, and `wallet addresses` takes used ones for new until `balance` has found those that were paid. Run it
  with each `--pit` that was used, and again until the total stays the same: a payment that came late can move
  the search past coins of earlier blocks. Addresses that were handed out, or only shown, and never paid count
  towards the 1,000. If a coin is missing after a restore, list 100 more addresses of its chain (`wallet
  addresses --new --count 100`, with its `--pit`, `--mixdepth` and `--change`) and run `balance` for that pit
  again. Repeat until it is there: each listing moves the search 100 further.
- `<wallet>.claims` is not encrypted, and its `coin` lines name coins of your last rounds: leave those out of
  copies. It has to belong to the user that the wallet file belongs to, and it lies beside that file, also when
  `--wallet` names a link to it.
- `maker` runs until stopped. Every `--upkeep` seconds (30 by default) it brings the wallet up to the chain's
  tip and sizes its one offer to what the wallet can put into a round; it renews its announcement before it
  expires and withdraws it when there is too little to offer. Coins the node already shows as spent are
  never put into a round.
- `coinjoin` does one CoinJoin as the taker, from one mixdepth to the next mixdepth of the same wallet or to
  `--destination`. It leaves out coins that another command on the wallet holds, or that the node already shows as
  spent. It merges no more coins than the round needs, bounds each maker's fee (0.1 % of the amount
  and at least 2,000 sat unless `--max-maker-fee` says otherwise), takes makers without a fidelity bond only
  at a zero fee unless `--allow-bondless-fees`, shows what it is about to do and asks before sending anything
  (`--yes` skips the question). The transaction is checked with the node before it is broadcast.
- `coinjoin --strict-routes` answers a maker's `!pubkey` only when it came by a route no relay could have added
  it to: Nostr, or a direct connection to the maker's onion. A directory or an IRC server can deliver any line a
  maker ever signed (a line's signature covers neither its command nor its recipient), and without the switch
  the taker answers such a line too, up to sixteen per maker, in a table separate from the first-hand keys,
  which relayed ones cannot crowd out. With it, a maker that answers only through a relay (JoinMarket-NG's makers
  do, whatever route the `!fill` took, and joinmarket-clientserver's on IRC) cannot be filled at all. Off by
  default for that reason.
- **Channel closes.** Close a channel with one of the wallet's addresses as the delivery address (LND
  `closechannel --delivery_addr`, Core Lightning `close <id> <timeout> <address>`; `wallet addresses --new` shows
  one that nobody has). `coins` then marks what the close paid, `coins --closes-only` shows only those, and
  `coinjoin --from-closes` spends only those. Recognition reads the one transaction that created each coin
  (BOLT 3's shapes), so it needs no node's help. It is evidence, not proof, and it sees only what a close or
  a sweep pays this wallet *directly*: a force close that the node sweeps into its own wallet, and the coin
  sent on from there, look like an ordinary payment. A taproot channel's mutual close is a lone key-path spend
  and is not recognised either. Outpoints are printed only with `--outpoints`. Nothing watches for closes or
  spends by itself.
- **From an LND node's own wallet**, force closes included. `lnd-coins` marks coins by the node's close records,
  and `coinjoin --from-lnd --mixdepth <n>` spends one with the node signing: the amount goes to this wallet, the
  change back to the node. `lnd` is `--lnd-rest <host:port> --lnd-tls-cert <file> --lnd-macaroon <file>`.
  - It never takes what the node must keep to fee-bump its open anchor channels, and merges coins of different
    channels only with `--merge-closes`.
  - LND cannot prove a PoDLE, so mixdepth `<n>` must hold a small coin of the pit to commit to: five
    confirmations, a fifth of the amount, not from a CoinJoin, used for one round only. **The makers see that
    coin and can link it to the round.**
  - LND pays closes to P2TR, so its close coins need `--pit tr0`, a market that is only vortex-ng and
    joinmarket-ng's Taproot branch today. For the wider `sw0` market, close cooperatively with a `sw0` address
    of this wallet as the delivery address and use `--from-closes`.
  - **A macaroon that may sign can spend every coin of the node's wallet.** Keep it mode 600, and bake it for
    exactly these calls (not `signer:generate`, which also reaches channel and identity keys):

    ```
    lncli bakemacaroon --save_to vortex-round.macaroon \
      uri:/lnrpc.Lightning/GetInfo uri:/walletrpc.WalletKit/ListUnspent \
      uri:/lnrpc.Lightning/ClosedChannels uri:/lnrpc.Lightning/WalletBalance \
      uri:/walletrpc.WalletKit/LeaseOutput uri:/walletrpc.WalletKit/ReleaseOutput \
      uri:/walletrpc.WalletKit/NextAddr uri:/signrpc.Signer/ComputeInputScript
    chmod 600 vortex-round.macaroon
    ```

    The first four calls are enough for `lnd-coins`.
- **Into a Lightning channel, opened by the round** (issue #65, ADR 0004). `coinjoin --amount <capacity>
  --open-channel <node key>[@host:port] lnd` makes the taker's own equal output the funding output of a channel
  from your LND node to that peer, paid with this wallet's coins. The makers see an ordinary output of the pit.
  - A private taproot channel (the default) needs `--pit tr0`. `--public` opens an announced anchors channel and
    needs `--pit wsh0`; announcing it publishes that output as a channel. A private channel is opened with an
    alias, so its invoices do not name the output either: both nodes need `protocol.option-scid-alias`. LND
    keeps 10,000 sat of the node's own wallet per announced anchors channel (at most 100,000), and a `--public`
    open is refused before the round when the wallet holds less.
  - The taker signs only once the peer has signed the channel's first commitment for this very output. If the
    round fails before the broadcast, the command lets the channel go: cancelled before the peer signed,
    abandoned after. The peer keeps its side until its own timeout, and may refuse another open from the same
    node until then.
  - **The signed transaction is kept in `<wallet>.funding-<txid>.hex` before it is broadcast**, whole or not at
    all; the channel can open only with this one. Send it by hand (`bitcoin-cli sendrawtransaction`) if your node
    never took it, and delete the file once the channel is open. A transaction that cannot be kept (a full disk,
    say) is not broadcast. The channel stays pending then: abandon it by hand only if there is no such file, and none
    ending in `.hex.new`, since whoever finds the transaction there can send it.
  - **If the broadcast call fails, or the coins' hold ends just before it, the channel stays pending, and the
    command says so.** The transaction may be out all the same, or be sent by hand. Do not abandon such a channel
    while its transaction could still confirm: its coins would be lost. It is safe once another transaction that
    spends one of its inputs has confirmed. A Bitcoin node that is only restarting is waited for, while the
    round's coins are held.
  - If the process is stopped or killed during the round, nobody lets the channel go. The command names the
    channel's outpoint and that file before it asks the peer to sign. Once the command has ended, a channel your
    node lists as pending at `<txid>:<vout>` is safe to abandon (`lncli abandonchannel --i_know_what_i_am_doing`)
    only if there has been no `<wallet>.funding-<txid>.hex`, and none ending in `.hex.new` (left by a command
    stopped while it wrote the file): neither is there, and you have neither deleted one nor sent the transaction
    from one. Otherwise the rule above holds. Go by the files, not by what the command printed: a lost terminal or
    a closed pipe shows less than happened.
  - **The Bitcoin node (`--rpc-url`) must be your own, over loopback or a tunnel.** It is asked whether it would
    take the signed transaction before the channel is past letting go. A node, or somebody in between on plain
    HTTP, that kept the transaction, called it refused and sent it after the channel was abandoned would lose
    you the channel's coins.
  - The peer waits eight minutes for the whole round, so `--wait` is at most 120.
  - LND opens no channel while it takes in a new block. The command asks again for up to a minute, before anything of
    the round is held or shown to a maker.
  - **This macaroon is as good as the node's money.** LND has no permission for "open with a funding shim only":
    whoever holds it can open channels with the node's own coins and abandon its channels, which can lose their
    coins. Keep it mode 600, and bake it for exactly these calls (`WalletBalance` only for `--public`):

    ```
    lncli bakemacaroon --save_to vortex-open.macaroon \
      uri:/lnrpc.Lightning/GetInfo uri:/lnrpc.Lightning/OpenChannel \
      uri:/lnrpc.Lightning/FundingStateStep uri:/lnrpc.Lightning/AbandonChannel \
      uri:/lnrpc.Lightning/ConnectPeer uri:/lnrpc.Lightning/WalletBalance
    chmod 600 vortex-open.macaroon
    ```
- No command hands out an address twice: each is written to `<wallet>.claims` (the highest index per pit,
  mixdepth and chain) before it leaves the process, and every command starts past them, so a failed or
  unconfirmed round's addresses do not come back in the next one, whichever command or process asks. What
  `wallet addresses` shows counts as handed out too: no round uses it any more. It marks the addresses that
  were handed out before, and `--new` shows one that was not (with `--count <n>` that many, 100 new ones at
  most at a time). It goes by this file and does not look at the chain. An address that an older version
  showed is not in it until it is listed once more.
- By default `coinjoin` needs every maker it asked for. With `--min-makers <n>` it leaves out a maker that fails
  or does not answer within 60 seconds and goes on with at least `n`, up to the moment the transaction goes out;
  after that every maker in it has to sign. Fewer makers is a smaller anonymity set, and another maker in the
  round, or whoever carries the lines, can get an honest maker left out, so `n` is also how far they could thin
  out a round. A `--sweep` has no change output, so the fee of a maker left out that way goes to the miners; the
  command says how much that can be at most.
- Every PoDLE commitment sent is first written to `<wallet>.podle` (the public value makers broadcast, one
  per line), right before the first maker is asked to join: from then on it is spent, even by a round that
  fails, and each coin has three. A round that ends sooner (too few suitable makers, say) costs none. Commands on
  one wallet take turns at the file, but a vortex-ng older than this one writes it without waiting its turn: stop
  every older command on a wallet before running this one on it, or the two could send one commitment twice.
- `maker` keeps the commitments it has seen used in `<wallet>.commitments`, so a restarted maker still
  refuses them: the ones it verified before showing its coins (on disk first; if that write fails, the round
  is refused) and the ones others announced (`!hp2`). The file holds the public values only, and is rewritten
  from what the maker remembers when it grows, so a flood of announcements cannot fill the disk.
- `orderbook` lists what the makers answer, with the channel each answered on, and verifies their fidelity
  bonds when given a node.
- `pools` lists the open joinstr pools on the relays named (ADR 0006): reached over Tor, without an aut-ct
  requirement. `pool join --pool <id|key>` joins one (by its key it is found however many others a relay has)
  with a confirmed `sw0` coin of the wallet's `--mixdepth` (0 by default) worth the pool's denomination plus 500
  to 5000 sat; `pool create --denomination <sats> --peers <n>` announces a pool on the first relay named, hosts
  it and joins it the same way. The output, the denomination less a share of the mining fee, goes to the next
  mixdepth; nobody is paid, and there is no change, so the coin must be the right size first (`coinjoin --amount
  <sats>` leaves one in the next mixdepth). The node must have caught up with the network, because it decides
  which of the other peers' coins count. When inputs are still missing 30 minutes after the last output, or when
  the pool closes, the peers who are left can finish without the others, if all of them answer: your output is
  then at another new address. Relays see when somebody writes to a pool's key; every peer holds the pool's key
  and can read every pool message; a pool without aut-ct has no defence against one party taking many places.
  Whoever runs the pool's relay can join the pool too. So each message goes out over a Tor circuit of its own,
  and the relay cannot tell by the connection that an output and an input come from the same peer. With
  `--direct` it can: both come from your address. Over Tor, too, it learns something by timing. It can tell one
  program's messages from another's, which is enough when nobody else in the pool uses vortex-ng. And it can
  keep the others' inputs from you, until those who are left are you and its own places (ADR 0006). A pool that
  closes more than a day from now is not listed yet: your coin would be held until then. One that was announced
  more than a week before its last day is not listed at all. A coin that was in a pool's recovery round is not put
  into another pool: send it through a `coinjoin` first.
- `coinjoin --sweep` spends every spendable confirmed coin of the pit (`--pit`, `sw0` unless given) in the
  mixdepth, with no change output, as JoinMarket's sweep does; coins of the other pits stay where they are, and
  so does a coinbase output under 100 confirmations (consensus lets it be spent only then). The amount is what
  is left once the chosen makers' fees and the mining fee are paid, worked out when the makers are known.
  Without `--fee-rate` that is the node's estimate, up to 100 sat/vB: above it the command stops and wants the
  rate. `mix --rounds <n>` does `<n>` sweeps in a row, mixdepth to mixdepth, each (the first included) waiting
  for the five confirmations makers ask of a commitment, and the later ones a random gap (`--gap`, minutes) too.
  A round spends no coin shallower than that (`coinjoin --min-confirmations 5`), so a payment that reaches the
  mixdepth during the mix stays behind until it is five deep. Each round leaves out the makers, and the fidelity
  bonds, of the rounds before it, however long the mix runs: they are kept in `<wallet>.avoid` for a week past
  the mix's last round, which `coinjoin --avoid-used` reads and adds to too. A maker is known by its nick and
  its bond, so somebody who runs several makers can be met again, as can a maker without a bond once it takes a
  new nick, and two rounds that run at once on one wallet may use the same maker. A node that goes away between
  rounds (a restart, say) is waited for, up to a day; one that goes away during a round can end it, and the mix
  with it. Every round spends the coin the one before it paid, and a mix whose coin something else spent stops.
  Makers see ordinary rounds (issue #63; phase 1 of bipnip's CoinJoin channel cycle).
- The commands that spend coins share `<wallet>.claims` beside the wallet file: every coin a maker's round, a
  `coinjoin`, a pool or `vortexd` holds, until when, and the highest address index handed out on each chain,
  read and written under a file lock. A coin one of them holds is never put into another's transaction and no
  address is handed out twice, so a `maker` and `pool` commands can run on one wallet at the same time (issue
  #51). All commands on one wallet must come from the same build: stop them all before you update vortex-ng,
  since one of an older version can miss what a newer one writes, and refuses the file once it has a line that
  it does not know. A coin a maker signed for stays held for ten minutes when the round does not finish, and one
  that went into a pool until twenty minutes after the pool closes: others have the signature, and may still use
  it. The pool's hold stands from your yes to "Proceed?" on, also when the command is stopped before its input
  is out; one that ends by itself before that lets go of the coin at once. While it asks, it holds the coin
  for ten minutes at the most, also when you stop it there. Before each round from its second on, a `mix`
  waits until its coin is free, for a day at the most each time; a command that takes the coin while a round
  is starting ends the mix. A maker that was started again waits as well, since it cannot tell its earlier run
  from another command. The wallet's directory must be writable, not only the files in it.
- **Tor by default.** `orderbook`, `maker`, `coinjoin` and the pool commands go through a Tor daemon's SOCKS
  port: `127.0.0.1:9050`, or the one `--proxy <address>` names. If none answers there, the command stops
  rather than connect without Tor. Every nick reaches its channels under SOCKS credentials of its own, so Tor
  gives it circuits of its own: a maker and the throwaway nick it sends `!hp2` from share nothing. The private
  lines a nick sends over Nostr use others than those it listens on, and so does each message to a pool. Host
  names are resolved by the proxy, never on this machine. A proxy that takes no credentials could not keep
  nicks apart and is refused. `--direct` connects without Tor: **every relay, directory node and IRC server
  named, and every relay another peer names, then sees this machine's address**, and the command says so when
  it starts. On regtest, where the relays and nodes are local, commands connect directly unless given
  `--proxy`. `pools` names no network, so on a local setup without Tor it needs `--direct`. A proxy given with
  `--proxy` must answer too, before anything is held or committed. In-process Tor (arti, feature `tor` of
  `vortex-ng-nostr`) is not wired into the commands yet.

## The daemon

`vortexd` opens channels as `coinjoin --open-channel` does, and mixes as `mix` does, for a program on the same machine
that asks over a unix socket. bipnip's
[`docs/executor-api.md`](https://github.com/SovereignTechnology/bipnip/blob/main/docs/executor-api.md) describes the
requests, of which `open_intent`, `mix_intent`, `remix_intent` and `address` are built; ADR 0009 has the reasons for
what follows. Regtest, signet and testnet only.

```
vortexd --socket <path> --wallet <file> where node lnd
        --max-capacity <sats> --max-fee <sats> --opens-per-day <n> [--mix-rounds-per-day <n>]
        [--makers <n>] [--min-makers <n>] [--wait <seconds>] [--fee-rate <sat/vB>] [--max-maker-fee <sats>]
        [--allow-bondless-fees] [--strict-routes] [--avoid-used] [--proxy <address> | --direct]
```

- `where`, `node`, `lnd` and the options of a round are `coinjoin`'s, with everything "Command line" says about them.
  Above all, **the Bitcoin node must be your own, over loopback or a tunnel.** It must also still have every block since
  the wallet's birthday: the daemon reads from them whether a round's transaction has confirmed.
- **Whoever can open the socket can spend the wallet's coins on channels to any node, and on the fees of rounds**, up to
  the limits. The first three have no default, and without `--mix-rounds-per-day` no mix is taken on. The two limits a
  day count any 24 hours, without what came to nothing: a channel whose peer was never asked, or the rounds of a mix
  that sent nothing before it ended. After a start with lower limits, a request that still waits is not run if its
  channel or its fee is over them, or if its number a day is 0 now; a mix ends where it is then. The socket has mode
  600, its directory must be yours and closed to everyone else (mode 700), and the program that asks must run as the
  same user as the daemon.
- The wallet's password is asked for at the start, or read from `--password-file`. The wallet file itself is only read.
  Name it by its own name: the daemon does not start with a symbolic link to it. Its directory must be writable: the
  daemon and its rounds keep `<wallet>.intents/`, `.claims`, `.podle`, `.avoid` and `.funding-<txid>.hex` beside it.
- Coins that another command on the same wallet holds are left alone. A channel's round that cannot do without them
  fails before anything is sent; a mix waits for them, until its deadline. The other commands leave alone what `vortexd`
  holds in turn: every coin that a transaction of an open request spends, and the one coin that a mix goes on with.
  Before its first round, a request holds nothing yet but the coin that a `remix_intent` names.
- A request is sent as one line of JSON, and answered with a line for the state it is in and one whenever that has
  changed. A state that was soon over can be skipped: each line has all that is known by then. To see it again after a
  lost connection, send the same line again: nothing is started twice. Once its deadline has passed, do that before
  going another way: only an answer given after the deadline says for sure whether the transaction can still go out. A
  line with `error` and no `state` is no such answer. At most 16 channels and 16 mixes can be open at once. All their
  rounds run one after another, and a mix that waits for its next one holds nobody up.
- `failed` can take eight minutes if a channel's round ended after the channel's peer was asked. A peer that had signed
  by then may refuse another channel from your node for up to two weeks (2016 blocks), as after a
  `coinjoin --open-channel` that failed there.
- **A mix** starts from all of a mixdepth, or from one coin (a channel's close, say). Every round after the first spends
  the coin the round before it paid, and no other that lies beside it, once that has five confirmations and the gap is
  over. No maker is in two rounds of a week's mixes, as far as `mix` can tell makers apart (see above), with or without
  `--avoid-used`; with that option, the rounds that open channels leave them out as well, and the mixes leave out
  theirs. A mix whose round fails ends there, its coins where the round before left them.
- **An address** to close a channel to is one of mixdepth 0, never given twice, and no more than 20 new ones are handed
  out in any 24 hours. A mix of that mixdepth sweeps what was paid there too. A wallet restored from its words alone
  looks 1,000 addresses past the last one that was paid, so ask for no more than you use, and keep `<wallet>.claims` with
  the words: it says how far to look. If it was lost, or an older one was put back, start `vortexd` before you run any
  other command on the wallet, and wait until it says `listening on`. By then it has counted the addresses in it that
  were given out, and holds the coins that its open requests need: it does not start if it cannot. Before that, a `coinjoin` could pay to one of those
  addresses, which links the two, or take a coin that a mix waits to go on with.
- **It can be stopped or killed at any moment.** What it has been asked to do is in `<wallet>.intents/`, one file each,
  and the next start goes by them: it lets go of every channel whose transaction never went out, and sends every
  transaction that may be out, until it has the number of confirmations that the request gives as
  `conflict_confirmations`, or another one that spends one of its inputs has. For a mix that number is five. A mix goes
  on with its next round, but has failed if it was stopped in the middle of one, before that had a transaction. A
  `<wallet>.funding-<txid>.hex` may go once its request's file says `confirmed`.
- **Never delete one of the files in `<wallet>.intents/`, nor put back an older one.** If the log says that a request's
  file is older than what happened, there was a transaction for a channel that the file does not have. Nobody is told a
  state of that request then, and no round starts. Stop the daemon and put the newest file back. If there is none, write
  into the file what it lacks:
  - `"broadcast"` as its `state`.
  - The transaction as `tx` in its `round`: the content of the `<wallet>.funding-<txid>.hex`, or what
    `bitcoin-cli getrawtransaction <txid>` answers. If neither has it, a `<wallet>.funding-<txid>.hex.new` may: it was
    never sent then, and the file can be cut short, so take it only if `bitcoin-cli decoderawtransaction <hex>` reads it
    and shows the same `<txid>`. Once it is in a block, a node without `txindex` wants that block's
    hash too: `bitcoin-cli gettxout <txid> <n>` says how many confirmations it has, `bitcoin-cli getblockhash <height>`
    gives the hash for the height of the tip, less those, plus one, and then it is
    `bitcoin-cli getrawtransaction <txid> false <hash>`.
  - `given_up`: `false` only if `lncli pendingchannels` or `lncli listchannels` has the channel, otherwise `true`. The
    daemon may have let go of it since, because another transaction took the place of this one. What this one pays into
    a channel that is gone would be lost, and `true` keeps the daemon from ever sending it.

  Of a mix the log says nothing like that, and its file needs no repair: its rounds pay this wallet and nobody else.
  With an older file it can end as `failed` although its last transaction went out, or mix what is left where it was
  then. `vortex-ng balance` shows the mixdepth that its coins are in, and a new mix can start there.
- If the log says that a transaction was given up but is in a block now, the chain has changed that deep. The daemon
  leaves the channel alone and tells nobody that it is over. Stop the daemon first: while it runs, it can still let go
  of the channel. If LND has the channel then (the same two commands), set `given_up` to `false` in the request's file
  and start the daemon: it goes on from there. If LND does not have it, the daemon had let go of it before the chain
  changed, and what the transaction pays into it cannot be had back without the channel's peer. The daemon cannot end
  that request itself. Once you are sure that the transaction stays in the chain, leave `given_up` as it is, set `state`
  to `"conflicted"` and `reason` to what happened, and start the daemon. Whoever asked is told so, and may ask for
  another channel.
- **While a request is open, start it only with the LND node that the request began with.** The request's file says
  which that is, by a hash. With another node the daemon still follows the transaction, but it cannot let go of the
  channel. So it tells neither `failed` nor `conflicted` for that request, and its log says why.
- **Never abandon one of its channels by hand unless the request's file says `failed` or `conflicted`, with or without a
  `.hex`.** Until then the daemon lets go of the channel itself, or its transaction goes out as soon as it can. After
  `failed` one can be left: a peer that signs more than eight minutes after it was asked leaves it pending.
- **Do not leave it down for three days with a request open.** The coins that it holds for one stay held for close to
  that long, and are then free for every other command on the wallet. A pending channel stays pending until it is back.
  The daemon ends if Tor, the Bitcoin node or the LND node does not answer at its start, so let something start it
  again. As a systemd user service, with `--password-file`:

  ```
  [Unit]
  StartLimitIntervalSec=0

  [Service]
  ExecStart=/path/to/vortexd --socket …
  Restart=on-failure
  RestartSec=30
  ```
- It writes to standard error which request has come to which state, and what goes wrong. That can name a channel's
  outpoint, or the coin or the maker that a round failed on. How a round goes otherwise is not written.
- The macaroon is `--open-channel`'s with one call more, and as good as the node's money, as that one is:

  ```
  lncli bakemacaroon --save_to vortexd.macaroon \
    uri:/lnrpc.Lightning/GetInfo uri:/lnrpc.Lightning/OpenChannel \
    uri:/lnrpc.Lightning/FundingStateStep uri:/lnrpc.Lightning/AbandonChannel \
    uri:/lnrpc.Lightning/ConnectPeer uri:/lnrpc.Lightning/WalletBalance \
    uri:/lnrpc.Lightning/PendingChannels
  chmod 600 vortexd.macaroon
  ```

## Building

Rust 1.98 (pinned in `rust-toolchain.toml`). `cargo test --workspace`.

## Acknowledgements

vortex-ng exists because of the work it builds on:

- **Ben Carman (benthecarman)** and the [LnVortex](https://github.com/ln-vortex/ln-vortex) contributors, for
  showing that a coinjoin output can be a Lightning channel's funding output, and for the protocol and code
  that made the idea concrete.
- **[JoinMarket-NG](https://github.com/joinmarket-ng/joinmarket-ng)** and its contributors, for a clean,
  well-documented implementation of the JoinMarket protocol, the JMP specifications, and the taproot pit and
  channel-ring designs that vortex-ng follows; and the original
  [JoinMarket](https://github.com/JoinMarket-Org/joinmarket-clientserver) project they build on.

Thank you.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your
option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this
work, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or
conditions.
