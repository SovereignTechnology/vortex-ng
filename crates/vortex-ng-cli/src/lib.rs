//! `vortex-ng`: the command line of vortex-ng. As a library it holds the command itself ([`main_with`]) and what a
//! program that runs rounds unattended shares with it: the options that name a wallet, its nodes and where makers are
//! met ([`session`]).
//!
//! The wallet commands create or restore a wallet file (a seed encrypted at rest, see
//! `vortex_ng_wallet::file`) and read addresses out of it; `orderbook` asks the makers on a set of relays
//! what they offer; `maker` offers the wallet's coins until stopped; `coinjoin` does one CoinJoin as the
//! taker, of an amount or sweeping a mixdepth; `mix` does several sweeps in a row, each with makers the earlier
//! ones did not use; `balance` shows what the wallet holds; `coins` lists its coins and marks the ones a Lightning
//! channel close paid it (`coinjoin --from-closes` spends only those); `lnd-coins` does the same for an LND node's wallet, and
//! `coinjoin --from-lnd` spends from it with the node signing; `pools`, `pool join` and `pool create` take part
//! in joinstr pools (ADR 0006); `bridge` carries JoinMarket's onion directory channel over Nostr for peers
//! that cannot reach Tor, and the commands that meet other peers reach the directories through one with
//! `--bridge`. Exit status 0 on success, 1 when the command failed, 2 when it was not
//! understood.

pub mod args;
mod bridge;
mod lightning;
mod market;
mod pool;
mod relay_check;
mod secret;
mod seen_log;
pub mod session;
mod tor;
mod wallet;

use std::process::ExitCode;

use vortex_ng_core::host::plain;
pub(crate) use vortex_ng_round::Failure;

const USAGE: &str = "\
vortex-ng: JoinMarket CoinJoins over Nostr (pre-release, unaudited)

Usage:
  vortex-ng wallet new          --wallet <file> --network <network> [--words 12|24] [--birthday <height>]
  vortex-ng wallet restore      --wallet <file> --network <network> [--mnemonic-file <file>]
                                [--bip39-passphrase | --bip39-passphrase-file <file>] [--birthday <height>]
  vortex-ng wallet info         --wallet <file>
  vortex-ng wallet addresses    --wallet <file> [--pit sw0|tr0|wsh0] [--mixdepth 0-4] [--count <n>] [--change]
                                [--new]
  vortex-ng wallet bond-address --wallet <file> --locktime <YYYY-MM>
  vortex-ng orderbook --network <network> where [--pit sw0|tr0|wsh0] [--wait <seconds>]
                      [node]
  vortex-ng maker     --wallet <file> where node (--fee-rel <fraction> | --fee-abs <sats>)
                      [--pit sw0|tr0|wsh0] [--txfee <sats>] [--min-size <sats>] [--max-size <sats>]
                      [--upkeep <seconds>] [--serve-onion <name>.onion:<port>]
  vortex-ng coinjoin  --wallet <file> where node (--amount <sats> | --sweep) [--makers <n>]
                      [--min-makers <n>] [--mixdepth 0-4] [--destination <address>] [--pit sw0|tr0|wsh0]
                      [--fee-rate <sat/vB>] [--max-maker-fee <sats>] [--wait <seconds>]
                      [--allow-bondless-fees] [--strict-routes] [--avoid-used] [--min-confirmations <n>]
                      [--from-closes | --from-lnd lnd [--merge-closes]
                       | --open-channel <node key>[@host:port] [--channel-type taproot|anchors] [--public] lnd]
                      [--yes]
  vortex-ng mix       --wallet <file> --password-file <file> where node --rounds <n>
                      [--from-mixdepth 0-4] [--gap <min>-<max>] [--makers <n>] [--pit sw0|tr0|wsh0]
                      [--fee-rate <sat/vB>] [--max-maker-fee <sats>] [--wait <seconds>]
                      [--allow-bondless-fees] [--strict-routes] [--yes]
  vortex-ng balance   --wallet <file> node [--pit sw0|tr0|wsh0]
  vortex-ng coins     --wallet <file> node [--pit sw0|tr0|wsh0] [--mixdepth 0-4] [--closes-only]
                      [--outpoints]
  vortex-ng lnd-coins --network <network> lnd [--closes-only] [--outpoints]
  vortex-ng pools     --relays <url[,url...]> [--wait <seconds>] [--proxy <address> | --direct]
  vortex-ng pool join   --wallet <file> --relays <url[,url...]> --pool <id|key> node
                        [--mixdepth 0-4] [--wait <seconds>] [--proxy <address> | --direct] [--yes]
  vortex-ng pool create --wallet <file> --relays <url> --denomination <sats> --peers <n> node
                        [--mixdepth 0-4] [--fee-rate <sat/vB>] [--expires <seconds>]
                        [--proxy <address> | --direct] [--yes]
  vortex-ng relay-check --relays <url[,url...]> [--proxy <address> | --direct]
  vortex-ng bridge    --network <network> --relays <url[,url...]> --directories <host:port[,...]>
                      --key-file <file> [--pow <bits> | --tokens-file <file>] [--sessions <n>]
                      [--per-directory <n>] [--lines-per-min <n>] [--bytes-per-min <n>]
                      [--proxy <address> | --direct]
  vortex-ng bridge tokens --key-file <file> --tokens-file <file> --out <file> [--count <n>]
                      [--sessions <n>]
  vortex-ng --version

where: at least one of these. None is on by default.
  --relays <url[,url...]>          Nostr relays. Outside regtest, orderbook, maker and coinjoin read each
                                   relay's NIP-11 document first (through Tor, as below) and do not use one
                                   without NIP-40 or below the channel's limits. The pool commands use their
                                   relays as given.
  --directories <host:port[,...]>  JoinMarket's onion directory nodes. One that is not a v3 onion may
                                   take #id, the identity its nick authentication names (JMP-0005):
                                   through bridges, only those that announce it are used for it.
  --bridge <nprofile[,...]>        One to four bridges that carry the onion directory channel over Nostr,
                                   for a machine that cannot reach Tor: every directory node is then reached
                                   through one of them. Without --directories, all those they announce, up
                                   to sixteen (name them when there are more): the bridges then decide
                                   which directory nodes you see. A bridge that asks for a token needs one
                                   from --bridge-tokens <file> (a file only you can read: one line per
                                   bridge, its key and token, as its operator hands them out).
  --irc <host:port[,...]>          JoinMarket's IRC pit. TLS unless the host is an onion or loopback;
                                   `irc://host:port` is plain text, for regtest.
--directories, --bridge and --irc work on regtest only in this pre-release, and are refused elsewhere;
outside regtest --directories and --irc also need Tor (no --direct). A maker uses one nick on all its
channels, a taker a different nick on each. A round stays on the channel its `!fill` came on. `orderbook` shows the channel each offer came from.

--serve-onion <name>.onion:<port> (maker, with --directories and no --bridge): a v3 onion service your Tor daemon already
forwards to 127.0.0.1:<port> (torrc: HiddenServicePort <port> 127.0.0.1:<port>). The maker listens there and
names it to the directory nodes, so takers can connect to it directly.

Who sees what:
  a Nostr relay      the recipient key and timing of private messages; public messages.
  a directory node   offers and who is present. For each private line it relays: sender, recipient, size and
                     timing, with `!fill` (order id, amount, commitment) and `!pubkey` in plain text. The
                     encrypted steps stay encrypted from a directory that only reads them; one that also
                     alters lines can do more (README, issue #52). When a taker connects to a maker's onion directly, the
                     rest of their round leaves the directory, except a `!fill` some takers still send
                     through it first (and its `!pubkey`) and the answers of a maker that replies through
                     it anyway.
  an IRC server      the same as a relaying directory node, in its own logs.
  a bridge           what a directory node sees of each nick it carries, plus the relays that nick's tunnel
                     uses and the timing of its messages there; not the nick's address.
A maker's one nick and its key link its presence on all its channels. More: the README, 'Command line'.

`relay-check` runs the Nostr draft's relay conformance check against each relay named: its NIP-11 document,
offers (indexed by #t, #f and #d, replaced, deleted only by their author), public messages (delivered live; it
notes whether a later query returns them), the largest gift wrap and whether reading it needs AUTH, the largest
event the draft requires, expiry, 60 events in 10 s and 8 connections from one address. It publishes test
events from fresh keys: offers, public messages and deletions name the network `relay-check`; the offers and gift
wraps expire within two minutes.
It goes through Tor by default, through the SOCKS proxy --proxy names, or directly with --direct. It exits 1
when a check fails.

`bridge` serves peers that cannot reach Tor (docs/jmp/jmp-draft-onion-bridge.md): it announces itself on its
relays, holds one connection for each nick it carries to the directory nodes --directories names, and no
others, and passes their lines through within its limits. Its key is made in --key-file the first time (a
file only you can read) and kept there; at start it prints the `--bridge` value clients give. A session costs
its opener --pow bits of work (default 24; vortex-ng's clients do up to 28), or with --tokens-file one session
of a token its operator issued: `bridge tokens` mints them into --out (one line per client) and adds their
hashes to --tokens-file, which a running bridge reads again when it changes; taking a line out of it revokes
that token. Only a session that opens costs one. Sessions spent go in <tokens-file>.spent, made with it: keep
the two together. A token links every session it pays for at the bridge, and its operator may know whom it went
to; work does not. Regtest only in this pre-release.

Pools are joinstr's (another protocol, over Nostr relays): one coin worth the denomination plus 500 to 5000 sat
goes in, one output of the denomination less a share of the mining fee comes out, in the next mixdepth; nobody
is paid. The coin is one of the sw0 pit: nearly all the coins in a pool are of that kind, and another one would
stand out. `coinjoin --amount <sats>` leaves a coin of exactly that much in the next mixdepth. Relays see when
somebody writes to a pool's key, and every peer can read every pool message.

`coinjoin --sweep` spends every spendable confirmed coin of the pit (`--pit`, sw0 unless given) in the mixdepth
that no other command holds, with no change. Coins of the other pits stay, and so does a coinbase output under
100 confirmations. The amount is what is left once the chosen makers' fees and the mining fee are paid, worked
out when the makers are known. `mix --rounds <n>` does <n> sweeps in a row, mixdepth to mixdepth from
`--from-mixdepth` (0 unless given). Each round, the first included, waits until the coins it spends have the
five confirmations makers ask of a commitment, and every later round a random gap of `--gap` minutes (5-30
unless given) too. A round spends no coin shallower than that (`coinjoin --min-confirmations 5`): a payment
that reaches the mixdepth during the mix stays behind until it is five deep. `--min-confirmations <n>` alone (1
unless given) keeps any coinjoin to this wallet's coins at least n blocks deep; it does not go with
`--from-lnd`, which spends the node's. Each round leaves out every maker, and every fidelity bond, of the
rounds before it, however long the mix runs: they are kept in <wallet>.avoid for a week past the mix's last
round, which `coinjoin --avoid-used` reads and adds to as well. A maker is known by its nick and its bond:
somebody who runs several makers can be met again, as can a maker without a bond once it takes a new nick, and
two rounds that run at once on one wallet may use the same maker. A round that cannot find enough makers it has
not used stops the mix, and so does one that would not spend the coin the round before it paid. `mix` runs
unattended between rounds, so it reads the wallet password from `--password-file` (and with `--rpc-user`, the
node's from `--rpc-password-file`). A node that goes away between rounds (a restart, say) is waited for, up to
a day; one that goes away during a round can end it, and the mix with it.

Commands on one wallet share <wallet>.claims: a coin held by a maker's round, a coinjoin or a pool is never put
into another, and no address is handed out twice, so `maker` and `pool` can run on one wallet at once. Keep its
lines with your backup, all but the `coin` ones: the words cannot tell which addresses were handed out.

node: --rpc-url http://<host>:<port> with --rpc-cookie-file <file>, or with --rpc-user <name>
[--rpc-password-file <file>]. A Bitcoin Core compatible node on the wallet's network, asked over plain HTTP only.
`orderbook` verifies fidelity bonds when given one.

lnd: --lnd-rest <host:port> --lnd-tls-cert <file> --lnd-macaroon <file>. The node's `tls.cert` is pinned. The
macaroon must be in a file only you can read (mode 600): one that may sign can spend every coin of the node's
wallet. Bake it by `uri:` permission, as the README shows, not with `signer:generate`.

Channel closes: close a channel with one of the wallet's addresses as the delivery address (`vortex-ng wallet
addresses --new` shows one that nobody has; LND `closechannel --delivery_addr`, CLN `close <id> <timeout>
<address>`). `coins` then marks what the close paid, and `coinjoin --from-closes` spends those coins and no
others, so they are not merged with coins that have another history. Only the transaction that created a coin
is read: a force close that the node sweeps into its own wallet, and the coin sent on from there, look like an
ordinary payment and are not recognised here. The recognition is evidence, not proof, and a mutual close of a
taproot channel is not recognised.

A channel inside the round: `coinjoin --amount <capacity> --open-channel <node key>[@host:port]` with the lnd
options makes the taker's own CoinJoin output the funding output of a channel from that LND node to the peer,
paid with this wallet's coins (ADR 0004). Once this command is on its channels the node opens the channel and
names the output; the round runs; after every maker has signed, the node gets the unsigned transaction, and
only once the peer has signed the channel's first commitment does the taker sign. If the round fails before
the broadcast, the command lets the channel go: cancelled before the peer signed, abandoned after. If you stop
it yourself (Ctrl-C) it cannot: it names the channel's outpoint before it asks the peer to sign, and the signed
transaction is kept in <wallet>.funding-<txid>.hex before it is broadcast. With the command ended, a channel
pending there is safe to abandon by hand only if there has been no such file, and none ending in .hex.new (left by a
command stopped while it wrote the file): neither is there, and you have neither deleted one nor sent the
transaction from one. A signed transaction that cannot be kept (a full disk, say) is not broadcast, but its channel
stays pending: the same rule goes for that one. With a file there the transaction may be out, even if the broadcast call failed or came too
late, so the channel stays pending on the node and the command says so: abandoned while its transaction can still
confirm, a channel's coins are lost. Send the transaction by hand if the node never took it, and delete the file
once the channel is open. The peer waits eight minutes for the whole round, so `--wait` is at most 120. The Bitcoin
node (`--rpc-url`) sees the signed transaction before the channel is past letting go, so it must be your own, over
loopback or a tunnel: one that kept the transaction, called it refused and sent it later would lose you the
channel's coins.
A private taproot channel (the default) is funded in a `--pit tr0` round, where its output looks like every
other; `--public` channels are anchors channels (LND announces no taproot channel), in a `--pit wsh0` round,
and announcing one publishes that output as a channel. LND keeps 10,000 sat in the node's own wallet per
announced anchors channel (at most 100,000) to fee-bump their closes, so a `--public` open is refused before
the round when the wallet holds less than that with this channel counted; a private channel needs none. Both
nodes need `protocol.simple-taproot-chans` for a taproot channel, and `protocol.option-scid-alias`: a private
channel is named by an alias in invoices, never by the short channel id that gives away its funding output.
The macaroon needs `uri:/lnrpc.Lightning/GetInfo`, `.../OpenChannel`, `.../FundingStateStep`,
`.../AbandonChannel` and `.../ConnectPeer`, and `.../WalletBalance` for `--public`. LND has no narrower
permission: whoever holds this macaroon can also open channels with the node's own coins and abandon its
channels, which can lose their coins. Keep it as you would the node's admin macaroon.

From an LND node's own wallet, force closes included: `lnd-coins` marks the coins by the node's close records,
and `coinjoin --from-lnd --mixdepth <n>` spends one of them, the node signing. The amount goes to this wallet
and the change back to the node. It never takes what the node must keep to fee-bump its open anchor channels,
and it merges coins of different channels only with `--merge-closes`. The node cannot prove a PoDLE, so mixdepth
<n> must hold a coin of the pit to commit to (five confirmations, a fifth of the amount, not from a CoinJoin,
never committed to before). The makers see that coin and can link it to the round: keep a small one for it.

Tor: `orderbook`, `maker`, `coinjoin` and the pool commands go through a Tor daemon's SOCKS port,
127.0.0.1:9050 unless `--proxy <address>` names another, and stop if none answers. Every nick, a maker's
throwaway `!hp2` nick included, reaches its channels under SOCKS credentials of its own, so Tor gives it
circuits of its own. `--direct` connects without Tor: every relay, directory node and IRC server named, and every
relay another peer names, then sees this machine's address, and the command says so. On regtest, without
`--proxy`, commands connect directly; `pools` names no network, so on a local setup without Tor give it `--direct`.

Networks: regtest, signet, testnet4, testnet. Mainnet wallets are disabled in this pre-release.

The wallet password is asked on the terminal, or read from `--password-file <file>`: a file only you can
read. Seed words and passwords are never taken from the command line, where other programs can see them.
A wallet file is created once and never overwritten.";

fn run(args: &[String]) -> Result<(), Failure> {
    match args {
        [] => Err(Failure::Usage("no command".into())),
        [only] if only == "--version" || only == "-V" => {
            println!("vortex-ng {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [only] if only == "--help" || only == "-h" || only == "help" => {
            println!("{USAGE}");
            Ok(())
        }
        [group, command, rest @ ..] if group == "wallet" => wallet::run(command, rest),
        [command, rest @ ..] if command == "orderbook" => market::orderbook(rest),
        [command, rest @ ..] if command == "maker" => market::maker(rest),
        [command, rest @ ..] if command == "coinjoin" => market::coinjoin(rest),
        [command, rest @ ..] if command == "mix" => market::mix(rest),
        [command, rest @ ..] if command == "balance" => market::balance(rest),
        [command, rest @ ..] if command == "coins" => market::coins(rest),
        [command, rest @ ..] if command == "lnd-coins" => lightning::lnd_coins(rest),
        [command, rest @ ..] if command == "pools" => pool::pools(rest),
        [command, rest @ ..] if command == "relay-check" => relay_check::relay_check(rest),
        [group, command, rest @ ..] if group == "bridge" && command == "tokens" => {
            bridge::mint(rest)
        }
        [command, rest @ ..] if command == "bridge" => bridge::bridge(rest),
        [group, command, rest @ ..] if group == "pool" && command == "join" => pool::join(rest),
        [group, command, rest @ ..] if group == "pool" && command == "create" => pool::create(rest),
        [group, ..] if group == "pool" => Err(Failure::Usage("pool: join or create?".into())),
        [group] if group == "wallet" => Err(Failure::Usage("wallet: which command?".into())),
        [other, ..] => Err(Failure::Usage(format!("unknown command `{other}`"))),
    }
}

/// Run the command `args` (without the program's name) and say how it ended.
pub fn main_with(args: impl Iterator<Item = std::ffi::OsString>) -> ExitCode {
    let args: Result<Vec<String>, _> = args.map(std::ffi::OsString::into_string).collect();
    let result = match args {
        Ok(args) => run(&args),
        Err(_) => Err(Failure::Failed("arguments must be UTF-8".into())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(why)) => {
            eprintln!("vortex-ng: {}\n\n{USAGE}", plain(&why));
            ExitCode::from(2)
        }
        Err(Failure::Failed(why)) => {
            eprintln!("vortex-ng: {}", plain(&why));
            ExitCode::FAILURE
        }
    }
}
