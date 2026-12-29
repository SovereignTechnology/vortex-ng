# tools

- `ref-vectors/ref.py`: an independent, stdlib-only Python implementation used to produce the test vectors
  pinned in `vortex-ng-core` (PoDLE with joinmarket-ng's deterministic nonces, Bitcoin Signed Message ECDSA,
  the JMP-0010 taproot PoDLE secret). It reads nothing from joinmarket-ng; it re-implements the algorithms.
  Run: `python3 -I tools/ref-vectors/ref.py`.
- `jmng-vectors/`: the same vectors produced by joinmarket-ng's own `jmcore` at the pinned commit, in a
  throwaway VM (it downloads and runs upstream code). **Run 2026-11-10** (Kata, agentrun, jmcore at
  `c3312cb`, Python 3.11.2): its 4 PoDLE proofs and 3 signatures are byte-identical to `ref-vectors` and to the
  vectors pinned in `vortex-ng-core`; its J_2 NUMS point is pinned too. **Run again 2026-11-26** at the 0.44.1
  pin (`3dc893b`) beside a run at `c3312cb` in the same VM: every vector line identical.
- `itest/run.sh`: whole CoinJoins against a real regtest node, so consensus code judges what vortex-ng signs
  (`crates/vortex-ng-node/tests/regtest.rs`; without its two environment variables that test skips itself).
  For `sw0`, `tr0` and `wsh0`: two bonded makers and a taker are funded by mined coinbases, sync from the node's
  blocks, run a round over an in-process relay with the node as chain backend; the transaction must pass
  `testmempoolaccept`, confirm, and appear in every wallet, and a copy with one signature byte flipped must be
  refused. The script downloads Bitcoin Core 32.1 and checks the tarball's SHA256 against the value pinned in
  the script (from the release's `SHA256SUMS`; the builders' signatures over that file are not checked), then
  runs bitcoind on loopback with no wallet and no P2P in a throwaway directory.
  Run: `kata-run --net --cwd ~/Projects/vortex-ng -- bash tools/itest/run.sh`.
  **Run 2026-11-15** (Kata, agentrun, Bitcoin Core v32.1.0): all three pits confirmed on the first run, and the
  node refused each flipped-signature copy.
- `download.sh`: the `download` that the `run.sh` scripts share. It starts again when a connection breaks or hangs;
  the script that calls it checks the file's hash.
- `ref-vectors/joinstr_lsag.py`: an independent, stdlib-only Python implementation of joinstr's linkable ring
  signature (the recovery round, ADR 0006), written from the algorithm and reading nothing from joinstr. It
  produces the vectors pinned in `vortex-ng-joinstr::lsag`; with vortex-ng's derived nonces the two give the
  same bytes. Run: `python3 -I tools/ref-vectors/joinstr_lsag.py`.
- `joinstr-difffuzz-adapter/`: vortex-ng as an implementation in joinstr's differential fuzzer (its README).
- `joinstr-difffuzz/run.sh`: runs joinstr-difffuzz, the joinstr v1 differential fuzzer, with vortex-ng as one
  more implementation, in a throwaway VM (it installs packages and runs upstream code: py-joinstr, the joinstr
  web GUI and rust-joinstr at the revisions the harness pins, and a regtest Bitcoin Core 32.1). The harness is
  checked out at the commit in `docs/upstream-pins.md` and is not patched: `drive.py` adds vortex-ng's adapter
  (`joinstr-difffuzz-adapter/`) to its implementation table in memory, replays `corpus/regress` and prints every
  group's result where vortex-ng stands alone or crashes. `CASES=300 SEED=1` adds a fresh campaign. The Electrum
  plugin, joinstr-kmp, Sparrow and floresta are not installed, so cases that need them are skipped.
  Run: `kata-run --net --cwd ~/Projects/vortex-ng -- bash tools/joinstr-difffuzz/run.sh`.
  **Run 2026-11-16** (Kata, agentrun; harness `e44b7647`, joinstr `d1290d6c`, rust-joinstr `b3a41fca`; pycli,
  pyweb, rust, vortex): of the 200 recorded cases 149 apply; 88 agree, 61 diverge (the reference clients'
  documented differences), no crash. vortex-ng stood alone in 5: three refuse the old `"type": "create"`
  announcement (as joinstr-kmp and floresta do), one accepts a nine-decimal denomination with the Python
  clients' value (it differs only in printing the fee rate as `1.0`), and one refused `"vpn_gateway": null`,
  which vortex-ng now reads as unused, as the reference clients do.
  A fresh campaign the same day (`CASES=200 SEED=20261116`): 16 distinct divergences, no crash. vortex-ng stood
  alone in two, both documented differences: the old `"type": "create"` again, and a join request sent from the
  pool's own key, which the harness's rules say a creator does not answer (joinstr-kmp and floresta refuse it too).
  In the other 14 it sides with rust-joinstr (10) or the Python clients (4).
- `joinstr-interop/run.sh`: joinstr pools that vortex-ng shares with joinstr's own command line client, each run
  as its users run it, on regtest, in a throwaway VM (it installs packages and runs upstream code). joinstr's
  daemon and client are at the commit in `docs/upstream-pins.md` and not changed on disk: `peer.py` replaces, in
  memory, the two functions of the daemon that ask the internet something.
  `crates/vortex-ng-cli/tests/joinstr_interop.rs` runs two pools of three, one that joinstr's client creates and
  one that vortex-ng creates, over a relay that only a proxy can reach. All three peers have to come to the same
  transaction, and it has to confirm. Not covered: Tor, and joinstr's Electrum plugin, and with it the recovery
  round, which its command line client does not have.
  Run: `kata-run --net --cwd ~/Projects/vortex-ng -- bash tools/joinstr-interop/run.sh`.
  **Run 2026-12-27** (Kata, agentrun; joinstr `d1290d6c`, Bitcoin Core 32.1): both pools finished, and each
  transaction confirmed. joinstr's client registers its coin as its node makes the PSBT, which is version 2 since
  Bitcoin Core 32: the first run stopped there, because vortex-ng read version 0 only.
- `jmng-interop/run.sh`: a CoinJoin between a vortex-ng taker and joinmarket-ng's makers over the Nostr message
  channel, on regtest, run from a joinmarket-ng checkout that has the channel (its header says how). It starts
  Bitcoin Core 32.1 with a wallet, funds and starts joinmarket-ng's two test makers with the relay as their only
  message channel, and runs `crates/vortex-ng-node/tests/jmng_interop.rs` (the relay and the taker) at a pinned
  vortex-ng commit.
  **Run 2026-11-16, first attempt** (vortex-ng `ac2064b`): offers, the private orderbook answers, `!fill`,
  `!pubkey`, `!auth` (joinmarket-ng verified vortex-ng's PoDLE) and `!ioauth` crossed the relay; vortex-ng then
  refused the makers' `!ioauth` signature. That was a vortex-ng bug (it expected the signature over the taker's
  NaCl key; JoinMarket signs the maker's own), fixed in the commit that added this note.
  **Run 2026-11-16, both directions** (vortex-ng `78fc73b`, joinmarket-ng with its Nostr channel at `39a2abd4`,
  Bitcoin Core v32.1.0, Kata): A, a vortex-ng taker with joinmarket-ng's two makers, and B, joinmarket-ng's taker
  (`jmng_taker.py`, its own API) with two vortex-ng makers, each completed a `sw0` round over the relay; both
  transactions confirmed (3 inputs, 6 outputs each), and in B each vortex-ng maker's wallet, restored from its
  seed, held its fee less its mining-fee share. Not covered: `tr0` and `wsh0` (joinmarket-ng main has only `sw0`),
  fidelity bonds across implementations, `!push` (joinmarket-ng's taker broadcast the transaction itself; vortex-ng's
  makers do not broadcast for a taker yet), joinmarket-ng's `!hp2` over the relay, Tor, and more than one relay.
  **Run 2026-11-16, with `!push` and `!hp2`** (vortex-ng `211f36f`, joinmarket-ng channel at `d880fdff`): both
  directions pass again. In B joinmarket-ng's taker ran with `tx_broadcast = not-self`, so its round reached the
  node only because a vortex-ng maker honoured `!push`; in A each joinmarket-ng maker sent its `!hp2` over the
  relay (1 sent, 0 failed to connect, from its log). Still not covered: `tr0` and `wsh0`, fidelity bonds across
  implementations, Tor, more than one relay.
  **Run 2026-11-17, with fidelity bonds** (`BONDS=1`, now the default; vortex-ng `4e1620f`): every maker holds a
  bond and each taker keeps joinmarket-ng's default policy, under which a maker that charges a fee is chosen only
  if its bond verifies. Both directions pass: in A joinmarket-ng's makers found their bonds at the addresses
  vortex-ng derived from their mnemonics (so both derive `m/84'/coin'/0'/2/timenumber` alike) and vortex-ng's taker
  verified their `!tbond` proofs; in B joinmarket-ng's taker verified both vortex-ng makers' proofs ("Updated 2
  offers with verified fidelity bond values"). Still not covered: `tr0` and `wsh0`, Tor, more than one relay.
  **Run 2026-11-17, the Taproot pit** (`PIT=tr0`; vortex-ng `56e0a16`; joinmarket-ng's PR #643 at `606765ba`
  with the Nostr channel's three commits on top): both directions pass, without bonds and with them. In A
  joinmarket-ng's makers served `tr0reloffer` from BIP86 wallets to a vortex-ng taker; in B joinmarket-ng's taker
  (a BIP86 wallet, preferring `tr0`) took two vortex-ng makers' `tr0absoffer` and had them broadcast. The first
  attempt never reached a round, for harness reasons only (an uninstalled package of that branch). Still not
  Rerun at `f5b6904` with the tests asserting the pit on the transaction (every equal-amount output P2TR in
  `tr0`, P2WPKH in `sw0`): `tr0` on the PR #643 checkout and `sw0` on joinmarket-ng main's, bonds on, pass in
  both directions. Still not covered: `wsh0` (joinmarket-ng has no such pit), Tor, more than one relay, channel
  rings.
  **Run 2026-12-19, through a bridge** (`CHANNEL=onion BRIDGE=1`, `sw0`, bonds on; the commit that adds this note,
  joinmarket-ng 0.44.1 at `3dc893bc`, Bitcoin Core v32.1.0, Kata): joinmarket-ng's own directory server, with nick
  authentication, and its two makers. vortex-ng's taker had no proxy: it reached the directory only through a
  vortex-ng bridge (the onion bridge draft, issue #48) on the test's relay, admitted by proof of work, and
  connected to no maker directly. Its round confirmed (3 inputs, 6 outputs), and the directory's log shows it
  relayed the taker's `!fill`, `!auth` and `!tx` to both makers (3 each) and 4 of each maker's lines back. Round B
  (joinmarket-ng's taker with two vortex-ng makers) passed in the same run.
- `mixed-interop/run.sh`: one JoinMarket round with makers of three implementations (issue #51):
  joinmarket-clientserver (v0.9.12), JoinMarket-NG (0.44.1) and vortex-ng, one maker each, on regtest. They
  meet on joinmarket-clientserver's directory node in its testing mode (plain TCP on loopback, no Tor), where
  everyone says `testnet` in the handshake; each maker serves on loopback. Each implementation's taker then does
  a round with all three makers, and vortex-ng's taker also checks that a commitment one of its makers announces
  is refused by every maker. Each transaction must confirm with four equal outputs, which with only these three
  makers on the directory means one of each, and vortex-ng's maker checks its own wallet after every round. Run
  from a vortex-ng checkout: `kata-run --net --cwd ~/Projects/vortex-ng -- bash tools/mixed-interop/run.sh`.
  Not covered: JoinMarket-NG's directory server (it refuses the loopback locations joinmarket-clientserver's
  makers use in testing mode), nick authentication (JMP-0005), fidelity bonds, Tor, IRC.
  **Run 2026-11-24** (Kata, agentrun; the commit that adds this harness, Bitcoin Core v32.1.0): all three rounds
  confirmed on the first attempt, each with 4 inputs and 4 outputs of 1,000,000 sat. In the third,
  joinmarket-clientserver's maker, JoinMarket-NG's maker and a vortex-ng maker all refused the announced
  commitment and still accepted a fresh one.
- `lnd-spike/run.sh`: measurements for ADR 0004's addendum and bipnip's ADR 0012, not a test that gates
  anything. Four LND v0.21.8 nodes on regtest (the same pinned tarballs as `lnd-itest`) answer: does a channel
  open through the PSBT funding shim from a transaction shaped like a CoinJoin (private taproot, public anchors;
  the opening node's own wallet builds and funds it, so this does not show a transaction from outside), what
  cancelling and abandoning do, whether a payment crosses a private taproot channel the way a Mostro trade needs
  (payer pinned to its channel, payout by hop hint or blinded path), and what a taproot mutual close looks like
  on chain.
  Prints one `SPIKE <name>: PASS|FAIL|INFO …` line per question and exits 0 once the lab ran.
  Run: `kata-run --net --cwd ~/Projects/vortex-ng -- bash tools/lnd-spike/run.sh`.
  **Runs 2026-12-01 and 2026-12-02** (Kata, LND v0.21.8; the second after each probe was made to judge only its
  own open, shim and channel): everything passes except the blinded payout (`InvalidBlinding` at the introduction
  node).
- `relay-check/run.sh`: the Nostr draft's relay conformance check (`vortex-ng relay-check`, issue #12) against
  real relay software and public relays, in a throwaway VM. It builds strfry and nostr-rs-relay from pinned
  commits and runs them on loopback with their shipped defaults (a second strfry keeps ephemeral events one
  second instead of 300), checks them directly, then starts a Tor daemon and checks the relays in
  `PUBLIC_RELAYS` through it. Every check uses fresh keys and events that name the network `relay-check` and
  expire within two minutes. `WHICH=local` or `WHICH=public` runs one half.
  Run: `kata-run --net --cwd ~/Projects/vortex-ng -- bash tools/relay-check/run.sh`.
  **Run 2026-12-01** (Kata, agentrun; strfry 1.1.3, nostr-rs-relay 0.10.0; public relays over Tor):

  | relay | result |
  |---|---|
  | strfry 1.1.3, defaults | every check; it keeps public messages (kind 21402) for 300 s and serves them to later queries |
  | strfry, `ephemeralEventsLifetimeSeconds = 1` | the same, kept up to about 10 s: strfry removes ephemeral events every 9 s |
  | nostr-rs-relay 0.10.0, defaults | every check |
  | relay.snort.social | every check; its NIP-11 document does not list NIP-40, though it honours expiry |
  | relay.damus.io | its NIP-11 document only: no connection over Tor |
  | nos.lol | nothing: unreachable over Tor |
  | relay.primal.net | NIP-11 and connections, but it never answered a published event |

  An earlier run found that nostr-rs-relay ignores a deletion naming only the offer's `a` coordinate; offer
  withdrawals now name the offer events by id as well, and both relays apply them. The draft first forbade relays
  to keep public messages; strfry keeps them at every setting, so the rule was dropped (subscriptions to them use
  `since`), and the check notes it instead of failing.
