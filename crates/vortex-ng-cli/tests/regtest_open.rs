//! `coinjoin --open-channel` against a regtest node and two LND nodes (issue #65): the taker's own CoinJoin output
//! is the funding output of a channel from LND node A to LND node B.
//!
//! - A private taproot channel, in a `tr0` round: the funding output is one of three equal P2TR outputs, and the
//!   channel opens private, of LND's production taproot type.
//! - A round that cannot find its makers after the open: the open is cancelled, nothing stays pending on A.
//! - A public anchors channel, in a `wsh0` round: refused before the round while A's own wallet cannot keep
//!   LND's anchor reserve; once it can, it opens, and B announces it.
//! - An open of a private anchors channel, whose peer signed for a transaction that never goes out: LND names the
//!   output it was given, and abandoning the channel leaves nothing pending on A.
//! - An open asked for while the nodes take in new blocks: LND refuses it until it has them, and it is asked again.
//! - An open the peer refuses: an error at once with the peer's reason, and nothing pending on A.
//!
//! A's own wallet is empty until the public channel: every coin the first round spends is a vortex-ng wallet's,
//! so its funding transaction is one LND did not build and has no inputs in.
//!
//! A's macaroon has only the calls the usage text names for `--open-channel`. Skipped unless tools/lnd-itest/open.py
//! set the environment; it runs this with Bitcoin Core and LND from pinned tarballs.

// A test: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_core::bitcoin::consensus::encode::serialize_hex;
use vortex_ng_core::bitcoin::hashes::Hash;
use vortex_ng_core::bitcoin::secp256k1::PublicKey;
use vortex_ng_core::bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness, absolute, transaction,
};
use vortex_ng_core::tx::random_u64;
use vortex_ng_ln::funding::{ChannelFunder, ChannelKind, OpenRequest};
use vortex_ng_ln::lnd::Lnd;
use vortex_ng_nostr::testing::mock_relay;

const CAPACITY: u64 = 1_000_000;

/// The maker processes: stopped when the test ends, however it ends.
struct Makers(Vec<Child>);

impl Drop for Makers {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vortex-ng"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn vortex(args: &[&str]) -> Output {
    let output = run(args);
    assert!(
        output.status.success(),
        "{args:?}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// `lncli` with `args` on one node, which open.py names in `var` as a JSON list.
fn run_lncli(var: &str, args: &[&str]) -> Output {
    let command: Vec<String> = serde_json::from_str(&std::env::var(var).unwrap()).unwrap();
    Command::new(&command[0])
        .args(&command[1..])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// `lncli` with `args` on one node; its answer as text.
fn lncli(var: &str, args: &[&str]) -> String {
    let output = run_lncli(var, args);
    assert!(
        output.status.success(),
        "lncli {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// The channel objects of a `listchannels` answer, as text, split by brace depth (the answer is
/// `{"channels": [{...}, ...]}`, and none of its strings holds a brace).
fn channel_objects(listing: &str) -> Vec<&str> {
    let mut objects = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (i, c) in listing.char_indices() {
        match c {
            '{' => {
                depth += 1;
                if depth == 2 {
                    start = i;
                }
            }
            '}' => {
                if depth == 2 {
                    objects.push(&listing[start..=i]);
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    objects
}

/// The `listchannels` object of the channel at `point`, if it is there.
fn channel_text(listing: &str, point: &str) -> Option<String> {
    let key = format!("\"channel_point\": \"{point}\"");
    channel_objects(listing)
        .into_iter()
        .find(|object| object.contains(&key))
        .map(str::to_string)
}

fn address(text: &str) -> Address {
    Address::from_str(text)
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap()
}

/// The first `count` receive addresses of `pit`, mixdepth 0, of a wallet file.
fn addresses(wallet: &str, password: &str, pit: &str, count: usize) -> Vec<Address> {
    let listing = vortex(&[
        "wallet",
        "addresses",
        "--wallet",
        wallet,
        "--pit",
        pit,
        "--count",
        &count.to_string(),
        "--password-file",
        password,
    ]);
    String::from_utf8(listing.stdout)
        .unwrap()
        .lines()
        .skip(1)
        .take(count)
        .map(|line| address(line.split_whitespace().nth(1).unwrap()))
        .collect()
}

fn offers(log: &Path, pit: &str) -> usize {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains(&format!(": offering {pit}absoffer ")))
        .count()
}

/// The funding outpoint `coinjoin` reports.
fn funded(stdout: &str) -> (Txid, u32) {
    let line = stdout
        .lines()
        .find_map(|line| line.strip_prefix("Channel funded: "))
        .unwrap_or_else(|| panic!("no channel funded: {stdout}"));
    let point = line.split(',').next().unwrap();
    let (txid, vout) = point.split_once(':').unwrap();
    (Txid::from_str(txid).unwrap(), vout.parse().unwrap())
}

async fn wait_for(what: &str, limit: Duration, done: impl Fn() -> bool) {
    let until = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_round_funds_a_channel_with_the_takers_own_output() {
    let vars = [
        "VORTEX_NG_REGTEST_RPC",
        "VORTEX_NG_REGTEST_COOKIE",
        "VORTEX_NG_LND_REST",
        "VORTEX_NG_LND_CERT",
        "VORTEX_NG_LND_MACAROON",
        "VORTEX_NG_OPEN_PEER",
        "VORTEX_NG_LNCLI_A",
        "VORTEX_NG_LNCLI_B",
    ];
    let Ok(env) = vars
        .iter()
        .map(std::env::var)
        .collect::<Result<Vec<String>, _>>()
    else {
        println!("skipped: tools/lnd-itest/open.py sets the environment");
        return;
    };
    let (url, cookie, rest, cert, macaroon, peer) =
        (&env[0], &env[1], &env[2], &env[3], &env[4], &env[5]);
    let rpc = CoreRpc::new(
        url,
        &Auth::CookieFile(PathBuf::from(cookie)),
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(rpc.network().unwrap(), Network::Regtest, "regtest only");
    let relay = mock_relay().await;
    let relay_url = relay.url().await.to_string();

    let dir = std::env::temp_dir().join(format!(
        "vortex-ng-cli-open-{}-{:016x}",
        std::process::id(),
        random_u64()
    ));
    std::fs::create_dir(&dir).unwrap();
    let file = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let password = file("password");
    std::fs::write(&password, format!("{:016x}", random_u64())).unwrap();
    std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).unwrap();
    let new_wallet = |wallet: &str| {
        vortex(&[
            "wallet",
            "new",
            "--wallet",
            wallet,
            "--network",
            "regtest",
            "--password-file",
            &password,
        ]);
    };

    // Two makers in each pit, two coinbases each; the taker a coinbase in each pit.
    let makers: Vec<(String, &str)> = ["tr0", "tr0", "wsh0", "wsh0"]
        .iter()
        .enumerate()
        .map(|(i, pit)| (file(&format!("maker{i}.json")), *pit))
        .collect();
    for (wallet, pit) in &makers {
        new_wallet(wallet);
        for to in addresses(wallet, &password, pit, 2) {
            rpc.generate_to_address(1, &to).unwrap();
        }
    }
    let taker = file("taker.json");
    new_wallet(&taker);
    for pit in ["tr0", "wsh0"] {
        rpc.generate_to_address(1, &addresses(&taker, &password, pit, 1)[0])
            .unwrap();
    }
    // Where the blocks the test mines pay: a wallet file of its own, like the others.
    let sink_wallet = file("sink.json");
    new_wallet(&sink_wallet);
    let sink = addresses(&sink_wallet, &password, "tr0", 1)[0].clone();
    rpc.generate_to_address(105, &sink).unwrap();

    let logs: Vec<PathBuf> = (0..makers.len())
        .map(|i| dir.join(format!("maker{i}.log")))
        .collect();
    let mut processes = Makers(Vec::new());
    for ((wallet, pit), log) in makers.iter().zip(&logs) {
        let out = std::fs::File::create(log).unwrap();
        let err = std::fs::File::create(log.with_extension("err")).unwrap();
        processes.0.push(
            Command::new(env!("CARGO_BIN_EXE_vortex-ng"))
                .args([
                    "maker",
                    "--wallet",
                    wallet,
                    "--password-file",
                    &password,
                    "--relays",
                    &relay_url,
                    "--rpc-url",
                    url,
                    "--rpc-cookie-file",
                    cookie,
                    "--pit",
                    pit,
                    "--fee-abs",
                    "500",
                    "--min-size",
                    "10000",
                    "--upkeep",
                    "2",
                ])
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(err)
                .spawn()
                .unwrap(),
        );
    }
    wait_for("every maker's offer", Duration::from_secs(120), || {
        makers
            .iter()
            .zip(&logs)
            .all(|((_, pit), log)| offers(log, pit) >= 1)
    })
    .await;

    let capacity = CAPACITY.to_string();
    let round = |pit: &'static str, makers: &'static str, more: &[&str]| {
        let mut args = vec![
            "coinjoin",
            "--wallet",
            &taker,
            "--password-file",
            &password,
            "--relays",
            &relay_url,
            "--rpc-url",
            url,
            "--rpc-cookie-file",
            cookie,
            "--pit",
            pit,
            "--amount",
            &capacity,
            "--makers",
            makers,
            "--fee-rate",
            "2",
            "--wait",
            "5",
            "--allow-bondless-fees",
            "--open-channel",
            peer,
            "--lnd-rest",
            rest,
            "--lnd-tls-cert",
            cert,
            "--lnd-macaroon",
            macaroon,
            "--yes",
        ];
        args.extend_from_slice(more);
        run(&args)
    };
    let shown = |output: &Output| {
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };

    // A private taproot channel, funded in a tr0 round.
    let output = round("tr0", "2", &[]);
    assert!(output.status.success(), "{}", shown(&output));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let (txid, vout) = funded(&stdout);
    let tx = rpc.raw_transaction(&txid).unwrap().unwrap();
    // Whatever stops the command, the operator has by then what they need: the channel's outpoint, and where the
    // signed transaction will be, before the peer is asked to sign; and that file before the broadcast.
    let said = |text: String| {
        stdout
            .find(&text)
            .unwrap_or_else(|| panic!("not said: {text}\n{stdout}"))
    };
    let asked = said(format!("peer to sign for {txid}:{vout}."));
    let signed = said(format!("The channel is pending at {txid}:{vout}"));
    let sending = said(format!("Broadcasting {txid}"));
    let sent = said(format!("Broadcast {txid}"));
    assert!(
        asked < signed && signed < sending && sending < sent,
        "{stdout}"
    );
    let copy = format!("{taker}.funding-{txid}.hex");
    assert!(stdout[asked..signed].contains(&copy), "{stdout}");
    assert!(stdout[sending..sent].contains(&copy), "{stdout}");
    assert_eq!(
        std::fs::read_to_string(&copy).unwrap().trim_end(),
        serialize_hex(&tx)
    );
    let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let copies = || {
        std::fs::read_dir(&dir)
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                name.to_string_lossy().contains(".funding-")
            })
            .count()
    };
    assert_eq!(copies(), 1);
    let equal: Vec<_> = tx
        .output
        .iter()
        .filter(|out| out.value.to_sat() == CAPACITY)
        .collect();
    assert_eq!(
        equal.len(),
        3,
        "the funding output is one of the round's three"
    );
    assert!(equal.iter().all(|out| out.script_pubkey.is_p2tr()));
    rpc.generate_to_address(6, &sink).unwrap();
    let point = format!("{txid}:{vout}");
    wait_for(
        "the taproot channel active on A",
        Duration::from_secs(90),
        || {
            channel_text(&lncli("VORTEX_NG_LNCLI_A", &["listchannels"]), &point)
                .is_some_and(|text| text.contains("\"active\": true"))
        },
    )
    .await;
    let text = channel_text(&lncli("VORTEX_NG_LNCLI_A", &["listchannels"]), &point).unwrap();
    assert!(text.contains("\"private\": true"), "{text}");
    assert!(text.contains("\"commitment_type\": \"TAPROOT\""), "{text}");
    assert!(
        text.contains(&format!("\"capacity\": \"{CAPACITY}\"")),
        "{text}"
    );
    println!("private taproot channel {point} open");

    // A round that cannot find its makers once the channel is opened: the open is cancelled.
    let output = round("tr0", "9", &[]);
    assert!(!output.status.success(), "{}", shown(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("not enough suitable offers"),
        "{}",
        shown(&output)
    );
    let pending = lncli("VORTEX_NG_LNCLI_A", &["pendingchannels"]);
    assert!(
        pending.contains("\"pending_open_channels\": []"),
        "an open stayed pending: {pending}"
    );
    assert_eq!(copies(), 1, "a round that was not broadcast kept a copy");
    println!("the failed round's open was cancelled");

    // A public anchors channel while A's own wallet is empty: LND would keep 10,000 sat there to fee-bump it,
    // and would refuse the verify after every maker had signed. The open is refused before the round.
    let output = round("wsh0", "2", &["--public"]);
    assert!(!output.status.success(), "{}", shown(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("fee-bump their closes"),
        "{}",
        shown(&output)
    );
    let pending = lncli("VORTEX_NG_LNCLI_A", &["pendingchannels"]);
    assert!(
        pending.contains("\"pending_open_channels\": []"),
        "an open stayed pending: {pending}"
    );
    println!("the public open was refused before the round: A's wallet holds no anchor reserve");

    // A coin for A's own wallet, then the same round: a public anchors channel, funded in wsh0, announced.
    let answer = lncli("VORTEX_NG_LNCLI_A", &["newaddress", "p2wkh"]);
    let text = answer
        .split("\"address\": \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("no address: {answer}"));
    rpc.generate_to_address(1, &address(text)).unwrap();
    rpc.generate_to_address(100, &sink).unwrap();
    wait_for(
        "A's wallet to hold the coin",
        Duration::from_secs(90),
        || !lncli("VORTEX_NG_LNCLI_A", &["walletbalance"]).contains("\"confirmed_balance\": \"0\""),
    )
    .await;
    let output = round("wsh0", "2", &["--public"]);
    assert!(output.status.success(), "{}", shown(&output));
    let (txid, vout) = funded(&String::from_utf8_lossy(&output.stdout));
    let tx = rpc.raw_transaction(&txid).unwrap().unwrap();
    assert!(tx.output[vout as usize].script_pubkey.is_p2wsh());
    rpc.generate_to_address(6, &sink).unwrap();
    let point = format!("{txid}:{vout}");
    wait_for(
        "the anchors channel active on A",
        Duration::from_secs(90),
        || {
            channel_text(&lncli("VORTEX_NG_LNCLI_A", &["listchannels"]), &point)
                .is_some_and(|text| text.contains("\"active\": true"))
        },
    )
    .await;
    let text = channel_text(&lncli("VORTEX_NG_LNCLI_A", &["listchannels"]), &point).unwrap();
    assert!(text.contains("\"private\": false"), "{text}");
    assert!(text.contains("\"commitment_type\": \"ANCHORS\""), "{text}");
    wait_for("B's graph to carry it", Duration::from_secs(120), || {
        rpc.generate_to_address(1, &sink).unwrap();
        lncli("VORTEX_NG_LNCLI_B", &["describegraph"]).contains(&point)
    })
    .await;
    println!("public anchors channel {point} open and announced");

    // Last, since B keeps its side of an abandoned channel pending and takes one pending channel per peer: the
    // peer signs for a transaction (nobody signs it here), then the channel is let go.
    let lnd = Lnd::open(rest, Path::new(cert), Path::new(macaroon)).unwrap();
    let (key, host) = peer.split_once('@').unwrap();
    let request = OpenRequest {
        peer: PublicKey::from_str(key).unwrap(),
        peer_address: Some(host.to_string()),
        capacity_sat: CAPACITY,
        announce: false,
        // Private, so opened with an alias: both nodes have `protocol.option-scid-alias`, or this would fail.
        kind: ChannelKind::Anchors,
    };
    // LND opens no channel until its wallet has the newest block: the open waits for that.
    rpc.generate_to_address(3, &sink).unwrap();
    let mut open = lnd.open_pending(&request, Network::Regtest).unwrap();
    assert_eq!(open.funding(), None);
    open.still_open().unwrap();
    let pays = |sats: u64, script: ScriptBuf| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: script,
    };
    // Two outputs before the channel's: LND must name the third.
    let unsigned = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([7; 32]),
                vout: 1,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
            witness: Witness::new(),
        }],
        output: vec![
            pays(CAPACITY, sink.script_pubkey()),
            pays(50_000, sink.script_pubkey()),
            pays(CAPACITY, open.funding_script().to_owned()),
        ],
    };
    let spent = pays(3 * CAPACITY, sink.script_pubkey());
    open.verify(&unsigned, &[spent]).unwrap();
    let funding = OutPoint {
        txid: unsigned.compute_txid(),
        vout: 2,
    };
    assert_eq!(open.funding(), Some(funding));
    let point = funding.to_string();
    let pending = lncli("VORTEX_NG_LNCLI_A", &["pendingchannels"]);
    assert!(
        pending.contains(&point),
        "not pending where it was funded: {pending}"
    );
    assert!(pending.contains("\"private\": true"), "{pending}");
    open.abandon().unwrap();
    let pending = lncli("VORTEX_NG_LNCLI_A", &["pendingchannels"]);
    assert!(
        pending.contains("\"pending_open_channels\": []"),
        "an abandoned open stayed pending: {pending}"
    );
    println!("the open whose transaction never went out was abandoned");

    // What LND says when it is told to abandon a channel it does not hold: letting an open go after a verify that
    // failed takes these words for "nothing is pending".
    let unknown = run_lncli(
        "VORTEX_NG_LNCLI_A",
        &[
            "abandonchannel",
            "--i_know_what_i_am_doing",
            &Txid::from_byte_array([9; 32]).to_string(),
            "0",
        ],
    );
    assert!(!unknown.status.success(), "{}", shown(&unknown));
    assert!(
        shown(&unknown).contains("unable to find closed channel summary"),
        "{}",
        shown(&unknown)
    );

    // B still counts the abandoned channel as pending, and takes one at a time: it refuses the next open.
    let asked = Instant::now();
    let refused = match lnd.open_pending(&request, Network::Regtest) {
        Ok(_) => panic!("B took a second pending channel"),
        Err(e) => e.to_string(),
    };
    assert!(
        asked.elapsed() < Duration::from_secs(30),
        "a refusal is told at once, not waited out"
    );
    assert!(
        refused.contains("pending channels exceed maximum"),
        "not the peer's reason: {refused}"
    );
    let pending = lncli("VORTEX_NG_LNCLI_A", &["pendingchannels"]);
    assert!(
        pending.contains("\"pending_open_channels\": []"),
        "a refused open stayed pending: {pending}"
    );
    println!("the open B refused left nothing pending: {refused}");

    drop(processes);
    std::fs::remove_dir_all(&dir).unwrap();
}
