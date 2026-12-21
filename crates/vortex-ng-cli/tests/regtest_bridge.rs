//! `vortex-ng bridge`, and the commands reaching JoinMarket's onion directory through it with `--bridge`.
//!
//! A `vortex-ng bridge` process reaches an onion directory node for its clients. One `vortex-ng maker` is on
//! the directory directly; the other, `vortex-ng orderbook` and `vortex-ng coinjoin` name only the bridge, and
//! a CoinJoin confirms between them. The bridge and the direct maker go through one SOCKS proxy, the bridged
//! commands through another, which sees nothing but the relay: they never reach the directory themselves.
//!
//! The round test is skipped unless `VORTEX_NG_REGTEST_RPC` and `VORTEX_NG_REGTEST_COOKIE` are set
//! (`tools/itest/run.sh` sets them). The refusals need no node.

// A test: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use nostr_sdk::prelude::{Keys, RelayUrl};
use nostr_sdk::prelude::{Nip19Profile, ToBech32};
use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_core::bitcoin::{Address, Network, OutPoint, Txid};
use vortex_ng_core::tx::random_u64;
use vortex_ng_nostr::testing::AuthSocks;
use vortex_ng_nostr::testing::mock_relay;
use vortex_ng_onion::testing::TestDirectory;

const AMOUNT: u64 = 500_000;

/// Processes that serve until stopped: stopped when the test ends, however it ends.
struct Serving(Vec<Child>);

impl Drop for Serving {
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
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// Start `args` in the background, its stdout in `log` and its stderr beside it.
fn spawn(args: &[&str], log: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_vortex-ng"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(log).unwrap())
        .stderr(std::fs::File::create(log.with_extension("err")).unwrap())
        .spawn()
        .unwrap()
}

/// A test's own directory, removed when the test ends, however it ends (declare it before the processes
/// that use it, so that they stop first).
struct Workspace(PathBuf);

impl Workspace {
    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A directory of its own, with a password file only its owner can read, holding a password made now.
fn workspace(name: &str) -> (Workspace, String) {
    let dir = Workspace(std::env::temp_dir().join(format!(
        "vortex-ng-cli-{name}-{}-{:016x}",
        std::process::id(),
        random_u64()
    )));
    std::fs::create_dir(&dir.0).unwrap();
    let password = dir.join("password");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&password)
        .unwrap();
    write!(file, "{:016x}{:016x}", random_u64(), random_u64()).unwrap();
    let password = password.to_str().unwrap().to_string();
    (dir, password)
}

fn new_wallet(wallet: &str, network: &str, password: &str) {
    vortex(&[
        "wallet",
        "new",
        "--wallet",
        wallet,
        "--network",
        network,
        "--password-file",
        password,
    ]);
}

fn first_address(wallet: &str, password: &str) -> Address {
    let listing = vortex(&[
        "wallet",
        "addresses",
        "--wallet",
        wallet,
        "--count",
        "1",
        "--password-file",
        password,
    ]);
    let listing = String::from_utf8(listing.stdout).unwrap();
    let line = listing.lines().nth(1).unwrap();
    Address::from_str(line.split_whitespace().nth(1).unwrap())
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap()
}

/// The height of a maker's latest report, if that report is an offer.
fn offering_at(log: &Path) -> Option<u32> {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let last = text
        .lines()
        .rev()
        .find(|line| line.contains(": offering ") || line.contains(": nothing to offer"))?;
    if !last.contains(": offering sw0absoffer ") {
        return None;
    }
    last.strip_prefix("height ")?
        .split(':')
        .next()?
        .parse()
        .ok()
}

async fn wait_for(what: &str, limit: Duration, done: impl Fn() -> bool) {
    let until = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The nick a maker's log names on its first line.
fn nick_in(log: &Path) -> String {
    let text = std::fs::read_to_string(log).unwrap();
    let first = text.lines().next().unwrap_or_default();
    first
        .strip_prefix("maker ")
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("a nick in {first:?}"))
        .to_string()
}

/// The `--bridge` value a bridge's log prints when it has started.
fn bridge_in(log: &Path) -> Option<String> {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    text.lines()
        .find_map(|line| line.split("--bridge ").nth(1))
        .map(|value| value.trim().to_string())
}

fn show(logs: &[PathBuf]) -> String {
    logs.iter()
        .map(|log| {
            format!(
                "{}\n{}",
                std::fs::read_to_string(log).unwrap_or_default(),
                std::fs::read_to_string(log.with_extension("err")).unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n---\n")
}

/// Some bridge's `--bridge` value, at a relay of the given URL.
fn nprofile(relay: &str) -> String {
    Nip19Profile::new(
        Keys::generate().public_key(),
        [RelayUrl::parse(relay).unwrap()],
    )
    .to_bech32()
    .unwrap()
}

/// Off regtest the bridge, and every command naming one, is refused before connecting to anything; a bridge
/// needs no Tor of the client's, so that is not what is said. A malformed `--bridge`, or one with
/// `--serve-onion`, is a usage error, and so are a bridge's own options out of range.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridges_are_refused_outside_regtest_and_checked_before_anything_starts() {
    let proxy = AuthSocks::start().await.unwrap();
    let proxy_addr = proxy.addr().to_string();
    let (dir, password) = workspace("bridge-refused");
    let wallet = dir.join("signet.json").to_str().unwrap().to_string();
    new_wallet(&wallet, "signet", &password);
    let some_bridge = nprofile("ws://relay.test:7000");

    let orderbook = vec!["orderbook", "--network", "signet"];
    let node = [
        "--rpc-url",
        "http://127.0.0.1:1",
        "--rpc-cookie-file",
        "/nonexistent",
    ];
    let mut maker = vec!["maker", "--wallet", &wallet, "--password-file", &password];
    maker.extend(node);
    maker.extend(["--fee-abs", "500"]);
    let mut coinjoin = vec![
        "coinjoin",
        "--wallet",
        &wallet,
        "--password-file",
        &password,
    ];
    coinjoin.extend(node);
    coinjoin.extend(["--amount", "500000"]);

    for command in [&orderbook, &maker, &coinjoin] {
        for tor in [
            vec!["--direct"],
            vec![],
            vec!["--proxy", proxy_addr.as_str()],
        ] {
            let mut args = command.clone();
            args.extend(["--bridge", some_bridge.as_str()]);
            args.extend(tor);
            let refused = run(&args);
            let said = String::from_utf8_lossy(&refused.stderr);
            assert_eq!(refused.status.code(), Some(1), "{args:?}: {said}");
            assert!(said.contains("on regtest only"), "{args:?}: {said}");
            assert!(!said.contains("need Tor"), "{args:?}: {said}");
        }
        // Not an nprofile with relays: a usage error.
        let npub = Keys::generate().public_key().to_bech32().unwrap();
        for wrong in [npub.as_str(), "bridge", "nprofile1"] {
            let mut args = command.clone();
            args.extend(["--bridge", wrong, "--direct"]);
            let refused = run(&args);
            let said = String::from_utf8_lossy(&refused.stderr);
            assert_eq!(refused.status.code(), Some(2), "{args:?}: {said}");
            assert!(
                said.contains("`--bridge` is one to four nprofiles"),
                "{said}"
            );
        }
    }
    let onion = format!("{}.onion:5222", "c".repeat(56));
    let mut serving = maker.clone();
    serving.extend([
        "--bridge",
        &some_bridge,
        "--serve-onion",
        &onion,
        "--direct",
    ]);
    let refused = run(&serving);
    let said = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "{said}");
    assert!(said.contains("exclude each other"), "{said}");

    // The bridge itself: its options first, then the network, before its key is made.
    let key = dir.join("bridge.key");
    let key_file = key.to_str().unwrap();
    let bridge = |network: &str, relays: &str, extra: &[&str]| {
        let mut args = vec![
            "bridge",
            "--network",
            network,
            "--relays",
            relays,
            "--directories",
            "directory.test:5222",
            "--key-file",
            key_file,
            "--proxy",
            &proxy_addr,
        ];
        args.extend(extra);
        run(&args)
    };
    let six = (0..6)
        .map(|i| format!("ws://relay{i}.test:7000"))
        .collect::<Vec<_>>()
        .join(",");
    let one = "ws://relay.test:7000";
    for (relays, extra, why) in [
        (
            one,
            vec!["--pow", "0"],
            "`--pow` must be a number from 1 to 28",
        ),
        (
            one,
            vec!["--pow", "29"],
            "`--pow` must be a number from 1 to 28",
        ),
        (one, vec!["--sessions", "0"], "`--sessions` must be"),
        (
            one,
            vec!["--sessions", "10", "--per-directory", "11"],
            "`--per-directory` must be a number from 1 to 10",
        ),
        (six.as_str(), vec![], "one to five relays"),
    ] {
        let refused = bridge("regtest", relays, &extra);
        let said = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(2), "{extra:?}: {said}");
        assert!(said.contains(why), "{extra:?}: {said}");
    }
    let refused = bridge("signet", one, &[]);
    let said = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{said}");
    assert!(said.contains("regtest only"), "{said}");
    assert!(
        !key.exists(),
        "a key was made for a bridge that did not start"
    );
    // Let the proxy accept whatever the child dialled before it exited.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(proxy.accepted(), 0, "{:?}", proxy.seen());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_through_vortex_ng_bridge_with_a_bridged_taker_and_maker() {
    let (Ok(url), Ok(cookie)) = (
        std::env::var("VORTEX_NG_REGTEST_RPC"),
        std::env::var("VORTEX_NG_REGTEST_COOKIE"),
    ) else {
        println!(
            "skipped: tools/itest/run.sh sets VORTEX_NG_REGTEST_RPC and VORTEX_NG_REGTEST_COOKIE"
        );
        return;
    };
    let rpc = CoreRpc::new(
        &url,
        &Auth::CookieFile(PathBuf::from(&cookie)),
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(rpc.network().unwrap(), Network::Regtest, "regtest only");

    // The relay and the directory, as everyone knows them: names only the proxies resolve. The bridge and the
    // maker on the directory go through one proxy, the commands that name the bridge through the other.
    let relay = mock_relay().await;
    let listening = relay.url().await.to_string();
    let relay_port = listening
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .unwrap()
        .to_string();
    let directory = TestDirectory::start("regtest", None).await;
    let near = AuthSocks::start().await.unwrap();
    let near_addr = near.addr().to_string();
    let far = AuthSocks::start().await.unwrap();
    let far_addr = far.addr().to_string();
    let relay_at = format!("relay.test:{relay_port}");
    let relay_url = format!("ws://{relay_at}");
    let directory_at = format!("directory.test:{}", directory.directory().port);

    let (dir, password) = workspace("bridge");
    let file = |name: &str| dir.join(name).to_str().unwrap().to_string();

    // The bridge, with a key it makes itself.
    let key = file("bridge.key");
    let bridge_log = dir.join("bridge.log");
    let mut serving = Serving(vec![spawn(
        &[
            "bridge",
            "--network",
            "regtest",
            "--relays",
            &relay_url,
            "--directories",
            &directory_at,
            "--key-file",
            &key,
            "--pow",
            "8",
            "--proxy",
            &near_addr,
        ],
        &bridge_log,
    )]);
    let logs_so_far = [bridge_log.clone()];
    wait_for("the bridge to start", Duration::from_secs(60), || {
        bridge_in(&bridge_log).is_some()
    })
    .await;
    let through = bridge_in(&bridge_log).unwrap();
    assert!(
        std::fs::read_to_string(&bridge_log)
            .unwrap()
            .contains(&format!("made a new bridge key in {key}")),
        "{}",
        show(&logs_so_far)
    );
    let mode = std::fs::metadata(&key).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // Wallets: each maker with one coin, the taker with one.
    let makers = [file("direct.json"), file("bridged.json")];
    for wallet in &makers {
        new_wallet(wallet, "regtest", &password);
        rpc.generate_to_address(1, &first_address(wallet, &password))
            .unwrap();
    }
    let taker = file("taker.json");
    new_wallet(&taker, "regtest", &password);
    rpc.generate_to_address(1, &first_address(&taker, &password))
        .unwrap();
    let sink = file("sink.json");
    new_wallet(&sink, "regtest", &password);
    let sink = first_address(&sink, &password);
    rpc.generate_to_address(100, &sink).unwrap();

    // One maker on the directory directly, one through the bridge only.
    let logs: Vec<PathBuf> = vec![
        dir.join("direct.log"),
        dir.join("bridged.log"),
        bridge_log.clone(),
    ];
    let ways: [[&str; 4]; 2] = [
        ["--directories", &directory_at, "--proxy", &near_addr],
        ["--bridge", &through, "--proxy", &far_addr],
    ];
    for ((wallet, log), way) in makers.iter().zip(&logs).zip(ways) {
        let mut args = vec![
            "maker",
            "--wallet",
            wallet,
            "--password-file",
            &password,
            "--rpc-url",
            &url,
            "--rpc-cookie-file",
            &cookie,
            "--fee-abs",
            "500",
            "--min-size",
            "10000",
            "--upkeep",
            "2",
        ];
        args.extend(way);
        serving.0.push(spawn(&args, log));
    }
    wait_for(
        "both makers' first offers",
        Duration::from_secs(120),
        || logs[..2].iter().all(|log| offering_at(log).is_some()),
    )
    .await;
    let nicks: Vec<String> = logs[..2].iter().map(|log| nick_in(log)).collect();
    assert!(
        std::fs::read_to_string(&logs[1])
            .unwrap()
            .contains("the directory nodes of 1 bridge(s)"),
        "{}",
        show(&logs)
    );
    wait_for(
        "both makers on the directory",
        Duration::from_secs(30),
        || {
            let present = directory.nicks();
            nicks.iter().all(|nick| present.contains(nick))
        },
    )
    .await;

    // `orderbook` through the bridge finds both makers on the onion channel.
    let listing = vortex(&[
        "orderbook",
        "--network",
        "regtest",
        "--bridge",
        &through,
        "--proxy",
        &far_addr,
        "--wait",
        "8",
    ]);
    let listing = String::from_utf8(listing.stdout).unwrap();
    assert_eq!(
        listing
            .lines()
            .filter(|line| line.contains(" sw0absoffer ") && line.trim_end().ends_with(" onion"))
            .count(),
        2,
        "{listing}\n{}",
        show(&logs)
    );
    println!("orderbook found both makers through the bridge");

    // A round, the taker naming only the bridge.
    let amount = AMOUNT.to_string();
    let round = run(&[
        "coinjoin",
        "--wallet",
        &taker,
        "--password-file",
        &password,
        "--amount",
        &amount,
        "--makers",
        "2",
        "--fee-rate",
        "2",
        "--wait",
        "8",
        "--rpc-url",
        &url,
        "--rpc-cookie-file",
        &cookie,
        "--yes",
        "--allow-bondless-fees",
        "--bridge",
        &through,
        "--proxy",
        &far_addr,
    ]);
    assert!(
        round.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&round.stderr),
        show(&logs)
    );
    let said = String::from_utf8(round.stdout).unwrap();
    let txid = said
        .lines()
        .find_map(|line| line.strip_prefix("Broadcast "))
        .expect("the broadcast txid");
    let txid = Txid::from_str(txid).unwrap();
    rpc.generate_to_address(1, &sink).unwrap();
    let confirmed = rpc
        .utxo(&OutPoint { txid, vout: 0 })
        .unwrap()
        .expect("the round's first output, unspent");
    assert_eq!(confirmed.confirmations, 1);
    println!("`vortex-ng coinjoin --bridge` confirmed {txid}");

    // The bridged commands reached the relay and nothing else: the directory only through the bridge.
    let far_reached: BTreeSet<String> = far.seen().into_iter().map(|(_, to)| to).collect();
    assert_eq!(far_reached, BTreeSet::from([relay_at.clone()]));
    let near_reached: BTreeSet<String> = near.seen().into_iter().map(|(_, to)| to).collect();
    assert_eq!(near_reached, BTreeSet::from([relay_at, directory_at]));
    // The bridge held the bridged maker's session, and the bridged commands' while they ran.
    let bridged = std::fs::read_to_string(&bridge_log).unwrap();
    assert!(
        bridged
            .lines()
            .any(|line| line.ends_with(" session(s) open") && !line.starts_with("0 ")),
        "{bridged}"
    );

    for child in &mut serving.0 {
        assert!(
            child.try_wait().unwrap().is_none(),
            "a process exited\n{}",
            show(&logs)
        );
    }
    drop(serving);
    println!("The bridge: a CoinJoin confirmed with a bridged taker and maker");
}
