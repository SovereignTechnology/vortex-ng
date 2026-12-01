//! `vortex-ng mix` against a regtest node (issue #63): three sweeps in a row, mixdepth 0 to 3, through three
//! maker processes. Each round asks for one maker and must leave out the makers of the rounds before it, so
//! the three rounds take the three makers one each; a fourth sweep then finds no maker it has not used and
//! refuses. Every round is a sweep: the taker keeps no change, and the next round spends what the last paid.
//!
//! Blocks are mined in the background all along, as a mix waits for five confirmations between rounds.
//!
//! Skipped unless `VORTEX_NG_REGTEST_RPC` and `VORTEX_NG_REGTEST_COOKIE` are set (`tools/itest/run.sh` sets
//! them). The relay is nostr-sdk's in-process relay, reached directly (regtest).

// A test: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nostr_sdk::prelude::MockRelay;
use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_core::bitcoin::{Address, Network};
use vortex_ng_core::offer::Pit;
use vortex_ng_core::tx::random_u64;
use vortex_ng_wallet::{PitWallet, Seed};

const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const MAKERS: usize = 3;

/// The maker processes and the miner: stopped when the test ends, however it ends.
struct Background {
    makers: Vec<Child>,
    mining: Arc<AtomicBool>,
}

impl Drop for Background {
    fn drop(&mut self) {
        self.mining.store(false, Ordering::SeqCst);
        for child in &mut self.makers {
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

fn address(text: &str) -> Address {
    Address::from_str(text)
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap()
}

/// The first `count` taproot receive addresses of mixdepth 0 of a wallet file.
fn addresses(wallet: &str, password: &str, count: usize) -> Vec<Address> {
    let listing = vortex(&[
        "wallet",
        "addresses",
        "--wallet",
        wallet,
        "--pit",
        "tr0",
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

/// How many times a maker's log says it (re)announced an offer.
fn announcements(log: &Path) -> usize {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains(": offering tr0absoffer "))
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mix_sweeps_through_the_mixdepths_with_a_new_maker_each_round() {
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
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let dir = std::env::temp_dir().join(format!(
        "vortex-ng-cli-mix-{}-{:016x}",
        std::process::id(),
        random_u64()
    ));
    std::fs::create_dir(&dir).unwrap();
    let file = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let password = file("password");
    std::fs::write(&password, "a regtest password").unwrap();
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

    // Each maker: two coinbases, so that it covers a sweep of the taker's one.
    let wallets: Vec<String> = (0..MAKERS)
        .map(|i| file(&format!("maker{i}.json")))
        .collect();
    for wallet in &wallets {
        new_wallet(wallet);
        for to in addresses(wallet, &password, 2) {
            rpc.generate_to_address(1, &to).unwrap();
        }
    }
    let taker = file("taker.json");
    new_wallet(&taker);
    rpc.generate_to_address(1, &addresses(&taker, &password, 1)[0])
        .unwrap();
    let sink_seed = Seed::from_mnemonic(WORDS, "cli-mix-sink", Network::Regtest).unwrap();
    let sink = PitWallet::new(&sink_seed, Pit::Tr0)
        .unwrap()
        .next_receive_address(0)
        .unwrap();
    // Coinbase maturity, and five confirmations for the taker's commitment.
    rpc.generate_to_address(105, &sink).unwrap();

    let logs: Vec<PathBuf> = (0..MAKERS)
        .map(|i| dir.join(format!("maker{i}.log")))
        .collect();
    let mut background = Background {
        makers: Vec::new(),
        mining: Arc::new(AtomicBool::new(true)),
    };
    for (wallet, log) in wallets.iter().zip(&logs) {
        let out = std::fs::File::create(log).unwrap();
        let err = std::fs::File::create(log.with_extension("err")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_vortex-ng"))
            .args([
                "maker",
                "--wallet",
                wallet,
                "--password-file",
                &password,
                "--relays",
                &relay_url,
                "--rpc-url",
                &url,
                "--rpc-cookie-file",
                &cookie,
                "--pit",
                "tr0",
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
            .unwrap();
        background.makers.push(child);
    }
    let until = Instant::now() + Duration::from_secs(120);
    while !logs.iter().all(|log| announcements(log) >= 1) {
        assert!(Instant::now() < until, "the makers never offered");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    println!("all three makers offer");

    // A block every two seconds from here on.
    let mining = background.mining.clone();
    let (miner_url, miner_cookie) = (url.clone(), cookie.clone());
    let miner_sink = sink.clone();
    let miner = std::thread::spawn(move || {
        let rpc = CoreRpc::new(
            &miner_url,
            &Auth::CookieFile(PathBuf::from(&miner_cookie)),
            Duration::from_secs(60),
        )
        .unwrap();
        while mining.load(Ordering::SeqCst) {
            let _ = rpc.generate_to_address(1, &miner_sink);
            std::thread::sleep(Duration::from_secs(2));
        }
    });

    let common: Vec<&str> = vec![
        "--wallet",
        &taker,
        "--password-file",
        &password,
        "--relays",
        &relay_url,
        "--rpc-url",
        &url,
        "--rpc-cookie-file",
        &cookie,
        "--pit",
        "tr0",
        "--makers",
        "1",
        "--fee-rate",
        "2",
        "--wait",
        "5",
        "--allow-bondless-fees",
        "--yes",
    ];
    let mut args = vec!["mix", "--rounds", "3", "--gap", "0-0"];
    args.extend(&common);
    let mixed = run(&args);
    let stdout = String::from_utf8_lossy(&mixed.stdout).to_string();
    let show = || {
        format!(
            "mix:\n{stdout}\n{}\nmakers:\n{}",
            String::from_utf8_lossy(&mixed.stderr),
            logs.iter()
                .map(|log| std::fs::read_to_string(log.with_extension("err")).unwrap_or_default())
                .collect::<Vec<_>>()
                .join("\n---\n")
        )
    };
    assert!(mixed.status.success(), "{}", show());
    assert_eq!(
        stdout
            .lines()
            .filter(|l| l.starts_with("Broadcast "))
            .count(),
        3,
        "{}",
        show()
    );
    // A sweep keeps no change.
    assert_eq!(
        stdout
            .lines()
            .filter(|l| l.ends_with(" 0 sat change."))
            .count(),
        3,
        "{}",
        show()
    );
    assert!(
        stdout.contains("Mix done: the coins are in mixdepth 3."),
        "{}",
        show()
    );
    // Each round left its maker out of the next: three makers recorded, one per round.
    let avoid = std::fs::read_to_string(format!("{taker}.avoid")).unwrap();
    assert_eq!(
        avoid.lines().filter(|l| l.starts_with("maker ")).count(),
        MAKERS,
        "{avoid}"
    );

    // Every maker has been used: a fourth sweep that leaves them out has nobody to go to. Its coin first
    // gets the five confirmations a commitment needs, so that only the makers can be what stops it.
    tokio::time::sleep(Duration::from_secs(20)).await;
    let mut args = vec!["coinjoin", "--sweep", "--avoid-used", "--mixdepth", "3"];
    args.extend(&common);
    let fourth = run(&args);
    let said = String::from_utf8_lossy(&fourth.stderr);
    assert!(
        !fourth.status.success(),
        "a fourth round went ahead: {}",
        show()
    );
    assert!(said.contains("not enough suitable offers"), "{said}");

    drop(background);
    miner.join().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
