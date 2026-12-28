//! Pools that vortex-ng shares with joinstr's own command line client (ADR 0006), each program run as its users run it:
//! `vortex-ng pool`, and joinstr's daemon `joinstrd.py` with `joinstr-cli.py`, which signs with a wallet of the node.
//!
//! Two pools of three. In one of them joinstr's client is the creator and a joiner, and vortex-ng the other joiner. In
//! the other one vortex-ng is the creator and a joiner, and joinstr's client the other joiner. All three have to come
//! to the same transaction, with a coin of each and equal outputs, and it has to confirm. The node's wallets make PSBTs
//! of version 2, and joinstr's client sends them like that.
//!
//! The relay has a name that only the proxy knows, so nobody goes there directly.
//!
//! Skipped unless `tools/joinstr-interop/run.sh` has set the environment.

// A test: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_core::bitcoin::{Address, Network, OutPoint, Txid};
use vortex_ng_core::tx::random_u64;
use vortex_ng_nostr::testing::{AuthSocks, mock_relay};

/// How far above the pools' denomination the coins are, sats (500 to 5,000 will do).
const SLACK: u64 = 2_500;
/// What each output pays for the transaction, sats: 100 vbytes at the pools' one sat per vbyte.
const FEE: u64 = 100;
/// Blocks until a coinbase can be spent. The tests run one after the other, and the coins of both are there before the
/// subsidy halves at block 150.
const MATURITY: u32 = 100;
/// How long something takes that happens at once, and a round.
const SOON: Duration = Duration::from_secs(120);
const ROUND: Duration = Duration::from_secs(420);

/// A process that ends with the test, however that ends.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Where everything is. The directory goes with the test, however that ends. When it fails, the logs in there tell why.
struct Place {
    dir: PathBuf,
    /// A file with the password of our wallets here, made up for this test.
    password: String,
    rpc: CoreRpc,
    /// The node, and what is in its cookie file.
    node: String,
    cookie: String,
    cookie_file: String,
    relay: String,
    proxy: String,
    /// joinstr's `cli` directory, and a Python that has what it needs.
    joinstr: PathBuf,
    python: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("{}", logs(&self.dir));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Start `command`, with its output in `log`.
fn spawn(command: &mut Command, log: &Path) -> Running {
    let out = std::fs::File::create(log).unwrap();
    let err = out.try_clone().unwrap();
    let command = command.stdin(Stdio::null()).stdout(out).stderr(err);
    Running(command.spawn().unwrap())
}

/// Wait up to `limit` for what `found` looks for.
async fn wait_for<T>(what: &str, limit: Duration, mut found: impl FnMut() -> Option<T>) -> T {
    let until = Instant::now() + limit;
    loop {
        if let Some(found) = found() {
            return found;
        }
        assert!(Instant::now() < until, "no {what}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// What the logs in `dir` say. A test that fails asks for it, so nothing in here may panic.
fn logs(dir: &Path) -> String {
    let mut logs: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|e| e == "log"))
        .collect();
    logs.sort();
    logs.iter()
        .map(|log| format!("== {}\n{}\n", log.display(), read(log)))
        .collect()
}

fn read(log: &Path) -> String {
    std::fs::read_to_string(log).unwrap_or_default()
}

/// joinstr's daemon, and its command line.
struct Theirs {
    daemon: Running,
    command: Vec<String>,
    dir: PathBuf,
    api: String,
    log: PathBuf,
}

impl Theirs {
    /// Start one that signs with the node's wallet `wallet`.
    async fn start(place: &Place, wallet: &str) -> Theirs {
        let dir = place.dir.join(wallet);
        std::fs::create_dir(&dir).unwrap();
        let (user, password) = place.cookie.split_once(':').unwrap();
        let (host, port) = place.proxy.split_once(':').unwrap();
        let config = format!(
            "[rpc]\nurl = {}\nuser = {user}\npassword = {password}\nwallet = {wallet}\n\
             [nostr]\nrelay = {}\n[tor]\nhost = {host}\nport = {port}\n",
            place.node, place.relay
        );
        std::fs::write(dir.join("config.ini"), config).unwrap();
        let api = TcpListener::bind("127.0.0.1:0").and_then(|free| free.local_addr());
        let port = api.unwrap().port().to_string();
        let log = place.dir.join(format!("{wallet}.log"));
        let peer = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/joinstr-interop/peer.py"
        );
        let mut daemon = Command::new(&place.python);
        daemon.args(["-u", peer]).arg(&place.joinstr);
        daemon.env("JOINSTR_DIR", &dir).env("JOINSTRD_PORT", &port);
        let cli = place.joinstr.join("joinstr-cli.py");
        let mut theirs = Theirs {
            daemon: spawn(&mut daemon, &log),
            command: vec![place.python.clone(), cli.to_str().unwrap().to_string()],
            dir,
            api: format!("http://127.0.0.1:{port}"),
            log,
        };
        let up = || {
            let ended = theirs.daemon.0.try_wait().unwrap();
            assert!(ended.is_none(), "joinstr's daemon has ended: {ended:?}");
            let said = theirs.say(&["list", "--my"], "");
            said.contains("No my pools").then_some(())
        };
        wait_for("joinstr daemon", SOON, up).await;
        theirs
    }

    /// What its command line says to `args`, with `answer` typed at its question. It has to end [`SOON`].
    fn say(&self, args: &[&str], answer: &str) -> String {
        let said = self.dir.join("said");
        let out = std::fs::File::create(&said).unwrap();
        let mut command = Command::new(&self.command[0]);
        command.args(&self.command[1..]).args(args);
        command.env("JOINSTR_DIR", &self.dir);
        command.env("JOINSTR_API_URL", &self.api);
        command.stdin(Stdio::piped());
        command.stdout(out.try_clone().unwrap()).stderr(out);
        let mut child = Running(command.spawn().unwrap());
        let mut stdin = child.0.stdin.take().unwrap();
        // It may not ask.
        let _ = stdin.write_all(answer.as_bytes());
        drop(stdin);
        let until = Instant::now() + SOON;
        while child.0.try_wait().unwrap().is_none() {
            let so_far = || read(&said);
            assert!(Instant::now() < until, "{args:?}: no end\n{}", so_far());
            std::thread::sleep(Duration::from_millis(20));
        }
        read(&said)
    }

    /// [`Theirs::say`] something that it has to answer with `expected`.
    fn tell(&self, args: &[&str], answer: &str, expected: &str) -> String {
        let said = self.say(args, answer);
        assert!(said.contains(expected), "{args:?}: {said}");
        said
    }

    /// The pool that it finds on the relay.
    async fn sees_a_pool(&self) -> String {
        let listed = || {
            let pools = self.say(&["list"], "");
            let mut ids = pools.lines().filter_map(|line| line.split_once("ID: "));
            ids.next()?.1.split(' ').next().map(str::to_string)
        };
        wait_for("pool on the relay", SOON, listed).await
    }

    /// Ask for a place, and wait until the creator has handed out the pool's key.
    async fn join(&self, pool: &str) {
        self.tell(&["join", "--pool-id", pool], "", "Successfully joined");
        let is_in = || read(&self.log).contains("Received pool credentials");
        let what = "key for joinstr's client";
        wait_for(what, SOON, || is_in().then_some(())).await;
    }

    /// Where the pool stands for it.
    fn is_at(&self, pool: &str, status: &str) -> bool {
        let pools = self.say(&["list", "--my"], "");
        pools
            .lines()
            .any(|line| line.contains(pool) && line.contains(status))
    }

    /// Register an output and, once all have, an input, as its user does.
    fn next_step(&self, pool: &str, step: &mut u8) {
        match *step {
            0 => {
                let done = "Output registered";
                self.tell(&["output", "--pool-id", pool], "", done);
                *step = 1;
            }
            1 if self.is_at(pool, "input-registration") => {
                let done = "Input registered";
                self.tell(&["input", "--pool-id", pool], "1\n", done);
                *step = 2;
            }
            _ => {}
        }
    }

    /// The transaction of `pool` that it has sent.
    fn sent(&self, pool: &str) -> Option<Txid> {
        let history = self.say(&["history"], "");
        let mut txid = None;
        for line in history.lines() {
            if let Some((_, id)) = line.split_once("TXID: ") {
                txid = Txid::from_str(id.trim()).ok();
            } else if line.contains("Pool: ") && line.contains(pool) {
                return txid;
            }
        }
        None
    }
}

fn vortex(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vortex-ng"));
    command.args(args);
    command
}

/// A wallet file of ours.
struct Ours {
    wallet: String,
    password: String,
}

impl Ours {
    fn new(place: &Place, name: &str) -> Ours {
        let wallet = place.dir.join(format!("{name}.json"));
        let ours = Ours {
            wallet: wallet.to_str().unwrap().to_string(),
            password: place.password.clone(),
        };
        ours.done("new", &["--network", "regtest"]);
        ours
    }

    fn done(&self, what: &str, more: &[&str]) -> String {
        let mut command = vortex(&["wallet", what, "--wallet", &self.wallet]);
        command.args(["--password-file", &self.password]).args(more);
        let output = command.output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "wallet {what}: {said}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn address(&self) -> Address {
        let listing = self.done("addresses", &["--count", "1"]);
        let first = listing.lines().nth(1).unwrap();
        regtest(first.split_whitespace().nth(1).unwrap())
    }

    /// Start `vortex-ng pool <what>`.
    fn pool(&self, place: &Place, what: &str, more: &[&str], log: &Path) -> Running {
        let mut command = vortex(&["pool", what, "--wallet", &self.wallet]);
        command.args(["--password-file", &self.password]);
        command.args(["--rpc-url", &place.node]);
        command.args(["--rpc-cookie-file", &place.cookie_file]);
        command.args(["--relays", &place.relay, "--proxy", &place.proxy, "--yes"]);
        spawn(command.args(more), log)
    }
}

fn regtest(address: &str) -> Address {
    let address = Address::from_str(address).unwrap();
    address.require_network(Network::Regtest).unwrap()
}

/// The transaction that a command of ours says it has sent.
fn sent(log: &Path) -> Option<Txid> {
    let log = read(log);
    let said = log.lines().find_map(|line| line.strip_prefix("Broadcast "));
    Txid::from_str(said?.split(':').next()?).ok()
}

/// The surroundings of a test, and what has to stay for as long. `None` when `run.sh` has not set the environment.
async fn place() -> Option<(Place, impl Sized)> {
    let env = |name: &str| std::env::var(name).ok();
    let (Some(joinstr), Some(node), Some(cookie_file)) = (
        env("VORTEX_NG_JOINSTR"),
        env("VORTEX_NG_REGTEST_RPC"),
        env("VORTEX_NG_REGTEST_COOKIE"),
    ) else {
        println!("skipped: tools/joinstr-interop/run.sh sets VORTEX_NG_JOINSTR and more");
        return None;
    };
    let auth = Auth::CookieFile(PathBuf::from(&cookie_file));
    let rpc = CoreRpc::new(&node, &auth, Duration::from_secs(60)).unwrap();
    assert_eq!(rpc.network().unwrap(), Network::Regtest, "regtest only");
    let relay = mock_relay().await;
    let listening = relay.url().await.to_string();
    let port = listening.trim_end_matches('/').rsplit(':').next().unwrap();
    let proxy = AuthSocks::start().await.unwrap();
    let dir = std::env::temp_dir().join(format!(
        "vortex-ng-joinstr-{}-{:016x}",
        std::process::id(),
        random_u64()
    ));
    let password = dir.join("password");
    let place = Place {
        dir,
        password: password.to_str().unwrap().to_string(),
        rpc,
        node,
        cookie: std::fs::read_to_string(&cookie_file).unwrap(),
        cookie_file,
        relay: format!("ws://relay.test:{port}"),
        proxy: proxy.addr().to_string(),
        joinstr: PathBuf::from(joinstr),
        python: env("VORTEX_NG_JOINSTR_PYTHON").unwrap(),
    };
    // From here on `place` takes the directory away again.
    std::fs::create_dir(&place.dir).unwrap();
    std::fs::write(&password, format!("{:016x}", random_u64())).unwrap();
    std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).unwrap();
    Some((place, (relay, proxy)))
}

/// An address of the wallet that the node has for `name`, one of joinstr's peers.
fn address_of(name: &str) -> Address {
    let all = std::env::var("VORTEX_NG_JOINSTR_ADDRESSES").unwrap();
    let mut known = all.split(',').filter_map(|entry| entry.split_once('='));
    regtest(known.find(|(wallet, _)| *wallet == name).unwrap().1)
}

/// The coins of a pool's three peers, a coinbase each, and the pool's denomination.
struct Coins {
    owners: HashMap<OutPoint, String>,
    denomination: u64,
    /// Where all other blocks pay to.
    sink: Address,
}

impl Coins {
    fn new(place: &Place, peers: [(&str, Address); 3]) -> Coins {
        let (mut owners, mut value) = (HashMap::new(), 0);
        for (owner, to) in peers {
            let block = place.rpc.generate_to_address(1, &to).unwrap().remove(0);
            let coinbase = &place.rpc.block(&block).unwrap().txdata[0];
            value = coinbase.output[0].value.to_sat();
            let txid = coinbase.compute_txid();
            owners.insert(OutPoint { txid, vout: 0 }, owner.to_string());
        }
        let sink = Ours::new(place, "sink").address();
        place.rpc.generate_to_address(MATURITY, &sink).unwrap();
        Coins {
            owners,
            denomination: value - SLACK,
            sink,
        }
    }

    /// The transaction `txid` has a coin of every peer and pays each the denomination, less a share of the fee. A block
    /// confirms it.
    fn check(&self, place: &Place, txid: Txid) {
        let tx = place.rpc.raw_transaction(&txid).unwrap();
        let tx = tx.expect("the node does not have it");
        let from = tx.input.iter();
        let from: BTreeSet<&String> = from.map(|i| &self.owners[&i.previous_output]).collect();
        assert_eq!(from, self.owners.values().collect());
        assert_eq!(tx.input.len(), 3);
        let paid: Vec<u64> = tx.output.iter().map(|o| o.value.to_sat()).collect();
        assert_eq!(paid, [self.denomination - FEE; 3]);
        place.rpc.generate_to_address(1, &self.sink).unwrap();
        let output = place.rpc.utxo(&OutPoint { txid, vout: 0 }).unwrap();
        assert_eq!(output.expect("no such output").confirmations, 1);
    }
}

/// The transaction of a round, once `all` three peers have named one. It has to be the same.
async fn the_same(all: impl FnMut() -> Option<[Txid; 3]>) -> Txid {
    let txids = wait_for("transaction", ROUND, all).await;
    assert_eq!(txids, [txids[0]; 3]);
    txids[0]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_that_joinstrs_client_creates() {
    let Some((place, _alive)) = place().await else {
        return;
    };
    let ours = Ours::new(&place, "ours");
    let coins = Coins::new(
        &place,
        [
            ("creator", address_of("creator")),
            ("joiner", address_of("joiner")),
            ("ours", ours.address()),
        ],
    );
    let creator = Theirs::start(&place, "creator").await;
    let joiner = Theirs::start(&place, "joiner").await;
    let whole = coins.denomination / 100_000_000;
    let btc = format!("{whole}.{:08}", coins.denomination % 100_000_000);
    let terms = ["--denomination", &btc, "--peers", "3", "--timeout", "1500"];
    creator.tell(&[&["create"], &terms[..]].concat(), "", "Pool created");
    let pool = joiner.sees_a_pool().await;
    let log = place.dir.join("ours.log");
    let _joined = ours.pool(&place, "join", &["--pool", &pool, "--wait", "10"], &log);
    joiner.join(&pool).await;
    let mut steps = [0, 0];
    let txid = the_same(|| {
        creator.next_step(&pool, &mut steps[0]);
        joiner.next_step(&pool, &mut steps[1]);
        Some([sent(&log)?, creator.sent(&pool)?, joiner.sent(&pool)?])
    });
    coins.check(&place, txid.await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_that_vortex_ng_creates() {
    let Some((place, _alive)) = place().await else {
        return;
    };
    let (host, guest) = (Ours::new(&place, "host"), Ours::new(&place, "guest"));
    let coins = Coins::new(
        &place,
        [
            ("host", host.address()),
            ("guest", guest.address()),
            ("joiner", address_of("joiner2")),
        ],
    );
    let joiner = Theirs::start(&place, "joiner2").await;
    let sats = coins.denomination.to_string();
    let terms = ["--denomination", &sats, "--peers", "3", "--expires", "1500"];
    let logs = ["host.log", "guest.log"].map(|log| place.dir.join(log));
    let _hosting = host.pool(&place, "create", &terms, &logs[0]);
    let pool = joiner.sees_a_pool().await;
    let join = ["--pool", &pool, "--wait", "10"];
    let _joined = guest.pool(&place, "join", &join, &logs[1]);
    joiner.join(&pool).await;
    let mut step = 0;
    let txid = the_same(|| {
        joiner.next_step(&pool, &mut step);
        Some([sent(&logs[0])?, sent(&logs[1])?, joiner.sent(&pool)?])
    });
    coins.check(&place, txid.await);
}
