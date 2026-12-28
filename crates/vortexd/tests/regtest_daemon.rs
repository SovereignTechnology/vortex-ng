//! `vortexd` against a regtest node and two LND nodes: asked over its socket for private taproot channels from A to B,
//! each funded by its own output of a `tr0` round, and for rounds that open nothing; and killed where it matters.
//!
//! - A macaroon without the one call that the daemon needs beyond the command's: it does not start.
//! - A whole open: the status lines in order, until the funding transaction is in a block. The request cannot be
//!   written down at first: no state is told, and it runs once it is.
//! - A channel or a fee over the daemon's limits, and a fee under its round's mining fee: `failed`, and nothing pending
//!   on A.
//! - Killed once B has signed and before the journal has the signed transaction: it never went out, so the next start
//!   lets the channel go, and says `failed`. Not a start with another LND node, which has no such channel.
//! - The journal cannot have it, because its file cannot be written: the round does not send it, no state is told and
//!   the channel stays. Once the file can be written, the channel is let go, and the request has `failed`.
//! - The journal has it, but the copy beside the wallet cannot be kept, so the round does not send it: `broadcast` is
//!   told, the daemon sends it, and it confirms.
//! - Killed once the journal has it and before it was sent: the next start sends it, and it confirms.
//! - Killed there again, and one of the round's coins is spent by another transaction: `conflicted`, only once that is
//!   as deep as the request says, and the channel is gone.
//! - One request more than the day's limit: `failed`.
//! - The first channel is closed to an address the daemon gave. That coin, and none beside it, goes through one more
//!   round, the daemon killed before it sent that. The next two rounds are one request: the first takes all that lies in
//!   the mixdepth, and the second only what the first paid. The daemon is killed between them.
//!
//! The daemon reaches its Bitcoin node through a proxy of the test, which can hold one kind of call back, or do
//! something before it passes one on: so the daemon is killed, or meets a disk that fails, at a known step, and nothing
//! in it is there for the test.
//!
//! A's macaroon has only the calls the README names for `vortexd`. Skipped unless tools/lnd-itest/open.py set the
//! environment; it runs this with Bitcoin Core and LND from pinned tarballs.

// A test: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_core::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use vortex_ng_core::bitcoin::hex::DisplayHex;
use vortex_ng_core::bitcoin::secp256k1::Secp256k1;
use vortex_ng_core::bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness, absolute, transaction,
};
use vortex_ng_core::offer::Pit;
use vortex_ng_core::sig::verify_sig;
use vortex_ng_core::tx::random_u64;
use vortex_ng_nostr::testing::mock_relay;
use vortex_ng_wallet::file::{WalletFile, write_new};
use vortex_ng_wallet::{PitWallet, WalletError};

const CAPACITY: u64 = 1_000_000;
const MAX_FEE: u64 = 20_000;
/// The coins that lie in mixdepths 1 and 2 before a mix gets there, in sat.
const IN_1: u64 = 2_000_000;
const IN_2: u64 = 3_000_000;

/// A program, killed when the test is done with it, however it ends.
struct Program(Child);

impl Drop for Program {
    fn drop(&mut self) {
        // SIGKILL: it gets no chance to tidy up.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for<T>(what: &str, limit: Duration, mut check: impl FnMut() -> Option<T>) -> T {
    let until = Instant::now() + limit;
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(Instant::now() < until, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `lncli` with `args` on node A; its answer.
fn lncli(args: &[&str]) -> Value {
    let command: Vec<String> =
        serde_json::from_str(&std::env::var("VORTEX_NG_LNCLI_A").unwrap()).unwrap();
    let output = Command::new(&command[0])
        .args(&command[1..])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "lncli {args:?}: {error}");
    serde_json::from_slice(&output.stdout).unwrap()
}

/// The channels A holds pending, by funding output.
fn pending() -> Vec<String> {
    let answer = lncli(&["pendingchannels"]);
    let open = answer["pending_open_channels"].as_array().unwrap();
    open.iter()
        .map(|c| c["channel"]["channel_point"].as_str().unwrap().to_string())
        .collect()
}

/// One HTTP message: its head, blank line included, and its body.
fn message(from: &mut impl BufRead) -> Option<(String, Vec<u8>)> {
    let (mut head, mut length) = (String::new(), 0);
    loop {
        let start = head.len();
        if from.read_line(&mut head).ok()? == 0 {
            return None;
        }
        let line = head[start..].trim_end().to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(n) = line.strip_prefix("content-length: ") {
            length = n.parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body).ok()?;
    Some((head, body))
}

type Act = Box<dyn FnOnce(&Transaction) + Send>;

/// What a [`Proxy`] is to do.
#[derive(Default)]
struct Orders {
    /// Calls of this method are never answered.
    hold: Option<&'static str>,
    /// Called once, with the next transaction that the node is asked to test, before it is.
    before_test: Option<Act>,
    /// The node says that it is still reading blocks.
    behind: bool,
    /// What was called since the last [`Proxy::looked`]: the method, and what it was asked about.
    calls: Vec<(String, String)>,
}

/// Stands between the daemon and its Bitcoin node.
struct Proxy {
    url: String,
    orders: Arc<Mutex<Orders>>,
    held: mpsc::Receiver<()>,
}

impl Proxy {
    fn start(node: &str) -> Proxy {
        let node = node.strip_prefix("http://").unwrap().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let orders = Arc::new(Mutex::new(Orders::default()));
        let (tell, held) = mpsc::channel();
        let given = Arc::clone(&orders);
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let (client, node) = (client.unwrap(), node.clone());
                let (given, tell) = (Arc::clone(&given), tell.clone());
                std::thread::spawn(move || Proxy::serve(client, &node, &given, &tell));
            }
        });
        Proxy { url, orders, held }
    }

    fn serve(mut client: TcpStream, node: &str, orders: &Mutex<Orders>, tell: &mpsc::Sender<()>) {
        let mut requests = BufReader::new(client.try_clone().unwrap());
        while let Some((head, body)) = message(&mut requests) {
            let call: Value = serde_json::from_slice(&body).unwrap();
            let hold = {
                let mut orders = orders.lock().unwrap();
                let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
                orders
                    .calls
                    .push((text(&call["method"]), text(&call["params"][0])));
                orders.hold
            };
            if hold.is_some_and(|method| call["method"] == method) {
                let _ = tell.send(());
                // Until the daemon is gone.
                let _ = client.read(&mut [0]);
                return;
            }
            if call["method"] == "testmempoolaccept" {
                let before_test = orders.lock().unwrap().before_test.take();
                if let Some(act) = before_test {
                    act(&deserialize_hex(call["params"][0][0].as_str().unwrap()).unwrap());
                }
            }
            let mut upstream = TcpStream::connect(node).unwrap();
            upstream.write_all(head.as_bytes()).unwrap();
            upstream.write_all(&body).unwrap();
            let Some((head, mut body)) = message(&mut BufReader::new(upstream)) else {
                return;
            };
            if call["method"] == "getblockchaininfo" && orders.lock().unwrap().behind {
                let text = String::from_utf8(body).unwrap();
                // As long as it was: the head tells the length.
                let done = "\"initialblockdownload\":false";
                assert!(text.contains(done), "{text}");
                body = text.replace(done, "\"initialblockdownload\":true ").into();
            }
            if client.write_all(head.as_bytes()).is_err() || client.write_all(&body).is_err() {
                return;
            }
        }
    }

    fn hold(&self, method: Option<&'static str>) {
        self.orders.lock().unwrap().hold = method;
    }

    fn before_test(&self, act: impl FnOnce(&Transaction) + Send + 'static) {
        self.orders.lock().unwrap().before_test = Some(Box::new(act));
    }

    fn behind(&self, is: bool) {
        self.orders.lock().unwrap().behind = is;
    }

    /// Do `act`, after which the daemon has the block at the tip of `rpc`'s chain to read, and wait until it has done
    /// what follows from that: its next look at the chain has begun. After the last block that it reads, a look asks
    /// for the tip once more.
    fn looked<T>(&self, rpc: &CoreRpc, act: impl FnOnce() -> T) -> T {
        self.orders.lock().unwrap().calls.clear();
        let done = act();
        let tip = rpc.block_hash(rpc.tip_height().unwrap()).unwrap();
        let read = ("getblock".to_string(), tip.to_string());
        for _ in 0..1200 {
            let calls = self.orders.lock().unwrap().calls.clone();
            let read = calls.iter().rposition(|call| *call == read);
            let since = calls.iter().skip(read.unwrap_or(calls.len()));
            let tips = since.filter(|(method, _)| method == "getblockchaininfo");
            if tips.count() >= 2 {
                return done;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the daemon has not looked at the chain for two minutes");
    }

    /// Wait until a call is held back.
    fn wait(&self) {
        self.held.recv_timeout(Duration::from_secs(120)).unwrap();
    }
}

/// The directory that goes when the test ends, however it does: wallets are in it.
struct Gone(PathBuf);

impl Drop for Gone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// How the daemon is started, each time the same.
struct Daemon {
    args: Vec<String>,
    socket: PathBuf,
    log: PathBuf,
}

impl Daemon {
    fn spawn(&self) -> Program {
        let log = std::fs::File::options()
            .create(true)
            .append(true)
            .open(&self.log)
            .unwrap();
        Program(
            Command::new(env!("CARGO_BIN_EXE_vortexd"))
                .args(&self.args)
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap(),
        )
    }

    fn start(&self) -> Program {
        let mut program = self.spawn();
        wait_for("the daemon's socket", Duration::from_secs(60), || {
            let ended = program.0.try_wait().unwrap();
            assert!(ended.is_none(), "the daemon ended: {}", self.log());
            UnixStream::connect(&self.socket).ok()
        });
        program
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Send `request`; what comes back, line by line.
    fn ask(&self, request: &Value) -> Answers<'_> {
        let mut stream = UnixStream::connect(&self.socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(180)))
            .unwrap();
        stream.write_all(format!("{request}\n").as_bytes()).unwrap();
        Answers {
            daemon: self,
            lines: BufReader::new(stream),
            first: None,
            come: 0,
        }
    }

    /// Take `request` up again: ask until an answer tells a state.
    fn ask_again(&self, request: &Value) -> Answers<'_> {
        wait_for("a state", Duration::from_secs(60), || {
            let mut answers = self.ask(request);
            answers.first = answers.next();
            let first = answers.first.as_ref()?;
            first.get("state").is_some().then_some(answers)
        })
    }
}

/// In the order in which they come, in every round of a mix again.
const STATES: [&str; 7] = [
    "accepted",
    "pending_channel",
    "broadcast",
    "confirmed",
    "conflicted",
    "failed",
    "done",
];

/// How far a request has come that `line` tells of: further with every line. `None` if it tells no state.
fn progress(line: &Value) -> Option<u64> {
    let state = STATES.iter().position(|known| line["state"] == *known)?;
    let round = line["round"].as_u64().unwrap_or(0);
    Some(round * STATES.len() as u64 + state as u64)
}

struct Answers<'a> {
    daemon: &'a Daemon,
    lines: BufReader<UnixStream>,
    /// A line that has been read and not been looked at.
    first: Option<Value>,
    /// The least [`progress`] that the next line can tell of.
    come: u64,
}

impl Answers<'_> {
    /// The next line, if the daemon has not ended the connection.
    fn next(&mut self) -> Option<Value> {
        if let Some(line) = self.first.take() {
            return Some(line);
        }
        let mut line = String::new();
        let read = self.lines.read_line(&mut line);
        let read = read.unwrap_or_else(|e| panic!("no answer: {e}\n{}", self.daemon.log()));
        (read > 0).then(|| serde_json::from_str(&line).unwrap())
    }

    /// Read on until a line tells of `state`. Of the states before it any may be missing: a line tells how far the
    /// request has come by then.
    fn until(&mut self, state: &str) -> Value {
        loop {
            let line = self.next();
            let log = || self.daemon.log();
            let line =
                line.unwrap_or_else(|| panic!("no `{state}` line; the daemon said:\n{}", log()));
            let is = progress(&line).unwrap_or_else(|| panic!("no state: {line}\n{}", log()));
            assert!(is >= self.come, "it went back: {line}\n{}", log());
            self.come = is + 1;
            if line["state"] == state {
                return line;
            }
            let over = ["conflicted", "failed", "done"]
                .iter()
                .any(|last| line["state"] == *last);
            assert!(!over, "not `{state}` but {line}\n{}", log());
        }
    }

    fn end(&mut self) {
        assert_eq!(self.next(), None, "a line after the last one");
    }

    /// No state is told now, but that it is not certain.
    fn uncertain(&mut self) {
        let line = self.next().expect("an answer");
        let untold = line["error"].is_string() && line.get("state").is_none();
        assert!(untold, "{line}\n{}", self.daemon.log());
        self.end();
    }
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs()
}

/// A new `intent_id`.
fn new_id() -> String {
    let random = format!("{:016x}{:016x}", random_u64(), random_u64());
    format!(
        "{}-{}-4{}-8{}-{}",
        &random[..8],
        &random[8..12],
        &random[13..16],
        &random[17..20],
        &random[20..]
    )
}

/// A request for a channel to `peer` that gives up at a conflict two deep.
fn request(peer: &str) -> Value {
    let (key, address) = peer.split_once('@').unwrap();
    json!({
        "type": "open_intent",
        "version": 2,
        "intent_id": new_id(),
        "peer_node": key,
        "peer_addr": address,
        "capacity_sat": CAPACITY,
        "announce": false,
        "channel_type": "taproot",
        "fund_from": "wallet",
        "mixdepth": 0,
        "max_fee_sat": MAX_FEE,
        "conflict_confirmations": 2,
        "deadline_unix": now() + 3600,
    })
}

fn funding_tx(line: &Value) -> Transaction {
    deserialize_hex(line["funding_tx"].as_str().unwrap()).unwrap()
}

/// A new wallet file; its `tr0` wallet.
fn new_wallet(path: &Path, password: &str) -> PitWallet {
    let file = WalletFile::generate(Network::Regtest, 12, 0).unwrap();
    write_new(path, &file.seal(password).unwrap()).unwrap();
    PitWallet::new(&file.seed().unwrap(), Pit::Tr0).unwrap()
}

/// The first `count` receive addresses of mixdepth 0.
fn addresses(wallet: &PitWallet, count: u32) -> Vec<Address> {
    let address = |i| wallet.peek_address(0, false, i);
    let all: Result<Vec<_>, WalletError> = (0..count).map(address).collect();
    all.unwrap()
}

/// `tx`'s input that is one of `wallet`'s coins, spent by a transaction of its own: it pays each of `to` so many sat,
/// and `rest` what is left.
fn conflict(
    rpc: &CoreRpc,
    wallet: &mut PitWallet,
    tx: &Transaction,
    to: &[(ScriptBuf, u64)],
    rest: ScriptBuf,
) -> Transaction {
    wallet.sync(rpc, 0).unwrap();
    let coins = wallet.utxos(0).unwrap();
    let coin = coins
        .iter()
        .find(|coin| tx.input.iter().any(|i| i.previous_output == coin.outpoint))
        .expect("the round spends a coin of the wallet");
    let mut output: Vec<TxOut> = to
        .iter()
        .map(|(script, sat)| TxOut {
            value: Amount::from_sat(*sat),
            script_pubkey: script.clone(),
        })
        .collect();
    let paid: Amount = output.iter().map(|out| out.value).sum();
    output.push(TxOut {
        value: coin.txout.value - paid - Amount::from_sat(5_000),
        script_pubkey: rest,
    });
    let mut other = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output,
    };
    let prevouts = [coin.txout.clone()];
    let signed = wallet
        .sign_inputs(0, &other, &prevouts, &[coin.outpoint])
        .unwrap();
    let secp = Secp256k1::verification_only();
    other.input[0].witness =
        verify_sig(&secp, Pit::Tr0, &signed[0].1, &other, 0, &prevouts).unwrap();
    other
}

#[tokio::test(flavor = "multi_thread")]
async fn channels_open_and_coins_are_mixed_whenever_it_is_killed() {
    let vars = [
        "VORTEX_NG_REGTEST_RPC",
        "VORTEX_NG_REGTEST_COOKIE",
        "VORTEX_NG_LND_REST",
        "VORTEX_NG_LND_CERT",
        "VORTEX_NG_LND_MACAROON",
        "VORTEX_NG_LND_MACAROON_NO_PENDING",
        "VORTEX_NG_OPEN_PEER",
        "VORTEX_NG_LND_OTHER_REST",
        "VORTEX_NG_LND_OTHER_CERT",
        "VORTEX_NG_LND_OTHER_MACAROON",
    ];
    let Ok(env) = vars
        .iter()
        .map(std::env::var)
        .collect::<Result<Vec<String>, _>>()
    else {
        println!("skipped: tools/lnd-itest/open.py sets the environment");
        return;
    };
    let relay = mock_relay().await;
    let relay_url = relay.url().await.to_string();
    tokio::task::spawn_blocking(move || scenario(&env, &relay_url))
        .await
        .unwrap();
}

fn scenario(env: &[String], relay_url: &str) {
    let [url, cookie, rest, cert, macaroon, too_few, peer, other @ ..] = env else {
        panic!("seven variables and three of the other node");
    };
    let rpc = CoreRpc::new(
        url,
        &Auth::CookieFile(PathBuf::from(cookie)),
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(rpc.network().unwrap(), Network::Regtest, "regtest only");

    let dir = std::env::temp_dir().join(format!("vortexd-{:016x}", random_u64()));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    // Before the programs, so that it goes after them.
    let _gone = Gone(dir.clone());
    let file = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let password = format!("{:016x}", random_u64());
    let password_file = file("password");
    std::fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&password_file)
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();

    // Two makers and the taker, a coin each for every round there will be. A round that was killed keeps its coins from
    // the next one for a while.
    let makers = [file("maker0.json"), file("maker1.json")];
    for path in &makers {
        for to in addresses(&new_wallet(Path::new(path), &password), 10) {
            rpc.generate_to_address(1, &to).unwrap();
        }
    }
    let taker = dir.join("taker.json");
    let mut wallet = new_wallet(&taker, &password);
    for to in addresses(&wallet, 7) {
        rpc.generate_to_address(1, &to).unwrap();
    }
    let sink = addresses(&new_wallet(&dir.join("sink.json"), &password), 1).remove(0);
    let mine = |blocks| drop(rpc.generate_to_address(blocks, &sink).unwrap());
    mine(105);

    // open.py built it: `vortex-ng` lies beside `vortexd`.
    let vortex_ng = Path::new(env!("CARGO_BIN_EXE_vortexd")).with_file_name("vortex-ng");
    assert!(vortex_ng.exists(), "build vortex-ng-cli first");
    let start_makers = || -> Vec<Program> {
        let program = |wallet: &String| {
            let log = std::fs::File::create(format!("{wallet}.log")).unwrap();
            let mut args = vec![
                "maker",
                "--wallet",
                wallet,
                "--password-file",
                &password_file,
            ];
            args.extend(["--relays", relay_url, "--rpc-url", url]);
            args.extend(["--rpc-cookie-file", cookie, "--pit", "tr0", "--upkeep", "2"]);
            args.extend(["--fee-abs", "500", "--min-size", "10000"]);
            let mut command = Command::new(&vortex_ng);
            command.args(args).stdin(Stdio::null()).stdout(log);
            Program(command.stderr(Stdio::inherit()).spawn().unwrap())
        };
        let programs = makers.iter().map(program).collect();
        for wallet in &makers {
            wait_for("a maker's offer", Duration::from_secs(120), || {
                let log = std::fs::read_to_string(format!("{wallet}.log")).unwrap();
                log.contains(": offering tr0absoffer ").then_some(())
            });
        }
        programs
    };
    let running_makers = start_makers();

    let proxy = Proxy::start(url);
    let run = dir.join("run");
    std::fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
    let daemon = Daemon {
        args: [
            ["--socket", run.join("vortexd.sock").to_str().unwrap()],
            ["--wallet", taker.to_str().unwrap()],
            ["--password-file", &password_file],
            ["--relays", relay_url],
            ["--rpc-url", &proxy.url],
            ["--rpc-cookie-file", cookie],
            ["--lnd-rest", rest],
            ["--lnd-tls-cert", cert],
            ["--lnd-macaroon", macaroon],
            ["--max-capacity", "1000000"],
            ["--max-fee", "20000"],
            ["--opens-per-day", "6"],
            ["--mix-rounds-per-day", "10"],
            ["--makers", "2"],
            ["--fee-rate", "2"],
            ["--wait", "5"],
        ]
        .iter()
        .flatten()
        .map(ToString::to_string)
        .chain(["--allow-bondless-fees".to_string()])
        .collect(),
        socket: run.join("vortexd.sock"),
        log: dir.join("vortexd.log"),
    };
    let copy = |tx: &Transaction| {
        PathBuf::from(format!(
            "{}.funding-{}.hex",
            taker.display(),
            tx.compute_txid()
        ))
    };
    let known = |tx: &Transaction| rpc.raw_transaction(&tx.compute_txid()).unwrap();
    let sent = |tx: &Transaction| {
        wait_for(
            "the transaction to be sent",
            Duration::from_secs(60),
            || known(tx),
        )
    };

    let journal = |asked: &Value| {
        let id = asked["intent_id"].as_str().unwrap();
        PathBuf::from(format!("{}.intents/{id}.json", taker.display()))
    };
    // While a directory is there, the file of `asked` cannot be written: it is written there first.
    let blocks = |asked: &Value| PathBuf::from(format!("{}.new", journal(asked).display()));

    // The command's macaroon does not do: without the list of what waits, a channel could not be let go.
    let mut args = daemon.args.clone();
    let given = args.iter().position(|arg| arg == macaroon).unwrap();
    args[given].clone_from(too_few);
    let lacking = Daemon {
        args,
        socket: daemon.socket.clone(),
        log: dir.join("lacking.log"),
    };
    let mut program = lacking.spawn();
    let ended = wait_for("the daemon to end", Duration::from_secs(60), || {
        program.0.try_wait().unwrap()
    });
    let (log, needs) = (lacking.log(), "uri:/lnrpc.Lightning/PendingChannels");
    assert!(!ended.success() && log.contains(needs), "{log}");

    // A whole open. The request cannot be written down at first, and nobody but the daemon does it later.
    let running = daemon.start();
    assert_eq!(
        std::fs::metadata(&daemon.socket).unwrap().mode() & 0o777,
        0o600
    );
    let asked = request(peer);
    let tip = rpc.tip_height().unwrap();
    std::fs::create_dir(blocks(&asked)).unwrap();
    daemon.ask(&asked).uncertain();
    std::fs::remove_dir(blocks(&asked)).unwrap();
    let mut answers = daemon.ask_again(&asked);
    let line = answers.until("broadcast");
    // A chain that is reorganised can have the transaction lower than the tip was.
    let entry: Value = serde_json::from_slice(&std::fs::read(journal(&asked)).unwrap()).unwrap();
    assert_eq!(entry["round"]["from_height"], tip - 100);
    let point = line["funding_outpoint"].clone();
    let tx = funding_tx(&line);
    let outpoint: OutPoint = point.as_str().unwrap().parse().unwrap();
    let opened = tx.compute_txid();
    assert_eq!(outpoint.txid, opened);
    let equal: Vec<&TxOut> = tx
        .output
        .iter()
        .filter(|out| out.value.to_sat() == CAPACITY)
        .collect();
    assert_eq!(equal.len(), 3, "one of the round's three equal outputs");
    assert!(equal.iter().all(|out| out.script_pubkey.is_p2tr()));
    sent(&tx);
    assert_eq!(pending(), [point.as_str().unwrap()]);
    mine(2);
    let line = answers.until("confirmed");
    assert_eq!((&line["funding_outpoint"], funding_tx(&line)), (&point, tx));
    answers.end();
    mine(5);
    wait_for("the channel on A", Duration::from_secs(90), || {
        let answer = lncli(&["listchannels"]);
        let channels = answer["channels"].as_array().unwrap();
        let ours = channels.iter().find(|c| c["channel_point"] == point)?;
        assert_eq!(ours["private"], true, "{ours}");
        (ours["active"] == true).then_some(())
    });
    println!("a private taproot channel opened: {point}");
    let first_channel = point.as_str().unwrap().to_string();

    // Over the daemon's limits, and less than the mining fee alone, which is known before the peer is asked for
    // anything.
    let refused = |asked: &Value, why: &str| {
        let mut answers = daemon.ask(asked);
        let line = answers.until("failed");
        answers.end();
        assert!(line["reason"].as_str().unwrap().contains(why), "{line}");
        assert_eq!(pending(), Vec::<String>::new(), "{line}");
        println!("not opened: {}", line["reason"]);
    };
    for (field, sat, why) in [
        ("capacity_sat", CAPACITY + 1, "limit of 1000000 sat"),
        ("max_fee_sat", MAX_FEE + 1, "limit of 20000 sat"),
        ("max_fee_sat", 600, "mining fee alone"),
    ] {
        let mut asked = request(peer);
        asked[field] = json!(sat);
        refused(&asked, why);
    }

    // Killed between B's signature and the journal's having the transaction: the round's next call after B signed asks
    // the node to test it.
    proxy.hold(Some("testmempoolaccept"));
    let asked = request(peer);
    let mut answers = daemon.ask(&asked);
    let point = answers.until("pending_channel")["funding_outpoint"].clone();
    proxy.wait();
    drop(running);
    assert_eq!(pending(), [point.as_str().unwrap()], "A holds it still");
    proxy.hold(None);
    // Started with the wrong LND node, it does not take that one's word that there is no such channel.
    let mut args = daemon.args.clone();
    for (ours, theirs) in [rest, cert, macaroon].into_iter().zip(other) {
        let given = args.iter().position(|arg| arg == ours).unwrap();
        args[given].clone_from(theirs);
    }
    let mixed_up = Daemon {
        args,
        socket: daemon.socket.clone(),
        log: dir.join("mixed_up.log"),
    };
    let running = mixed_up.start();
    let mut answers = mixed_up.ask_again(&asked);
    wait_for("the daemon to say so", Duration::from_secs(60), || {
        let log = mixed_up.log();
        log.contains("this is not the LND node that has it")
            .then_some(())
    });
    answers.until("pending_channel");
    drop(running);
    assert_eq!(pending(), [point.as_str().unwrap()], "A holds it still");
    println!("started with another LND node: the channel stays");
    let running = daemon.start();
    let mut answers = daemon.ask_again(&asked);
    answers.until("failed");
    answers.end();
    assert_eq!(pending(), Vec::<String>::new());
    println!("killed before the transaction was written down: let go");

    // It cannot be written down: the round does not send it, whoever asked is told nothing, and the channel stays, for
    // as long as the disk may have it.
    let asked = request(peer);
    let (tell, tested) = mpsc::channel();
    let (go, seen) = mpsc::channel();
    let there = blocks(&asked);
    proxy.before_test(move |tx| {
        // Not before the test has seen that the channel is pending: that is not told any more from here on.
        seen.recv_timeout(Duration::from_secs(120)).unwrap();
        std::fs::create_dir(there).unwrap();
        tell.send(tx.clone()).unwrap();
    });
    let mut answers = daemon.ask(&asked);
    let point = answers.until("pending_channel")["funding_outpoint"].clone();
    go.send(()).unwrap();
    answers.uncertain();
    let tx = tested.recv_timeout(Duration::from_secs(5)).unwrap();
    // Everything that looks after it has looked once more.
    std::thread::sleep(Duration::from_secs(15));
    daemon.ask(&asked).uncertain();
    assert_eq!(pending(), [point.as_str().unwrap()]);
    assert!(known(&tx).is_none() && !copy(&tx).exists());
    std::fs::remove_dir(blocks(&asked)).unwrap();
    let mut answers = daemon.ask_again(&asked);
    let line = answers.until("failed");
    answers.end();
    assert_eq!(pending(), Vec::<String>::new());
    assert!(known(&tx).is_none(), "{line}");
    println!(
        "the transaction could not be written down: not sent, and let go once that could be: {line}"
    );

    // The copy cannot be written: something is in the way of the file it is written to first. Nothing is sent before it
    // can be.
    let in_the_way = |tx: &Transaction| PathBuf::from(format!("{}.new", copy(tx).display()));
    let beside = taker.clone();
    proxy.before_test(move |tx| {
        let copy = format!("{}.funding-{}.hex", beside.display(), tx.compute_txid());
        std::fs::create_dir(format!("{copy}.new")).unwrap();
    });
    let mut answers = daemon.ask(&request(peer));
    let tx = funding_tx(&answers.until("broadcast"));
    let said = || daemon.log().contains("it is not sent before").then_some(());
    wait_for("the daemon to say so", Duration::from_secs(60), said);
    assert!(known(&tx).is_none() && !copy(&tx).exists());
    std::fs::remove_dir(in_the_way(&tx)).unwrap();
    sent(&tx);
    assert!(copy(&tx).is_file());
    mine(2);
    answers.until("confirmed");
    answers.end();
    println!("the copy could not be kept at first: sent once it could be, and confirmed");

    // Killed between the journal's having the transaction and its broadcast.
    let killed_before_sending = |running: Program, asked: &Value| {
        proxy.hold(Some("sendrawtransaction"));
        let mut answers = daemon.ask(asked);
        let tx = funding_tx(&answers.until("broadcast"));
        proxy.wait();
        drop(running);
        proxy.hold(None);
        assert_eq!(known(&tx), None, "it was not sent");
        let kept = std::fs::read_to_string(copy(&tx)).unwrap();
        assert_eq!(kept.trim_end(), serialize_hex(&tx));
        tx
    };
    let asked = request(peer);
    let tx = killed_before_sending(running, &asked);
    let running = daemon.start();
    let mut answers = daemon.ask_again(&asked);
    assert_eq!(funding_tx(&answers.until("broadcast")), tx);
    sent(&tx);
    proxy.looked(&rpc, || mine(1));
    // As with a conflict, one block is not enough.
    let entry: Value = serde_json::from_slice(&std::fs::read(journal(&asked)).unwrap()).unwrap();
    assert_eq!(entry["state"], "broadcast");
    mine(1);
    answers.until("confirmed");
    println!("killed before the transaction was sent: sent, and confirmed");

    // Again, and one of the coins is spent otherwise before the daemon is back. That pays the wallet a coin in each of
    // the next two mixdepths as well, for later.
    let asked = request(peer);
    let tx = killed_before_sending(running, &asked);
    let next = |mixdepth| wallet.peek_address(mixdepth, false, 0).unwrap();
    let to = [
        (next(1).script_pubkey(), IN_1),
        (next(2).script_pubkey(), IN_2),
    ];
    let other = conflict(&rpc, &mut wallet, &tx, &to, sink.script_pubkey());
    let [in_1, in_2] = [0, 1].map(|vout| OutPoint {
        txid: other.compute_txid(),
        vout,
    });
    rpc.broadcast(&other).unwrap();
    mine(1);
    let running = proxy.looked(&rpc, || daemon.start());
    let mut answers = daemon.ask_again(&asked);
    let line = answers.until("broadcast");
    let point = line["funding_outpoint"].as_str().unwrap().to_string();
    // One block is not enough to give the channel up.
    assert_eq!(pending(), [point.as_str()]);
    mine(1);
    let line = answers.until("conflicted");
    answers.end();
    let reason = line["reason"].as_str().unwrap();
    assert!(
        reason.contains(&other.compute_txid().to_string()),
        "{reason}"
    );
    assert_eq!(pending(), Vec::<String>::new());
    println!("a conflict two deep: {reason}");

    // Those were six channels asked for today. What was refused before its peer was asked does not count.
    refused(&request(peer), "limit of 6 channel(s) a day");

    // The first channel is closed to an address the daemon gave. It gives none while the node reads blocks that may pay
    // one.
    let ask_address = |id: &str| {
        let mut answers = daemon.ask(&json!({
            "type": "address", "version": 1, "intent_id": id, "pit": "tr0",
        }));
        let line = answers.next().expect("an answer");
        answers.end();
        assert_eq!(line["intent_id"], id, "{line}");
        line
    };
    let address = |id: &str| ask_address(id)["address"].as_str().unwrap().to_string();
    let close_id = new_id();
    proxy.behind(true);
    let line = ask_address(&close_id);
    let why = line["error"].as_str().unwrap();
    assert!(why.contains("still reading blocks"), "{line}");
    proxy.behind(false);
    let close_to = address(&close_id);
    assert_eq!(address(&close_id), close_to);
    let unpaid = address(&new_id());
    assert_ne!(unpaid, close_to);
    let (txid, vout) = first_channel.split_once(':').unwrap();
    let mut close = vec!["closechannel", "--funding_txid", txid];
    close.extend(["--output_index", vout, "--sat_per_vbyte", "3"]);
    close.extend(["--delivery_addr", &close_to]);
    let closing: Txid = lncli(&close)["closing_txid"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    // A transaction of a round, or this one, while it is in the mempool.
    let sent = |txid: &Txid| {
        wait_for("the transaction", Duration::from_secs(60), || {
            rpc.raw_transaction(txid).unwrap()
        })
    };
    let paid = close_to
        .parse::<Address<_>>()
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap()
        .script_pubkey();
    let outputs = sent(&closing).output;
    let vout = outputs.iter().position(|out| out.script_pubkey == paid);
    let closed = OutPoint {
        txid: closing,
        vout: u32::try_from(vout.expect("the close pays the address")).unwrap(),
    };
    let mut coins_in = |mixdepth| -> Vec<(OutPoint, Amount)> {
        wallet.sync(&rpc, 0).unwrap();
        let coins = wallet.utxos(mixdepth).unwrap();
        let mut coins: Vec<_> = coins.iter().map(|c| (c.outpoint, c.txout.value)).collect();
        coins.sort();
        coins
    };
    let remix = |deadline_unix: u64| {
        json!({
            "type": "remix_intent", "version": 1, "intent_id": new_id(),
            "outpoint": closed.to_string(), "rounds": 1, "max_fee_sat": MAX_FEE,
            "deadline_unix": deadline_unix,
        })
    };

    // No round could be out in time.
    let mut answers = daemon.ask(&remix(now() + 120));
    assert_eq!(answers.until("failed")["reason"], "deadline");
    answers.end();

    // Asked for before the close is in a block, and killed between writing the round's transaction down and sending it.
    let asked = remix(now() + 3600);
    let mut answers = daemon.ask(&asked);
    answers.until("accepted");
    let waits = || {
        let log = daemon.log();
        log.contains("its coin has 0 of the 5 confirmations")
            .then_some(())
    };
    wait_for("the daemon to wait", Duration::from_secs(60), waits);
    proxy.hold(Some("sendrawtransaction"));
    mine(5);
    // The wallet's other coins, in the same mixdepth.
    let mut beside = coins_in(0);
    let before = beside.len();
    beside.retain(|(coin, _)| *coin != closed);
    assert!(before == beside.len() + 1 && before > 1, "{before} coins");
    let of_round = |line: &Value| -> Txid { line["txid"].as_str().unwrap().parse().unwrap() };
    let line = answers.until("broadcast");
    let first = of_round(&line);
    proxy.wait();
    drop(running);
    proxy.hold(None);
    assert_eq!(
        rpc.raw_transaction(&first).unwrap(),
        None,
        "it was not sent"
    );
    // The file that counts the wallet's addresses for every command is lost, with every hold on a coin.
    std::fs::remove_file(format!("{}.claims", taker.display())).unwrap();
    let running = daemon.start();
    assert_eq!(address(&close_id), close_to, "after a restart");
    let next = address(&new_id());
    assert!(next != unpaid && next != close_to, "{next}");
    let mut answers = daemon.ask_again(&asked);
    assert_eq!(answers.until("broadcast"), line);
    /// `tx` has three equal outputs, and of `coins` it spends those that come with `true`.
    fn is_a_round_of(tx: &Transaction, coins: &[(OutPoint, bool)]) {
        for (coin, spent) in coins {
            let spends = tx.input.iter().any(|input| input.previous_output == *coin);
            assert_eq!(spends, *spent, "{coin}: {tx:?}");
        }
        let equal = |out: &TxOut| tx.output.iter().filter(|o| o.value == out.value).count();
        assert!(tx.output.iter().any(|out| equal(out) == 3), "{tx:?}");
    }
    is_a_round_of(&sent(&first), &[(closed, true)]);
    mine(5);
    let line = answers.until("done");
    answers.end();
    assert_eq!((&line["round"], &line["mixdepth"]), (&json!(1), &json!(1)));
    assert_eq!(of_round(&line), first);
    assert_eq!(coins_in(0), beside, "none of them was touched");
    // What the round of this transaction paid the wallet in a mixdepth, beside whatever else lies there.
    let paid_by = |coins: &[(OutPoint, Amount)], txid: Txid| -> (OutPoint, Amount) {
        let paid: Vec<_> = coins.iter().filter(|(coin, _)| coin.txid == txid).collect();
        assert_eq!(paid.len(), 1, "{coins:?}");
        *paid[0]
    };
    let there = coins_in(1);
    let (coin, left) = paid_by(&there, first);
    assert!(there.len() == 2 && there.contains(&(in_1, Amount::from_sat(IN_1))));
    let cost = outputs[closed.vout as usize].value - left;
    assert!(cost.to_sat() <= MAX_FEE, "{cost}");
    println!("a closed channel's coin mixed on for {cost}, sent after a kill");

    // Two rounds in a row, each with makers that no round of a mix had: one that starts again is another. The first
    // sweeps the mixdepth, with the coin that was there already. The daemon is gone while its transaction confirms, and
    // goes on by itself. The second leaves alone what lay in the next mixdepth.
    drop(running_makers);
    let running_makers = start_makers();
    let asked = json!({
        "type": "mix_intent", "version": 1, "intent_id": new_id(), "pit": "tr0", "rounds": 2,
        "from_mixdepth": 1, "gap_secs": [30, 30], "max_fee_sat": 2 * MAX_FEE,
        "deadline_unix": now() + 3600,
    });
    let mut answers = daemon.ask(&asked);
    let second = of_round(&answers.until("broadcast"));
    is_a_round_of(&sent(&second), &[(coin, true), (in_1, true)]);
    drop(running);
    drop(running_makers);
    let _running_makers = start_makers();
    mine(5);
    let _running = daemon.start();
    let mut answers = daemon.ask_again(&asked);
    let line = answers.until("confirmed");
    assert_eq!((&line["round"], &line["mixdepth"]), (&json!(1), &json!(2)));
    assert_eq!(of_round(&line), second);
    let came = Instant::now();
    let (coin, _) = paid_by(&coins_in(2), second);
    let line = answers.until("broadcast");
    assert!(came.elapsed() > Duration::from_secs(20), "no gap");
    assert_eq!(line["round"], 2);
    let third = of_round(&line);
    is_a_round_of(&sent(&third), &[(coin, true), (in_2, false)]);
    mine(5);
    let line = answers.until("done");
    answers.end();
    assert_eq!((&line["round"], &line["mixdepth"]), (&json!(2), &json!(3)));
    assert_eq!(of_round(&line), third);
    let (coin, _) = paid_by(&coins_in(3), third);
    assert!(coins_in(1).is_empty());
    assert_eq!(coins_in(2), [(in_2, Amount::from_sat(IN_2))]);
    println!("and twice more, with a kill between: {coin}");

    // Its log is for whoever runs it, and may be kept by something else: no secret, nor which transaction opened or
    // closed a channel when nothing went wrong.
    let log = daemon.log();
    assert!(log.contains("listening on"), "{log}");
    let secret = std::fs::read(macaroon).unwrap().to_lower_hex_string();
    for hidden in [password, secret, opened.to_string(), closing.to_string()] {
        assert!(!log.to_lowercase().contains(&hidden));
    }
}
