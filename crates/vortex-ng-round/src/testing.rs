//! Bitcoin nodes for the tests: one that restarts, and some that are not there when it counts.

use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_core::bitcoin::Network;
use vortex_ng_core::bitcoin::blockdata::constants::genesis_block;
use vortex_ng_core::tx::random_u64;

use crate::mix::MixNode;
use crate::{Failure, log_in};

/// A node on regtest that answers what a waiting mix asks. After the first `gettxout` (one confirmation) it restarts:
/// `away` connections are dropped, and it then takes only the new cookie it wrote to its cookie file, and says the coin
/// is five deep, or `gone`. It closes each connection after one answer, and says so.
pub(crate) struct RestartingNode {
    url: String,
    cookie_file: PathBuf,
    /// Requests refused for the old cookie once the node was back.
    pub(crate) refused: Arc<AtomicUsize>,
    dir: PathBuf,
}

impl RestartingNode {
    pub(crate) fn start(away: usize, gone: bool) -> RestartingNode {
        RestartingNode::start_on(away, gone, "regtest")
    }

    /// One that says it is on `back_on` once it has restarted.
    pub(crate) fn start_on(away: usize, gone: bool, back_on: &'static str) -> RestartingNode {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-mix-node-{}-{:016x}",
            std::process::id(),
            random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let cookie_file = dir.join(".cookie");
        let new_cookie = || format!("__cookie__:{:016x}", random_u64());
        let mut cookie = new_cookie();
        std::fs::write(&cookie_file, &cookie).unwrap();
        let (listener, url) = listen();
        let refused = Arc::new(AtomicUsize::new(0));
        let (file, count) = (cookie_file.clone(), Arc::clone(&refused));
        std::thread::spawn(move || {
            let mut restarted = false;
            let mut to_drop = 0;
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                if to_drop > 0 {
                    to_drop -= 1;
                    continue;
                }
                let depth = match (restarted, gone) {
                    (false, _) => Some(1),
                    (true, false) => Some(5),
                    (true, true) => None,
                };
                let network = if restarted { back_on } else { "regtest" };
                let asked = answer(&stream, CLOSES, &cookie, |method| {
                    Some(match method {
                        "gettxout" => depth.map_or(Value::Null, coin),
                        "getblockhash" => json!(genesis_block(Network::Regtest).block_hash()),
                        _ => info(network),
                    })
                });
                match asked.as_deref() {
                    Some("gettxout") if !restarted => {
                        restarted = true;
                        cookie = new_cookie();
                        std::fs::write(&file, &cookie).unwrap();
                        to_drop = away;
                    }
                    Some(_) => {}
                    None => {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });
        RestartingNode {
            url,
            cookie_file,
            refused,
            dir,
        }
    }

    /// A login nobody has checked the network of; `None` when the node's cookie file cannot be read.
    pub(crate) fn unchecked_login(&self) -> Option<CoreRpc> {
        let auth = Auth::CookieFile(self.cookie_file.clone());
        CoreRpc::new(&self.url, &auth, Duration::from_secs(20)).ok()
    }

    pub(crate) fn mix_node(
        &self,
        limit: Duration,
    ) -> MixNode<impl Fn() -> Result<CoreRpc, Failure>> {
        let (url, cookie) = (self.url.clone(), self.cookie_file.clone());
        let connect = move || log_in(&url, &Auth::CookieFile(cookie.clone()), Network::Regtest);
        let Ok(chain) = connect() else {
            panic!("the first login")
        };
        MixNode {
            network: Network::Regtest,
            chain,
            connect,
            poll: Duration::from_millis(20),
            limit,
        }
    }
}

impl Drop for RestartingNode {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A user with a password made up for the test, and the two as a node takes them.
pub(crate) fn a_login() -> (Auth, String) {
    let password = format!("{:016x}", random_u64());
    let login = format!("user:{password}");
    (Auth::UserPass("user".into(), password), login)
}

/// A login to a node on regtest that answers one request, and nobody after that.
pub(crate) fn gone_after_login() -> CoreRpc {
    let (listener, url) = listen();
    let (auth, login) = a_login();
    std::thread::spawn(move || {
        let mut answered = false;
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            if !std::mem::replace(&mut answered, true) {
                answer(&stream, CLOSES, &login, |_| Some(info("regtest")));
            }
        }
    });
    CoreRpc::new(&url, &auth, Duration::from_secs(5)).unwrap()
}

/// The calls a [`silent`] node got.
#[derive(Default)]
pub(crate) struct Calls {
    /// For its network, which it answers.
    pub(crate) named: AtomicUsize,
    /// All others, which it takes without an answer.
    pub(crate) taken: AtomicUsize,
}

/// A login to a node on regtest that names its network, and leaves the connection open for the next call, as Bitcoin
/// Core does. Any other call it takes and hangs up on.
pub(crate) fn silent() -> (CoreRpc, Arc<Calls>) {
    let (listener, url) = listen();
    let (auth, login) = a_login();
    let calls = Arc::new(Calls::default());
    let count = Arc::clone(&calls);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let names = || {
                let asked = answer(&stream, "", &login, |method| {
                    let named = method == "getblockchaininfo";
                    let kind = if named { &count.named } else { &count.taken };
                    kind.fetch_add(1, Ordering::SeqCst);
                    named.then(|| info("regtest"))
                });
                asked.as_deref() == Some("getblockchaininfo")
            };
            while names() {}
        }
    });
    let chain = CoreRpc::new(&url, &auth, Duration::from_secs(20)).unwrap();
    (chain, calls)
}

fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

fn info(network: &str) -> Value {
    json!({"chain": network, "blocks": 200})
}

fn coin(depth: u32) -> Value {
    let script = format!("0014{}", "07".repeat(20));
    json!({"confirmations": depth, "value": 0.001, "coinbase": false, "scriptPubKey": {"hex": script}})
}

/// What a node says in its answer when it closes the connection after it.
const CLOSES: &str = "Connection: close\r\n";

/// Give the next request on `stream` the `result` for its method, or no answer at all, and `say` that in the answer's
/// head: which method that was, or `None` when it came with another login than `login` and was refused.
fn answer(
    mut stream: &TcpStream,
    say: &str,
    login: &str,
    result: impl FnOnce(&str) -> Option<Value>,
) -> Option<String> {
    use std::io::{BufRead, BufReader, Read, Write};
    use vortex_ng_core::bitcoin::base64::Engine;
    use vortex_ng_core::bitcoin::base64::engine::general_purpose::STANDARD;
    let login = format!("authorization: basic {}", STANDARD.encode(login));
    let (mut length, mut let_in) = (0, false);
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        // A client that went away without a request has asked for nothing.
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return Some(String::new());
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
            length = n.parse().unwrap();
        }
        let_in |= line.eq_ignore_ascii_case(&login);
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    if !let_in {
        let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
        return None;
    }
    let request: Value = serde_json::from_slice(&body).unwrap();
    let method = request["method"].as_str().unwrap();
    if let Some(result) = result(method) {
        let text = json!({"result": result, "error": null, "id": request["id"]}).to_string();
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 200 OK\r\n{say}Content-Length: {}\r\n\r\n{text}",
                text.len()
            )
            .as_bytes(),
        );
    }
    Some(method.to_string())
}
