//! Bitcoin nodes for the tests: one that restarts, and some that are not there when it counts.

use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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
/// is five deep, or `gone`.
pub(crate) struct RestartingNode {
    url: String,
    cookie_file: PathBuf,
    /// Requests refused for the old cookie once the node was back.
    pub(crate) refused: Arc<AtomicUsize>,
    /// How often it has said that the coin is five deep.
    pub(crate) shown: Arc<AtomicUsize>,
    /// How often it says once more that the coin has one confirmation, after it has restarted.
    pub(crate) shallow: Arc<AtomicUsize>,
    /// Makes it say that the coin is gone, for as long as this is set.
    pub(crate) spent: Arc<AtomicBool>,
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
        let cookie = new_cookie();
        std::fs::write(&cookie_file, &cookie).unwrap();
        let [refused, shown, shallow] = [(); 3].map(|()| Arc::new(AtomicUsize::new(0)));
        let spent = Arc::new(AtomicBool::new(gone));
        let (file, count) = (cookie_file.clone(), Arc::clone(&refused));
        let (deep, gone) = (Arc::clone(&shown), Arc::clone(&spent));
        let not_yet = Arc::clone(&shallow);
        // Its cookie, whether it has restarted, and how many connections it still drops.
        let state = Mutex::new((cookie, false, 0));
        let url = serve(move |stream| {
            if let (_, _, to_drop @ 1..) = &mut *state.lock().unwrap() {
                *to_drop -= 1;
                return;
            }
            loop {
                let (cookie, restarted, _) = state.lock().unwrap().clone();
                let asked = answer(&stream, &cookie, |method| {
                    let result = match (method, restarted) {
                        ("gettxout", false) => {
                            // It is down before the client has this answer, which says that it closes the connection:
                            // so do rbitcoin and Bitcoin Core up to 31 then. Later ones close it without a word.
                            let cookie = new_cookie();
                            std::fs::write(&file, &cookie).unwrap();
                            *state.lock().unwrap() = (cookie, true, away);
                            return Some((CLOSES, coin(1)));
                        }
                        ("gettxout", true) if gone.load(Ordering::SeqCst) => Value::Null,
                        ("gettxout", true) if not_yet.load(Ordering::SeqCst) > 0 => {
                            not_yet.fetch_sub(1, Ordering::SeqCst);
                            coin(1)
                        }
                        ("gettxout", true) => {
                            deep.fetch_add(1, Ordering::SeqCst);
                            coin(5)
                        }
                        ("getblockhash", _) => {
                            json!(genesis_block(Network::Regtest).block_hash())
                        }
                        (_, false) => info("regtest"),
                        (_, true) => info(back_on),
                    };
                    Some(("", result))
                });
                match asked.as_deref() {
                    Some("") => return,
                    Some(_) => {}
                    None => {
                        count.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                }
            }
        });
        RestartingNode {
            url,
            cookie_file,
            refused,
            shown,
            shallow,
            spent,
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
    let (auth, login) = a_login();
    let answered = AtomicBool::new(false);
    let url = serve(move |stream| {
        if !answered.swap(true, Ordering::SeqCst) {
            answer(&stream, &login, |_| Some((CLOSES, info("regtest"))));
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
/// Core does, unless its `first` answer [`CLOSES`] it. Any other call it takes and hangs up on.
pub(crate) fn silent(first: &'static str) -> (CoreRpc, Arc<Calls>) {
    let (auth, login) = a_login();
    let calls = Arc::new(Calls::default());
    let count = Arc::clone(&calls);
    let url = serve(move |stream| {
        let names = || {
            let asked = answer(&stream, &login, |method| {
                let named = method == "getblockchaininfo";
                let kind = if named { &count.named } else { &count.taken };
                let says = match kind.fetch_add(1, Ordering::SeqCst) {
                    0 => first,
                    _ => "",
                };
                named.then(|| (says, info("regtest")))
            });
            asked.as_deref() == Some("getblockchaininfo")
        };
        while names() {}
    });
    let chain = CoreRpc::new(&url, &auth, Duration::from_secs(20)).unwrap();
    (chain, calls)
}

/// The URL of a node that hands each connection made to it to `with`, on a thread of its own.
fn serve(with: impl Fn(TcpStream) + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let with = Arc::new(with);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let with = Arc::clone(&with);
            std::thread::spawn(move || with(stream));
        }
    });
    url
}

fn info(network: &str) -> Value {
    json!({"chain": network, "blocks": 200})
}

fn coin(depth: u32) -> Value {
    let script = format!("0014{}", "07".repeat(20));
    json!({"confirmations": depth, "value": 0.001, "coinbase": false, "scriptPubKey": {"hex": script}})
}

/// What a node says in its answer when it closes the connection after it.
pub(crate) const CLOSES: &str = "Connection: close\r\n";

/// Give the next request on `stream` the `result` for its method, with what the answer's head says besides, or no answer
/// at all. Which method that was (an empty one when the client is gone), or `None` when it came with another login than
/// `login` and was refused.
fn answer(
    mut stream: &TcpStream,
    login: &str,
    result: impl FnOnce(&str) -> Option<(&'static str, Value)>,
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
    if let Some((says, result)) = result(method) {
        let text = json!({"result": result, "error": null, "id": request["id"]}).to_string();
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 200 OK\r\n{says}Content-Length: {}\r\n\r\n{text}",
                text.len()
            )
            .as_bytes(),
        );
    }
    Some(method.to_string())
}
