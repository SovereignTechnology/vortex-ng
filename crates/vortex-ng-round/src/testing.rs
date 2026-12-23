//! A Bitcoin node for the tests, which restarts.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_core::bitcoin::Network;
use vortex_ng_core::bitcoin::blockdata::constants::genesis_block;

use crate::mix::MixNode;
use crate::{Failure, log_in};

/// A node on regtest that answers what a waiting mix asks, one request per connection. After the first
/// `gettxout` (one confirmation) it restarts: `away` connections are dropped, and it then takes only the
/// new cookie it wrote to its cookie file, and says the coin is five deep, or `gone`.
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
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let cookie_file = dir.join(".cookie");
        std::fs::write(&cookie_file, "__cookie__:first").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let refused = Arc::new(AtomicUsize::new(0));
        let (file, count) = (cookie_file.clone(), Arc::clone(&refused));
        std::thread::spawn(move || {
            let mut cookie = "__cookie__:first";
            let mut to_drop = 0;
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                if to_drop > 0 {
                    to_drop -= 1;
                    continue;
                }
                let restarted = cookie != "__cookie__:first";
                let depth = match (restarted, gone) {
                    (false, _) => Some(1),
                    (true, false) => Some(5),
                    (true, true) => None,
                };
                let network = if restarted { back_on } else { "regtest" };
                match answer(stream, cookie, depth, network) {
                    Some(true) if !restarted => {
                        cookie = "__cookie__:second";
                        std::fs::write(&file, cookie).unwrap();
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

/// A login to a node on regtest that answers one request, and nobody after that.
pub(crate) fn gone_after_login() -> CoreRpc {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut answered = false;
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            if !std::mem::replace(&mut answered, true) {
                answer(stream, "user:password", None, "regtest");
            }
        }
    });
    let auth = Auth::UserPass("user".into(), "password".into());
    CoreRpc::new(&url, &auth, Duration::from_secs(5)).unwrap()
}

/// Answer one request, a coin being `depth` deep, or gone: whether it asked for a coin, or `None` when its
/// login was refused.
fn answer(
    stream: std::net::TcpStream,
    cookie: &str,
    depth: Option<u32>,
    network: &str,
) -> Option<bool> {
    use std::io::{BufRead, BufReader, Read, Write};
    use vortex_ng_core::bitcoin::base64::Engine;
    use vortex_ng_core::bitcoin::base64::engine::general_purpose::STANDARD;
    let login = format!("authorization: basic {}", STANDARD.encode(cookie));
    let (mut length, mut let_in) = (0, false);
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    loop {
        let mut line = String::new();
        // A client that went away without a request has asked for nothing.
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return Some(false);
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
    let mut stream = stream;
    if !let_in {
        let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
        return None;
    }
    let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let coin = request["method"] == "gettxout";
    let result = if coin {
        depth.map_or(serde_json::Value::Null, |depth| {
            serde_json::json!({"confirmations": depth, "value": 0.001, "coinbase": false,
                "scriptPubKey": {"hex": "0014751e76e8199196d454941c45d1b3a323f1433bd6"}})
        })
    } else if request["method"] == "getblockhash" {
        serde_json::json!(genesis_block(Network::Regtest).block_hash())
    } else {
        serde_json::json!({"chain": network, "blocks": 200})
    };
    let text =
        serde_json::json!({"result": result, "error": null, "id": request["id"]}).to_string();
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        )
        .as_bytes(),
    );
    Some(coin)
}
