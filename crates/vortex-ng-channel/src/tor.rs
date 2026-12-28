//! Per-nick Tor through arti (feature `tor`).
//!
//! One bootstrapped [`TorClient`] per process; each nick gets [`TorClient::isolated_client`], so its streams
//! never share a circuit with another nick's, as its own [`crate::socks::NickConnector`]. Host names go to
//! arti unresolved: DNS happens at the exit.

use std::io;
use std::path::Path;
use std::sync::Arc;

use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataStream, TorClient};
use tor_rtcompat::PreferredRuntime;

/// Bootstrap a Tor client keeping its state and cache in the given directories.
pub async fn bootstrap(
    state_dir: &Path,
    cache_dir: &Path,
) -> io::Result<Arc<TorClient<PreferredRuntime>>> {
    let config = TorClientConfigBuilder::from_directories(state_dir, cache_dir)
        .build()
        .map_err(|e| io::Error::other(format!("tor config: {e}")))?;
    TorClient::create_bootstrapped(config)
        .await
        .map_err(|e| io::Error::other(format!("tor bootstrap: {e}")))
}

/// A nick's isolated Tor client. A clone is the same nick's.
#[derive(Clone)]
pub struct TorConnector {
    client: Arc<TorClient<PreferredRuntime>>,
}

impl std::fmt::Debug for TorConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TorConnector")
    }
}

impl TorConnector {
    /// A connector whose streams are isolated from every other connector made from `base`.
    pub fn isolated(base: &TorClient<PreferredRuntime>) -> TorConnector {
        TorConnector {
            client: base.isolated_client(),
        }
    }

    pub(crate) async fn connect(&self, host: &str, port: u16) -> io::Result<DataStream> {
        self.client
            .connect((host, port))
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, format!("tor: {e}")))
    }
}
