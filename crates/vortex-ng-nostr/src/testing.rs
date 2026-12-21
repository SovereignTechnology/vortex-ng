//! Test helpers for other crates' tests: [`vortex_ng_channel::testing`]'s, and a relay in memory.

pub use vortex_ng_channel::testing::*;

use nostr_sdk::prelude::MockRelay;

/// How many ports [`mock_relay`] tries.
const PORTS_TRIED: usize = 8;

/// A relay in memory ([`MockRelay::run`]), on another port when the one it picked was taken first.
///
/// `MockRelay::run` picks a free port by binding it and letting it go, then binds it again: a test running at
/// the same time can take it in between, and the relay then fails with `AddrInUse`. Any other failure panics.
pub async fn mock_relay() -> MockRelay {
    for _ in 1..PORTS_TRIED {
        match MockRelay::run().await {
            Ok(relay) => return relay,
            Err(e) if taken(&e) => continue,
            Err(e) => panic!("a relay in memory: {e}"),
        }
    }
    MockRelay::run()
        .await
        .unwrap_or_else(|e| panic!("a relay in memory: {e}"))
}

/// Whether `e` is a bind refused because the port is in use.
fn taken(e: &nostr_sdk::prelude::Error) -> bool {
    std::error::Error::source(e)
        .and_then(|source| source.downcast_ref::<std::io::Error>())
        .is_some_and(|io| io.kind() == std::io::ErrorKind::AddrInUse)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn only_a_port_in_use_is_tried_again() {
        assert!(taken(&Error::from(ErrorKind::AddrInUse).into()));
        for other in [ErrorKind::PermissionDenied, ErrorKind::AddrNotAvailable] {
            assert!(!taken(&Error::from(other).into()));
        }
        assert!(!taken(&nostr_sdk::prelude::ErrorKind::Timeout.into()));
    }

    #[tokio::test]
    async fn a_relay_in_memory_answers() {
        let relay = mock_relay().await;
        assert!(relay.url().await.as_str().starts_with("ws://127.0.0.1:"));
    }
}
