//! [`NickClient`] as a [`Channel`]: the Nostr message channel (`docs/jmp/jmp-draft-nostr-message-channel.md`).
//!
//! Private lines are signed with `hostid` `nostr-network` and travel in gift wraps to the recipient's
//! advertised relays; offers are kind 31402 events with a lifetime of [`OFFER_TTL`]; public messages are
//! kind 21402 events; `!hp2` goes out from throwaway nicks, one for each relay, over connections of their own. Private
//! lines go out on the side, since their recipients choose the relays; only a taker's `!fill` is waited for.

use std::time::{Duration, Instant};

use vortex_ng_channel::{Channel, ChannelError, Incoming, Next};
use vortex_ng_core::bitcoin::secp256k1::Secp256k1;
use vortex_ng_core::line::sign_line;
use vortex_ng_core::offer::{Offer, Pit};
use vortex_ng_core::protocol::NOSTR_HOSTID;

use crate::client::{self, NickClient, unix_now};
use crate::event::{offer_deletions, offer_event, public_event};
use crate::keys::nostr_public;
use crate::lines::{self, AskedBy};

/// Lifetime of a maker's offer event, seconds.
pub const OFFER_TTL: u64 = 1800;
/// How long a relay connection may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Where a nick reads its private messages: its Nostr key and its relays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NostrRoute {
    key: nostr::key::PublicKey,
    relays: Vec<String>,
}

impl NostrRoute {
    fn of(
        key: &vortex_ng_core::bitcoin::secp256k1::PublicKey,
        relays: Vec<String>,
    ) -> Option<NostrRoute> {
        Some(NostrRoute {
            key: nostr_public(key).ok()?,
            relays,
        })
    }
}

impl From<crate::ChannelError> for ChannelError {
    fn from(e: crate::ChannelError) -> Self {
        match e {
            crate::ChannelError::Line(e) => ChannelError::Line(e),
            other => ChannelError::Transport(other.to_string()),
        }
    }
}

impl NickClient {
    fn relay_refs(&self) -> Vec<&str> {
        self.relays().iter().map(String::as_str).collect()
    }
}

impl Channel for NickClient {
    type Route = NostrRoute;

    fn nick(&self) -> &str {
        self.keys().nick()
    }

    // A gift wrap is encrypted to its recipient, and its seal is signed by the sender's nick key.
    fn authenticates(&self, _route: &NostrRoute) -> bool {
        true
    }

    fn beyond_regtest(&self) -> bool {
        true
    }

    async fn listen(&self, offers: bool, public: bool) -> Result<(), ChannelError> {
        self.subscribe(unix_now(), offers, public).await?;
        Ok(())
    }

    async fn send_private(
        &self,
        route: &NostrRoute,
        to: &str,
        command: &str,
        body: &str,
    ) -> Result<(), ChannelError> {
        let line = sign_line(
            &Secp256k1::signing_only(),
            self.keys().secret(),
            to,
            command,
            body,
            NOSTR_HOSTID,
        )
        .map_err(ChannelError::Line)?;
        let (to, relays) = (&route.key, &route.relays);
        match AskedBy::of(command) {
            Some(asked_by) => {
                self.send_on_the_side(to, relays, &line, asked_by, lines::patience(command))?;
            }
            None => self.send_line(to, relays, &line).await?,
        }
        Ok(())
    }

    async fn ask_orderbook(&self) -> Result<(), ChannelError> {
        let event = public_event(
            self.keys(),
            self.network(),
            "!orderbook",
            &self.relay_refs(),
            unix_now(),
        )?;
        self.publish(&event).await?;
        Ok(())
    }

    async fn announce_offers(&self, pit: Pit, offers: &[Offer]) -> Result<(), ChannelError> {
        let now = unix_now();
        let event = offer_event(
            self.keys(),
            self.network(),
            pit,
            offers,
            &[],
            &self.relay_refs(),
            now,
            OFFER_TTL,
        )?;
        // Remembered first: a relay may keep it even if its answer is lost, and naming an id a relay never took
        // in a deletion does no harm.
        self.remember_offer(pit, event.id, now + OFFER_TTL);
        self.publish(&event).await?;
        Ok(())
    }

    async fn withdraw_offers(&self, pit: Pit) -> Result<(), ChannelError> {
        // The coordinate, and the events themselves: some relays act only on `e`.
        let live = self.live_offers(pit);
        let mut everywhere = true;
        for event in offer_deletions(self.keys(), self.network(), pit, &live, unix_now())? {
            everywhere &= self.publish_everywhere(&event).await?;
        }
        // Only what the deletions named (an offer announced meanwhile is still live), and only once every relay
        // took them: one that missed a deletion may still serve the offer, so the next withdrawal names it again
        // until it expires.
        if everywhere {
            self.forget_offers(pit, &live);
        }
        Ok(())
    }

    async fn publish_unlinked(&self, line: &str) -> Result<(), ChannelError> {
        // From fresh nicks on their own connections, closed afterwards (the draft's !hp2 rule). On the side: a relay
        // that stalls it must not hold up the driver's loop.
        self.unlinked()
            .spawn(self.publish_apart(line, CONNECT_TIMEOUT))
    }

    async fn receive(&mut self, wait: Duration) -> Next<NostrRoute> {
        let started = Instant::now();
        loop {
            let left = wait.saturating_sub(started.elapsed());
            let Some(incoming) = NickClient::next(self, left).await else {
                return if started.elapsed() >= wait {
                    Next::Timeout
                } else {
                    Next::Closed
                };
            };
            // A key that is not a Nostr key cannot be answered; the event checks make this unreachable.
            let message = match incoming {
                client::Incoming::Private(msg, relays) => {
                    NostrRoute::of(&msg.key, relays).map(|route| Incoming::Private { msg, route })
                }
                client::Incoming::Offers(author, offers) => {
                    NostrRoute::of(&author.key, author.relays).map(|route| Incoming::Offers {
                        nick: author.nick,
                        offers,
                        route,
                    })
                }
                client::Incoming::Public(author, commands) => {
                    NostrRoute::of(&author.key, author.relays).map(|route| Incoming::Public {
                        nick: author.nick,
                        commands,
                        route,
                    })
                }
            };
            if let Some(message) = message {
                return Next::Message(message);
            }
        }
    }

    async fn shutdown(&self) {
        NickClient::shutdown(self).await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::testing::mock_relay;

    use crate::client::{Incoming, NickClient, unix_now};
    use crate::keys::NickKeys;
    use crate::socks::Outbound;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_withdrawn_offer_is_gone_from_the_relay() {
        use nostr::prelude::{Filter, Kind};
        use vortex_ng_channel::Channel;
        use vortex_ng_core::offer::{Offer, Pit};

        // The deletion names the offer's `a` coordinate and the offer events, so a relay that acts only on `e`
        // (nostr-rs-relay 0.10) or misreads the coordinate (rust-nostr before 0.45.9) drops them too.
        let relay = mock_relay().await;
        let url = relay.url().await.to_string();
        let maker = NickClient::connect(
            NickKeys::generate(),
            "regtest",
            std::slice::from_ref(&url),
            None,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        let offer = Offer::parse("sw0absoffer", "0 50000 1000000 0 0").unwrap();
        // Two announcements, as a maker that republishes makes: both events are named.
        for _ in 0..2 {
            maker
                .announce_offers(Pit::Sw0, std::slice::from_ref(&offer))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let watcher = nostr_sdk::prelude::Client::builder().build();
        watcher.add_relay(url.as_str()).await.unwrap();
        watcher.connect().and_wait(Duration::from_secs(10)).await;
        let offers = Filter::new()
            .kind(Kind::Custom(crate::KIND_OFFER))
            .author(maker.keys().nostr().public_key());
        let served = |filter: Filter| {
            let watcher = &watcher;
            async move {
                watcher
                    .fetch_events(filter)
                    .timeout(Duration::from_secs(5))
                    .await
                    .unwrap()
                    .len()
            }
        };
        assert_eq!(
            served(offers.clone()).await,
            1,
            "the newer offer replaced the older"
        );
        maker.withdraw_offers(Pit::Sw0).await.unwrap();
        assert_eq!(
            served(offers).await,
            0,
            "the withdrawn offer is still served"
        );
        maker.shutdown().await;
        watcher.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn offers_stay_named_until_every_relay_took_their_deletion() {
        use std::future::Future;
        use std::net::SocketAddr;
        use std::pin::Pin;

        use nostr::prelude::{Event, Kind, MachineReadablePrefix};
        use nostr_sdk::prelude::{LocalRelayBuilder, WritePolicy, WritePolicyResult};
        use vortex_ng_channel::Channel;
        use vortex_ng_core::offer::{Offer, Pit};

        #[derive(Debug)]
        struct NoDeletions;
        impl WritePolicy for NoDeletions {
            fn admit_event<'a>(
                &'a self,
                event: &'a Event,
                _: &'a SocketAddr,
            ) -> Pin<Box<dyn Future<Output = WritePolicyResult> + Send + 'a>> {
                Box::pin(async move {
                    if event.kind == Kind::EventDeletion {
                        WritePolicyResult::reject(MachineReadablePrefix::Blocked, "no deletions")
                    } else {
                        WritePolicyResult::Accept
                    }
                })
            }
        }

        let taking = mock_relay().await;
        let refusing = LocalRelayBuilder::default()
            .write_policy(NoDeletions)
            .build();
        refusing.run().await.unwrap();
        let both = [
            taking.url().await.to_string(),
            refusing.url().await.to_string(),
        ];
        let offer = Offer::parse("sw0absoffer", "0 50000 1000000 0 0").unwrap();
        let maker = |relays: Vec<String>| async move {
            NickClient::connect(
                NickKeys::generate(),
                "regtest",
                &relays,
                None,
                Duration::from_secs(10),
            )
            .await
            .unwrap()
        };

        // One relay missed the deletion: the offer is named again next time.
        let partly = maker(both.to_vec()).await;
        partly
            .announce_offers(Pit::Sw0, std::slice::from_ref(&offer))
            .await
            .unwrap();
        let named = partly.live_offers(Pit::Sw0);
        assert_eq!(named.len(), 1);
        partly.withdraw_offers(Pit::Sw0).await.unwrap();
        assert_eq!(partly.live_offers(Pit::Sw0), named);
        partly.shutdown().await;

        // Every relay took it: forgotten.
        let fully = maker(vec![both[0].clone()]).await;
        fully
            .announce_offers(Pit::Sw0, std::slice::from_ref(&offer))
            .await
            .unwrap();
        fully.withdraw_offers(Pit::Sw0).await.unwrap();
        assert!(fully.live_offers(Pit::Sw0).is_empty());
        fully.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_nick_and_every_one_that_publishes_for_it_has_credentials_of_its_own() {
        use vortex_ng_channel::Channel;

        use crate::testing::AuthSocks;

        let relay = mock_relay().await;
        // A name only the proxy can resolve: nothing reaches this relay directly.
        let port = relay
            .url()
            .await
            .to_string()
            .rsplit(':')
            .next()
            .unwrap()
            .trim_end_matches('/')
            .to_string();
        let relays = vec![format!("ws://relay.test:{port}")];
        let proxy = AuthSocks::start().await.unwrap();
        let outbound = Outbound::IsolatingProxy(proxy.addr());
        assert!(!outbound.is_direct() && Outbound::default().is_direct());
        let wait = Duration::from_secs(10);

        let mut maker =
            NickClient::connect_via(NickKeys::generate(), "regtest", &relays, &outbound, wait)
                .await
                .unwrap();
        let addr = Some(proxy.addr());
        let taker = NickClient::connect(NickKeys::generate(), "regtest", &relays, addr, wait)
            .await
            .unwrap();
        maker.subscribe(unix_now() - 60, false, true).await.unwrap();
        let deadline = std::time::Instant::now() + wait;
        let mut heard = std::collections::HashSet::new();
        let mut published = 0;
        while heard.len() < 2 {
            taker.ask_orderbook().await.unwrap();
            // From a nick made for that.
            let line = format!("!hp2 {published:064x}");
            maker.publish_unlinked(&line).await.unwrap();
            published += 1;
            while let Some(Incoming::Public(_, commands)) =
                maker.next(Duration::from_millis(1100)).await
            {
                heard.extend(commands.iter().map(std::mem::discriminant));
            }
            assert!(
                std::time::Instant::now() < deadline,
                "nothing through the proxy"
            );
        }
        // Each nick has a set of its own; every connection was for the relay, by its name.
        assert_eq!(proxy.usernames().len(), 2 + published);
        assert!(
            proxy
                .seen()
                .iter()
                .all(|(_, to)| *to == format!("relay.test:{port}"))
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn private_lines_go_out_apart_from_what_a_nick_reads_and_a_rounds_from_the_others() {
        use vortex_ng_channel::Channel;

        use crate::testing::AuthSocks;

        let relay = mock_relay().await;
        let port = relay
            .url()
            .await
            .to_string()
            .rsplit(':')
            .next()
            .unwrap()
            .trim_end_matches('/')
            .to_string();
        let relays = vec![format!("ws://relay.test:{port}")];
        let proxy = AuthSocks::start().await.unwrap();
        let outbound = Outbound::IsolatingProxy(proxy.addr());
        let wait = Duration::from_secs(10);
        let mut maker =
            NickClient::connect_via(NickKeys::generate(), "regtest", &relays, &outbound, wait)
                .await
                .unwrap();
        let mut taker =
            NickClient::connect_via(NickKeys::generate(), "regtest", &relays, &outbound, wait)
                .await
                .unwrap();
        maker
            .subscribe(unix_now() - 60, false, false)
            .await
            .unwrap();
        taker
            .subscribe(unix_now() - 60, false, false)
            .await
            .unwrap();
        // Each nick's subscriptions, under credentials of its own.
        assert_eq!(proxy.usernames().len(), 2);

        let route = |to: &NickClient| super::NostrRoute {
            key: to.keys().nostr().public_key(),
            relays: relays.clone(),
        };
        let (to_maker, to_taker) = (route(&maker), route(&taker));
        let (maker_nick, taker_nick) = (maker.nick().to_string(), taker.nick().to_string());
        // What the taker sends is a round's: it goes out under one more set, whatever its command.
        for command in ["fill", "auth"] {
            taker
                .send_private(&to_maker, &maker_nick, command, "0")
                .await
                .unwrap();
            let Some(Incoming::Private(msg, _)) = maker.next(wait).await else {
                panic!("no !{command}")
            };
            assert_eq!((&msg.from, msg.command.as_str()), (&taker_nick, command));
            assert_eq!(proxy.usernames().len(), 3, "!{command}");
        }
        // The maker's answers go out under two: what anybody can ask for, and what a round's taker can.
        for (command, sets) in [("pubkey", 4), ("error", 4), ("ioauth", 5), ("sig", 5)] {
            maker
                .send_private(&to_taker, &taker_nick, command, "0")
                .await
                .unwrap();
            let Some(Incoming::Private(msg, _)) = taker.next(wait).await else {
                panic!("no !{command}")
            };
            assert_eq!((&msg.from, msg.command.as_str()), (&maker_nick, command));
            assert_eq!(proxy.usernames().len(), sets, "!{command}");
        }
        assert!(
            proxy
                .seen()
                .iter()
                .all(|(_, to)| *to == format!("relay.test:{port}"))
        );
        maker.shutdown().await;
        taker.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_commitment_is_passed_on_without_a_word_on_where_else_we_read() {
        use vortex_ng_channel::Channel;

        let relays = [mock_relay().await, mock_relay().await];
        let urls = [
            relays[0].url().await.to_string(),
            relays[1].url().await.to_string(),
        ];
        let wait = Duration::from_secs(20);
        let connect = |relays: Vec<String>| async move {
            NickClient::connect(NickKeys::generate(), "regtest", &relays, None, wait)
                .await
                .unwrap()
        };
        let maker = connect(urls.to_vec()).await;
        let mut listeners = [
            connect(vec![urls[0].clone()]).await,
            connect(vec![urls[1].clone()]).await,
        ];
        for listener in &listeners {
            let since = unix_now() - 60;
            listener.subscribe(since, false, true).await.unwrap();
        }
        // Only a subscription that stands gets it: another one, until both have heard the same.
        let both = async {
            let mut heard = [Vec::new(), Vec::new()];
            let mut commitment = 0;
            loop {
                commitment += 1;
                let line = format!("!hp2 {commitment:064x}");
                let _ = maker.publish_unlinked(&line).await;
                for (listener, heard) in listeners.iter_mut().zip(&mut heard) {
                    let next = listener.next(Duration::from_secs(1)).await;
                    if let Some(Incoming::Public(author, said)) = next {
                        heard.push((author, said));
                    }
                }
                let [first, second] = &heard;
                for (one, said) in first {
                    if let Some((two, _)) = second.iter().find(|(_, same)| same == said) {
                        return [one.clone(), two.clone()];
                    }
                }
            }
        };
        let authors = tokio::time::timeout(wait, both).await;
        let authors = authors.expect("not passed on to both");
        // Whoever reads both finds nothing that they have in common.
        assert_ne!(authors[0].nick, authors[1].nick);
        for (author, url) in authors.iter().zip(&urls) {
            assert_eq!(author.relays, [url.as_str()]);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_makers_answers_go_in_order_and_before_it_is_gone() {
        use vortex_ng_channel::Channel;

        let relay = mock_relay().await;
        let relays = vec![relay.url().await.to_string()];
        let wait = Duration::from_secs(10);
        let connect = || NickClient::connect(NickKeys::generate(), "regtest", &relays, None, wait);
        let (maker, mut taker) = (connect().await.unwrap(), connect().await.unwrap());
        taker
            .subscribe(unix_now() - 60, false, false)
            .await
            .unwrap();
        let route = super::NostrRoute {
            key: taker.keys().nostr().public_key(),
            relays: relays.clone(),
        };
        let to = taker.nick().to_string();
        // Once one has come the subscription stands, and what follows comes as it is sent.
        maker
            .send_private(&route, &to, "pubkey", "0")
            .await
            .unwrap();
        assert!(taker.next(wait).await.is_some());
        for n in 1..=5 {
            maker
                .send_private(&route, &to, "sig", &n.to_string())
                .await
                .unwrap();
        }
        maker.shutdown().await;
        drop(maker);
        for n in 1..=5 {
            let Some(Incoming::Private(msg, _)) = taker.next(wait).await else {
                panic!("line {n} never came")
            };
            assert_eq!((msg.command.as_str(), msg.body), ("sig", n.to_string()));
        }
    }
}
