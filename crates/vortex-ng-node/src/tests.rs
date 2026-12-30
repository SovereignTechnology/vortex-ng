//! A whole CoinJoin over a real relay: two makers and a taker, each with its own nick and wallet, talking
//! only through gift-wrapped Nostr events on nostr-sdk's in-process relay. The makers hold fidelity bonds
//! and charge a fee, so under joinmarket-ng's default policy (bondless makers only at zero fee) the round
//! happens only if their `!tbond` proofs cross the relay and verify against the chain. A subscriber to
//! everything the relay carries checks what the nick keys published.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use futures::StreamExt;
use nostr_sdk::prelude::{
    Client, ClientNotification, Event, EventBuilder, EventId, Filter, FinalizeEvent, Keys, Kind,
};
use vortex_ng_chain::Utxo;
use vortex_ng_core::bitcoin::block::{Header, Version as BlockVersion};
use vortex_ng_core::bitcoin::blockdata::constants::genesis_block;
use vortex_ng_core::bitcoin::hashes::Hash;
use vortex_ng_core::bitcoin::secp256k1::Secp256k1;
use vortex_ng_core::bitcoin::transaction::Version;
use vortex_ng_core::bitcoin::{
    Amount, Block, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode,
    TxOut, Txid, Witness, absolute,
};
use vortex_ng_core::bond::BondProof;
use vortex_ng_core::line::sign_line;
use vortex_ng_core::offer::Pit;
use vortex_ng_core::protocol::NOSTR_HOSTID;
use vortex_ng_maker::MakerConfig;
use vortex_ng_nostr::client::NickClient;
use vortex_ng_nostr::event::public_event;
use vortex_ng_nostr::keys::NickKeys;
use vortex_ng_nostr::private::wrap_line;
use vortex_ng_nostr::testing::mock_relay;
use vortex_ng_nostr::{KIND_OFFER, KIND_PUBLIC};
use vortex_ng_taker::{MAX_PUBKEY_CANDIDATES, podle_for};
use vortex_ng_wallet::{PitWallet, Seed};

use super::*;

const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const AMOUNT: u64 = 300_000;

#[derive(Clone, Default)]
struct SharedChain(Arc<HashMap<OutPoint, Utxo>>);

impl ChainLookup for SharedChain {
    fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
        Ok(self.0.get(outpoint).cloned())
    }
    fn tip_height(&self) -> Result<u32, String> {
        Ok(300)
    }
    fn block_time(&self, height: u32) -> Result<u32, String> {
        Ok(1_700_000_000 + height * 600)
    }
}

/// A wallet with `value` confirmed in mixdepth 0 and, with `bond`, a fidelity bond of that many sats
/// locked until timenumber 120 (2030-01), all registered in `utxos` with 10 confirmations.
fn funded(
    pit: Pit,
    who: &str,
    value: u64,
    bond: Option<u64>,
    nth: u8,
    utxos: &mut HashMap<OutPoint, Utxo>,
) -> PitWallet {
    funded_with(pit, who, &[value], bond, nth, utxos)
}

/// [`funded`], with a UTXO of each of `values`. A maker does not show a UTXO of an open round to another
/// taker, and nothing spends or confirms here, so it needs one for every taker it is to serve.
fn funded_with(
    pit: Pit,
    who: &str,
    values: &[u64],
    bond: Option<u64>,
    nth: u8,
    utxos: &mut HashMap<OutPoint, Utxo>,
) -> PitWallet {
    let mut wallet = PitWallet::new(
        &Seed::from_mnemonic(WORDS, who, Network::Regtest).unwrap(),
        pit,
    )
    .unwrap();
    let address = wallet.next_receive_address(0).unwrap();
    let funding = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([nth; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: values
            .iter()
            .map(|value| (*value, address.script_pubkey()))
            .chain(bond.map(|b| (b, wallet.bond_address(120).unwrap().script_pubkey())))
            .map(|(v, spk)| TxOut {
                value: Amount::from_sat(v),
                script_pubkey: spk,
            })
            .collect(),
    };
    let genesis = genesis_block(Network::Regtest);
    let block = Block {
        header: Header {
            version: BlockVersion::TWO,
            prev_blockhash: genesis.block_hash(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: genesis.header.time + 600,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: u32::from(nth),
        },
        txdata: vec![funding.clone()],
    };
    wallet.apply_block(&block, 1).unwrap();
    for (vout, out) in funding.output.iter().enumerate() {
        utxos.insert(
            OutPoint {
                txid: funding.compute_txid(),
                vout: vout as u32,
            },
            Utxo {
                value: out.value,
                script_pubkey: out.script_pubkey.clone(),
                confirmations: 10,
                coinbase: false,
            },
        );
    }
    if bond.is_some() {
        assert_eq!(wallet.bonds().len(), 1);
    }
    wallet
}

#[tokio::test(flavor = "multi_thread")]
async fn a_whole_coinjoin_over_a_nostr_relay() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let pit = Pit::Tr0;
    let mut utxos = HashMap::new();
    let maker_wallets: Vec<PitWallet> = (0..2)
        .map(|i| {
            let bond = Some(1_000_000 + u64::from(i));
            funded(pit, &format!("maker{i}"), 500_000, bond, 10 + i, &mut utxos)
        })
        .collect();
    let mut taker_wallet = funded(pit, "taker", 600_000, None, 20, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let until = Instant::now() + Duration::from_secs(60);
    // Everything the relay carries from here on, as one subscriber to all of it sees it (ephemeral kinds
    // included, which the relay forwards but never stores).
    let carried = watch_relay(&url).await;
    let mut nicks = HashSet::new();
    let mut makers = HashSet::new();

    // Two makers, each its own task, nick and connection.
    let mut handles = Vec::new();
    for (i, wallet) in maker_wallets.into_iter().enumerate() {
        let (chain, url) = (chain.clone(), url.clone());
        let keys = NickKeys::generate();
        nicks.insert(keys.nostr().public_key());
        makers.insert(keys.nostr().public_key());
        handles.push(tokio::spawn(async move {
            let offer =
                Offer::parse("tr0absoffer", &format!("{i} 10000 10000000 100 500")).unwrap();
            let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
            let mut client = NickClient::connect(keys, "regtest", &[url], None, CONNECT_TIMEOUT)
                .await
                .unwrap();
            run_maker(&mut maker, &mut client, &chain, "regtest", until).await
        }));
    }

    // The taker gathers the two offers, then runs the round.
    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        network: Network::Regtest,
        amount: AMOUNT,
        makers: 2,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 2_500,
        max_maker_utxos: 20,
        bondless_makers_allowance: vortex_ng_taker::DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: Default::default(),
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap();
    let mut client = NickClient::connect(
        NickKeys::generate(),
        "regtest",
        std::slice::from_ref(&url),
        None,
        CONNECT_TIMEOUT,
    )
    .await
    .unwrap();
    // An outsider writes to the taker during the round; it must be ignored, not abort the round.
    let taker_key = client.keys().nostr().public_key();
    let taker_nick = client.keys().nick().to_string();
    let eve_url = url.clone();
    let eve_keys = NickKeys::generate();
    nicks.extend([taker_key, eve_keys.nostr().public_key()]);
    let eve = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(3_300)).await;
        let eve = NickClient::connect(
            eve_keys,
            "regtest",
            std::slice::from_ref(&eve_url),
            None,
            CONNECT_TIMEOUT,
        )
        .await
        .unwrap();
        let line = sign_line(
            &Secp256k1::signing_only(),
            eve.keys().secret(),
            &taker_nick,
            "error",
            "abort please",
            NOSTR_HOSTID,
        )
        .unwrap();
        eve.send_line(&taker_key, &[eve_url], &line).await.unwrap();
    });
    let tx = run_taker(
        &mut taker,
        &taker_wallet,
        &mut client,
        &chain,
        &cfg,
        Duration::from_secs(3),
        until,
    )
    .await
    .unwrap();

    assert_eq!(tx.input.len(), 3);
    assert!(tx.input.iter().all(|i| !i.witness.is_empty()));
    assert_eq!(
        tx.output
            .iter()
            .filter(|o| o.value.to_sat() == AMOUNT)
            .count(),
        3
    );
    assert_eq!(
        tx.output
            .iter()
            .filter(|o| o.value.to_sat() == 200_400)
            .count(),
        2
    );
    assert!(tx.output.iter().all(|o| o.script_pubkey.is_p2tr()));
    eve.await.unwrap();
    for handle in handles {
        handle.abort();
        let _ = handle.await;
    }

    // A nick key publishes offers, public messages and offer deletions, nothing else (no profile, contact
    // list or relay list to link it by). Private messages leave only as gift wraps, each under a key of
    // its own: never a nick's, never another wrap's. No seal or rumor reaches the relay bare.
    let carried = everything_until_now(&url, &carried).await;
    let nick_kinds = [
        Kind::Custom(KIND_OFFER),
        Kind::Custom(KIND_PUBLIC),
        Kind::EventDeletion,
    ];
    for event in carried.values() {
        if nicks.contains(&event.pubkey) {
            assert!(
                nick_kinds.contains(&event.kind),
                "a nick key published kind {}",
                event.kind
            );
        } else {
            // The other authors: the wraps' one-time keys, and the throwaway nick a `!hp2` goes out under.
            assert!(
                [Kind::GiftWrap, Kind::Custom(KIND_PUBLIC)].contains(&event.kind),
                "kind {} on the relay",
                event.kind
            );
        }
    }
    let wraps: Vec<_> = carried
        .values()
        .filter(|e| e.kind == Kind::GiftWrap)
        .collect();
    let wrap_keys: HashSet<_> = wraps.iter().map(|e| e.pubkey).collect();
    assert!(wraps.len() >= 10, "{} gift wraps", wraps.len());
    assert_eq!(wrap_keys.len(), wraps.len());
    // The round's public side crossed the same relay: each maker's offer and the taker's `!orderbook`.
    for maker in &makers {
        assert!(
            carried
                .values()
                .any(|e| e.kind == Kind::Custom(KIND_OFFER) && e.pubkey == *maker),
            "no offer from maker {maker}"
        );
    }
    assert!(
        carried
            .values()
            .any(|e| e.kind == Kind::Custom(KIND_PUBLIC) && e.pubkey == taker_key)
    );
}

/// What the watcher of [`watch_relay`] holds once it has seen everything `url` took until now. A marker
/// event is published last and waited for: the relay forwards events in the order it takes them, so once the
/// watcher holds the marker it holds every event taken before it. The marker itself is left out.
async fn everything_until_now(
    url: &str,
    carried: &Arc<std::sync::Mutex<HashMap<EventId, Event>>>,
) -> HashMap<EventId, Event> {
    let marker = EventBuilder::new(Kind::TextNote, "end of round")
        .finalize(&Keys::generate())
        .unwrap();
    let publisher = Client::builder().build();
    publisher.add_relay(url).await.unwrap();
    publisher.connect().and_wait(CONNECT_TIMEOUT).await;
    publisher.send_event(&marker).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut seen = carried.lock().unwrap().clone();
        if seen.remove(&marker.id).is_some() {
            publisher.shutdown().await;
            return seen;
        }
        assert!(
            Instant::now() < deadline,
            "the watcher never saw the marker"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Every event `url` carries from now on, by id, as a subscriber to all of it sees it.
async fn watch_relay(url: &str) -> Arc<std::sync::Mutex<HashMap<EventId, Event>>> {
    let watcher = Client::builder().build();
    watcher.add_relay(url).await.unwrap();
    watcher.connect().and_wait(CONNECT_TIMEOUT).await;
    let mut notifications = watcher.notifications();
    watcher.subscribe(vec![Filter::new()]).await.unwrap();
    let carried = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let sink = carried.clone();
    tokio::spawn(async move {
        // Owning the client keeps its connection open for the rest of the test.
        let _watcher = watcher;
        while let Some(notification) = notifications.next().await {
            if let ClientNotification::Event { event, .. } = notification {
                sink.lock().unwrap().insert(event.id, *event);
            }
        }
    });
    carried
}

/// Counts the chain lookups a bond check makes.
#[derive(Default)]
struct CountingChain {
    tips: std::sync::atomic::AtomicUsize,
    utxos: std::sync::atomic::AtomicUsize,
}

impl ChainLookup for CountingChain {
    fn utxo(&self, _: &OutPoint) -> Result<Option<Utxo>, String> {
        self.utxos.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(None)
    }
    fn tip_height(&self) -> Result<u32, String> {
        self.tips.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(300)
    }
    fn block_time(&self, _: u32) -> Result<u32, String> {
        Ok(1_700_000_000)
    }
}

fn pit_config() -> TakerConfig {
    TakerConfig {
        pit: Pit::Tr0,
        network: Network::Regtest,
        amount: AMOUNT,
        makers: 2,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 2_500,
        max_maker_utxos: 20,
        bondless_makers_allowance: vortex_ng_taker::DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: Default::default(),
    }
}

#[test]
fn an_offer_is_sized_to_the_wallet() {
    use vortex_ng_core::offer::{CjFee, RelativeFee};

    let policy = OfferPolicy {
        fee: OfferFee::Relative("0.001".into()),
        txfee: 100,
        min_size: 100_000,
        max_size: None,
    };
    // What a round takes beyond its amount: our mining-fee share and the change we must keep.
    let reserve = 100 + MAKER_CHANGE_THRESHOLD_SAT;
    let offer = policy.offer(Pit::Sw0, 1_000_000).unwrap();
    assert_eq!(offer.offer_type.command(), "sw0reloffer");
    assert_eq!(
        (offer.oid, offer.minsize, offer.maxsize, offer.txfee),
        (0, 100_000, 1_000_000 - reserve, 100)
    );
    assert_eq!(
        offer.cjfee,
        CjFee::Relative(RelativeFee::parse("0.001").unwrap())
    );

    // Just enough for the smallest round, and one satoshi short of it.
    let offer = policy.offer(Pit::Sw0, 100_000 + reserve).unwrap();
    assert_eq!((offer.minsize, offer.maxsize), (100_000, 100_000));
    assert_eq!(policy.offer(Pit::Sw0, 100_000 + reserve - 1), None);
    assert_eq!(policy.offer(Pit::Sw0, 0), None);

    // A cap holds the offer down but never above what the wallet has.
    let capped = OfferPolicy {
        max_size: Some(250_000),
        ..policy.clone()
    };
    assert_eq!(capped.offer(Pit::Sw0, 1_000_000).unwrap().maxsize, 250_000);
    assert_eq!(
        capped.offer(Pit::Sw0, 200_000 + reserve).unwrap().maxsize,
        200_000
    );
    let below_min = OfferPolicy {
        max_size: Some(50_000),
        ..policy.clone()
    };
    assert_eq!(below_min.offer(Pit::Sw0, 1_000_000), None);

    // An absolute fee, in another pit.
    let absolute = OfferPolicy {
        fee: OfferFee::Absolute(500),
        txfee: 0,
        ..policy.clone()
    };
    let offer = absolute.offer(Pit::Tr0, 1_000_000).unwrap();
    assert_eq!(offer.offer_type.command(), "tr0absoffer");
    assert_eq!(offer.cjfee, CjFee::Absolute(500));
    assert_eq!(offer.maxsize, 1_000_000 - MAKER_CHANGE_THRESHOLD_SAT);

    // A fee that is not a fee, and a mining-fee share no wallet could cover, give no offer.
    for fee in ["-0.001", "free", ""] {
        let nonsense = OfferPolicy {
            fee: OfferFee::Relative(fee.into()),
            ..policy.clone()
        };
        assert_eq!(nonsense.offer(Pit::Sw0, 1_000_000), None, "{fee}");
    }
    let greedy = OfferPolicy {
        txfee: u64::MAX,
        ..policy
    };
    assert_eq!(greedy.offer(Pit::Sw0, u64::MAX), None);
}

#[test]
fn bond_lookups_are_bounded_and_only_for_candidates() {
    use std::sync::atomic::Ordering::SeqCst;
    use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
    use vortex_ng_core::bond::BondTemplate;
    let secp = Secp256k1::new();
    // More nicks than the cap, each with a proof signed by a key of its own (valid signatures) for an outpoint
    // that does not exist: the signature alone must not buy a lookup for all of them.
    let mut proofs = HashMap::new();
    for i in 0..(MAX_BOND_LOOKUPS as u32 + 100) {
        let nick = format!("J5fake{i}");
        let key = SecretKey::from_slice(&[(i % 250 + 1) as u8; 32]).unwrap();
        let outpoint = OutPoint {
            txid: Txid::from_byte_array([(i % 250) as u8; 32]),
            vout: i,
        };
        let proof = BondTemplate::new(&secp, &key, outpoint, 1_893_456_000, 300)
            .proof(&secp, "J5taker", &nick)
            .to_base64()
            .unwrap();
        proofs.insert(nick.clone(), proof);
    }
    let cfg = pit_config();
    // Every nick a candidate: the cap holds.
    let all: HashSet<String> = proofs.keys().cloned().collect();
    let chain = CountingChain::default();
    let bonds = check_bonds(
        &proofs,
        &all,
        |_| "J5taker".into(),
        &chain,
        1_800_000_000,
        &cfg,
    );
    assert!(bonds.verified.is_empty(), "no such UTXOs");
    assert_eq!(
        bonds.refused.len(),
        MAX_BOND_LOOKUPS,
        "and the node said so"
    );
    assert_eq!(chain.tips.load(SeqCst), 1, "the tip is read once");
    assert_eq!(chain.utxos.load(SeqCst), MAX_BOND_LOOKUPS);
    // A hundred candidates: a lookup for each of them and for nobody else.
    let some: HashSet<String> = all.iter().take(100).cloned().collect();
    let chain = CountingChain::default();
    check_bonds(
        &proofs,
        &some,
        |_| "J5taker".into(),
        &chain,
        1_800_000_000,
        &cfg,
    );
    assert_eq!(chain.utxos.load(SeqCst), 100);
    // No candidates: no lookups at all.
    let chain = CountingChain::default();
    check_bonds(
        &proofs,
        &HashSet::new(),
        |_| "J5taker".into(),
        &chain,
        1_800_000_000,
        &cfg,
    );
    assert_eq!(chain.utxos.load(SeqCst), 0);
}

/// A node with no coins, away (`None`) for its tip or for a coin.
struct NoUtxos {
    tip: Option<u32>,
    utxo: Option<()>,
}

impl ChainLookup for NoUtxos {
    fn utxo(&self, _: &OutPoint) -> Result<Option<Utxo>, String> {
        self.utxo.map(|()| None).ok_or("the node is away".into())
    }
    fn tip_height(&self) -> Result<u32, String> {
        self.tip.ok_or("the node is away".into())
    }
    fn block_time(&self, _: u32) -> Result<u32, String> {
        Err("the node is away".into())
    }
}

#[test]
fn a_maker_is_remembered_by_a_bond_nobody_could_check_but_not_by_a_false_one() {
    use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
    use vortex_ng_core::bond::BondTemplate;
    let secp = Secp256k1::new();
    let key = SecretKey::from_slice(&[7; 32]).unwrap();
    let outpoint = OutPoint {
        txid: Txid::from_byte_array([7; 32]),
        vout: 1,
    };
    let proof = BondTemplate::new(&secp, &key, outpoint, 1_893_456_000, 300)
        .proof(&secp, "J5taker", "J5maker")
        .to_base64()
        .unwrap();
    let proofs = HashMap::from([("J5maker".to_string(), proof)]);
    let candidates: HashSet<String> = proofs.keys().cloned().collect();
    let check = |chain: &NoUtxos| {
        let us = |_: &str| "J5taker".to_string();
        check_bonds(
            &proofs,
            &candidates,
            us,
            chain,
            1_800_000_000,
            &pit_config(),
        )
    };
    let shown = proofs.get("J5maker");
    // The node is away, for its tip or for the coin: the bond the maker claims.
    for away in [
        NoUtxos {
            tip: None,
            utxo: None,
        },
        NoUtxos {
            tip: Some(300),
            utxo: None,
        },
    ] {
        let checked = check(&away);
        assert_eq!(
            checked.to_remember("J5maker", shown, "J5taker"),
            Some(outpoint)
        );
        // No proof, or one made out to another taker, names no bond.
        assert_eq!(checked.to_remember("J5maker", None, "J5taker"), None);
        assert_eq!(checked.to_remember("J5maker", shown, "J5other"), None);
    }
    // The node has no such coin: the maker may have named somebody else's.
    let checked = check(&NoUtxos {
        tip: Some(300),
        utxo: Some(()),
    });
    assert_eq!(checked.to_remember("J5maker", shown, "J5taker"), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn blocking_work_leaves_the_other_tasks_running() {
    // A multi-threaded runtime keeps serving a task while another thread's work blocks.
    let ticker = tokio::spawn(async {
        let mut ticks = 0;
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            ticks += 1;
        }
        ticks
    });
    blocking(|| std::thread::sleep(Duration::from_millis(200)));
    assert_eq!(ticker.await.unwrap(), 5);
}

#[tokio::test(flavor = "current_thread")]
async fn blocking_work_just_runs_on_a_current_thread_runtime() {
    assert_eq!(blocking(|| 7), 7);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_maker_on_two_channels_is_reached_through_one() {
    use vortex_ng_channel::set::ChannelSet;
    use vortex_ng_channel::testing::{MockRoute, Sent, mock_channel};
    use vortex_ng_core::nick::NickIdentity;

    let (a, on_a) = mock_channel("J5takerOnA", true);
    let (b, on_b) = mock_channel("J5takerOnB", false);
    let mut set = ChannelSet::new(vec![Box::new(a), Box::new(b)]).unwrap();
    let maker = NickIdentity::generate();
    // Its private answer on channel B comes first. Its copy on channel A, and its public offers there, come
    // later and change nothing.
    on_b.deliver_private(
        &maker,
        "J5takerOnB",
        "sw0absoffer",
        "0 10000 100000000 0 500",
        "b",
    );
    let later = on_a.clone();
    let late_maker = maker.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        later.deliver_private(
            &late_maker,
            "J5takerOnA",
            "sw0absoffer",
            "0 10000 100000000 0 500",
            "a",
        );
        later.deliver(Incoming::Offers {
            nick: late_maker.nick().to_string(),
            offers: Vec::new(),
            route: MockRoute("a".into()),
        });
    });
    let book = fetch_orderbook(&mut set, "regtest", Duration::from_millis(400))
        .await
        .unwrap();
    assert_eq!(book.offers.len(), 1, "{:?}", book.offers);
    let route = book.route(maker.nick()).unwrap();
    assert_eq!(set.channel_of(route), 1);
    // A bond proof from it is checked against the nick it knows us by there.
    assert_eq!(set.nick_on(route), "J5takerOnB");
    for channel in [&on_a, &on_b] {
        assert!(channel.sent().contains(&Sent::AskOrderbook));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_whole_coinjoin_through_an_onion_directory() {
    whole_coinjoin_through_a_directory(false).await;
}

/// The same round through a directory that delivers every private line twice, to everyone, and replays
/// each recipient's previous line before the next (ADR 0007, rule 3): the round still completes.
#[tokio::test(flavor = "multi_thread")]
async fn a_whole_coinjoin_through_a_mischievous_directory() {
    whole_coinjoin_through_a_directory(true).await;
}

async fn whole_coinjoin_through_a_directory(mischief: bool) {
    use vortex_ng_channel::socks::Outbound;
    use vortex_ng_core::nick::NickIdentity;
    use vortex_ng_core::protocol::ONION_HOSTID;
    use vortex_ng_onion::testing::TestDirectory;
    use vortex_ng_onion::{OnionChannel, OnionConfig};

    let directory = TestDirectory::start("regtest", None).await;
    directory.set_mischief(mischief);
    let config = OnionConfig {
        directories: vec![directory.directory()],
        network: "regtest".into(),
        timeout: Duration::from_secs(5),
        peers: vortex_ng_onion::PeerPolicy::Relay,
        serve: vortex_ng_onion::Serve::None,
        tunnel: None,
    };
    let pit = Pit::Sw0;
    let mut utxos = HashMap::new();
    let maker_wallets: Vec<PitWallet> = (0..2)
        .map(|i| {
            let bond = Some(1_000_000 + u64::from(i));
            funded(
                pit,
                &format!("onion-maker{i}"),
                500_000,
                bond,
                30 + i,
                &mut utxos,
            )
        })
        .collect();
    let mut taker_wallet = funded(pit, "onion-taker", 600_000, None, 40, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let until = Instant::now() + Duration::from_secs(60);

    let mut handles = Vec::new();
    for (i, wallet) in maker_wallets.into_iter().enumerate() {
        let (chain, config) = (chain.clone(), config.clone());
        handles.push(tokio::spawn(async move {
            let offer =
                Offer::parse("sw0absoffer", &format!("{i} 10000 10000000 100 500")).unwrap();
            let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
            let mut channel =
                OnionChannel::connect(NickIdentity::generate(), config, &Outbound::Direct)
                    .await
                    .unwrap();
            run_maker(&mut maker, &mut channel, &chain, "regtest", until).await
        }));
    }
    // The makers are listening before the taker asks.
    for _ in 0..100 {
        if directory.nicks().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        network: Network::Regtest,
        amount: AMOUNT,
        makers: 2,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 2_500,
        max_maker_utxos: 20,
        bondless_makers_allowance: vortex_ng_taker::DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: Default::default(),
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap();
    let mut channel =
        OnionChannel::connect(NickIdentity::generate(), config.clone(), &Outbound::Direct)
            .await
            .unwrap();
    // During the round, someone has the directory deliver a signed `!error` to the taker. On a channel that
    // vouches for nobody it must not end the round.
    let taker_nick = channel.nick().to_string();
    let eve = NickIdentity::generate();
    let error = sign_line(
        &Secp256k1::signing_only(),
        eve.secret(),
        &taker_nick,
        "error",
        "abort please",
        ONION_HOSTID,
    )
    .unwrap();
    let directory = Arc::new(directory);
    let injector = Arc::clone(&directory);
    let eve = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(3_300)).await;
        injector.send(&taker_nick, vortex_ng_onion::wire::PRIVMSG, &error)
    });
    let tx = run_taker(
        &mut taker,
        &taker_wallet,
        &mut channel,
        &chain,
        &cfg,
        Duration::from_secs(3),
        until,
    )
    .await
    .unwrap();

    assert_eq!(tx.input.len(), 3);
    assert!(tx.input.iter().all(|i| !i.witness.is_empty()));
    assert_eq!(
        tx.output
            .iter()
            .filter(|o| o.value.to_sat() == AMOUNT)
            .count(),
        3
    );
    assert!(tx.output.iter().all(|o| o.script_pubkey.is_p2wpkh()));
    assert!(eve.await.unwrap(), "the outsider's line was delivered");
    // The commitment went out unlinked: a public `!hp2` from a nick that is neither maker's.
    let makers: Vec<String> = directory
        .received()
        .iter()
        .filter(|(_, kind, line)| {
            *kind == vortex_ng_onion::wire::PUBMSG && line.contains("absoffer")
        })
        .map(|(nick, _, _)| nick.clone())
        .collect();
    let hp2_from: Vec<String> = directory
        .received()
        .into_iter()
        .filter(|(_, _, line)| line.contains("!PUBLIC!hp2 "))
        .map(|(nick, _, _)| nick)
        .collect();
    assert_eq!(hp2_from.len(), 2, "one per maker");
    assert!(hp2_from.iter().all(|nick| !makers.contains(nick)));
    if mischief {
        assert!(
            directory.mischief_done() > 0,
            "the directory did no mischief"
        );
    }
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_whole_coinjoin_on_an_irc_server() {
    use vortex_ng_channel::socks::Outbound;
    use vortex_ng_core::nick::NickIdentity;
    use vortex_ng_irc::testing::TestIrc;
    use vortex_ng_irc::{IrcChannel, IrcConfig};

    let irc = TestIrc::start(Some("TestNet")).await;
    let config = IrcConfig {
        server: irc.server(),
        network: "regtest".into(),
        timeout: Duration::from_secs(5),
    };
    let pit = Pit::Sw0;
    let mut utxos = HashMap::new();
    let maker_wallets: Vec<PitWallet> = (0..2)
        .map(|i| {
            let bond = Some(1_000_000 + u64::from(i));
            funded(
                pit,
                &format!("irc-maker{i}"),
                500_000,
                bond,
                50 + i,
                &mut utxos,
            )
        })
        .collect();
    let mut taker_wallet = funded(pit, "irc-taker", 600_000, None, 60, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    // IRC keeps to one line per 1.3 s: a round is slow.
    let until = Instant::now() + Duration::from_secs(240);

    let mut handles = Vec::new();
    for (i, wallet) in maker_wallets.into_iter().enumerate() {
        let (chain, config) = (chain.clone(), config.clone());
        handles.push(tokio::spawn(async move {
            let offer =
                Offer::parse("sw0absoffer", &format!("{i} 10000 10000000 100 500")).unwrap();
            let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
            let mut channel =
                IrcChannel::connect(NickIdentity::generate(), config, &Outbound::Direct)
                    .await
                    .unwrap();
            run_maker(&mut maker, &mut channel, &chain, "regtest", until).await
        }));
    }
    for _ in 0..100 {
        if irc.nicks().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        network: Network::Regtest,
        amount: AMOUNT,
        makers: 2,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 2_500,
        max_maker_utxos: 20,
        bondless_makers_allowance: vortex_ng_taker::DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: Default::default(),
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap();
    let mut channel = IrcChannel::connect(NickIdentity::generate(), config, &Outbound::Direct)
        .await
        .unwrap();
    let tx = run_taker(
        &mut taker,
        &taker_wallet,
        &mut channel,
        &chain,
        &cfg,
        Duration::from_secs(8),
        until,
    )
    .await
    .unwrap();
    assert_eq!(tx.input.len(), 3);
    assert!(tx.input.iter().all(|i| !i.witness.is_empty()));
    assert_eq!(
        tx.output
            .iter()
            .filter(|o| o.value.to_sat() == AMOUNT)
            .count(),
        3
    );
    // Every private line of the round went as pieces of at most 450 characters.
    assert!(
        irc.received()
            .iter()
            .filter(|(_, line)| line.starts_with("PRIVMSG J"))
            .all(|(_, line)| line.len() <= 450)
    );
    for handle in handles {
        handle.abort();
    }
}

/// One maker with one nick on a Nostr relay, an onion directory and an IRC server at once (ADR 0007), and a
/// taker on each of them in turn: each round runs on the taker's channel, with the maker's bond proof made
/// for that taker's nick there.
#[tokio::test(flavor = "multi_thread")]
async fn one_maker_on_three_channels_serves_a_taker_on_each() {
    use vortex_ng_channel::set::{ChannelSet, DynChannel};
    use vortex_ng_channel::socks::Outbound;
    use vortex_ng_core::nick::NickIdentity;
    use vortex_ng_irc::testing::TestIrc;
    use vortex_ng_irc::{IrcChannel, IrcConfig};
    use vortex_ng_onion::testing::TestDirectory;
    use vortex_ng_onion::{OnionChannel, OnionConfig};

    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let directory = TestDirectory::start("regtest", None).await;
    let irc = TestIrc::start(Some("TestNet")).await;
    let onion_config = OnionConfig {
        directories: vec![directory.directory()],
        network: "regtest".into(),
        timeout: Duration::from_secs(5),
        peers: vortex_ng_onion::PeerPolicy::Relay,
        serve: vortex_ng_onion::Serve::None,
        tunnel: None,
    };
    let irc_config = IrcConfig {
        server: irc.server(),
        network: "regtest".into(),
        timeout: Duration::from_secs(5),
    };
    let pit = Pit::Sw0;
    let mut utxos = HashMap::new();
    let maker_wallet = funded_with(
        pit,
        "three-maker",
        &[500_000; 3],
        Some(1_000_000),
        70,
        &mut utxos,
    );
    let taker_wallets: Vec<PitWallet> = (0..3u8)
        .map(|i| {
            funded(
                pit,
                &format!("three-taker{i}"),
                600_000,
                None,
                71 + i,
                &mut utxos,
            )
        })
        .collect();
    let chain = SharedChain(Arc::new(utxos));
    // IRC keeps to one line per 1.3 s.
    let until = Instant::now() + Duration::from_secs(300);

    // The maker: one nick on all three channels.
    let identity = NickIdentity::generate();
    let maker_channels: Vec<Box<dyn DynChannel>> = vec![
        Box::new(
            NickClient::connect(
                NickKeys::from_identity(identity.clone()).unwrap(),
                "regtest",
                std::slice::from_ref(&url),
                None,
                CONNECT_TIMEOUT,
            )
            .await
            .unwrap(),
        ),
        Box::new(
            OnionChannel::connect(identity.clone(), onion_config.clone(), &Outbound::Direct)
                .await
                .unwrap(),
        ),
        Box::new(
            IrcChannel::connect(identity.clone(), irc_config.clone(), &Outbound::Direct)
                .await
                .unwrap(),
        ),
    ];
    let mut maker_set = ChannelSet::new(maker_channels).unwrap();
    let maker_nick = maker_set.nick().to_string();
    assert_eq!(maker_nick, identity.nick());
    let maker_chain = chain.clone();
    let maker = tokio::spawn(async move {
        let offer = Offer::parse("sw0absoffer", "0 10000 10000000 100 500").unwrap();
        let mut maker = Maker::new(MakerConfig::new(vec![offer]), maker_wallet).unwrap();
        run_maker(&mut maker, &mut maker_set, &maker_chain, "regtest", until).await
    });
    for _ in 0..100 {
        if directory.nicks().len() == 1 && irc.nicks().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    for (i, mut taker_wallet) in taker_wallets.into_iter().enumerate() {
        let channel: Box<dyn DynChannel> = match i {
            0 => Box::new(
                NickClient::connect(
                    NickKeys::generate(),
                    "regtest",
                    std::slice::from_ref(&url),
                    None,
                    CONNECT_TIMEOUT,
                )
                .await
                .unwrap(),
            ),
            1 => Box::new(
                OnionChannel::connect(
                    NickIdentity::generate(),
                    onion_config.clone(),
                    &Outbound::Direct,
                )
                .await
                .unwrap(),
            ),
            _ => Box::new(
                IrcChannel::connect(
                    NickIdentity::generate(),
                    irc_config.clone(),
                    &Outbound::Direct,
                )
                .await
                .unwrap(),
            ),
        };
        let mut set = ChannelSet::new(vec![channel]).unwrap();
        let taker_nick = set.nick().to_string();
        let utxo = taker_wallet.utxos(0).unwrap().remove(0);
        let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
        let cfg = TakerConfig {
            pit,
            network: Network::Regtest,
            amount: AMOUNT,
            makers: 1,
            max_cjfee: 1_000,
            fee_rate_sat_per_kwu: 2_500,
            max_maker_utxos: 20,
            bondless_makers_allowance: vortex_ng_taker::DEFAULT_BONDLESS_ALLOWANCE,
            // The maker charges a fee: it is chosen only if its bond proof verifies on this channel.
            bondless_require_zero_fee: true,
            bond_params: Default::default(),
        };
        let cj = taker_wallet
            .next_receive_address(1)
            .unwrap()
            .script_pubkey();
        let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
        let mut taker = Taker::new(
            cfg.clone(),
            0,
            vec![(utxo.outpoint, utxo.txout.clone())],
            podle,
            cj,
            change,
        )
        .unwrap();
        let tx = run_taker(
            &mut taker,
            &taker_wallet,
            &mut set,
            &chain,
            &cfg,
            Duration::from_secs(8),
            until,
        )
        .await
        .unwrap_or_else(|e| panic!("the round on channel {i} failed: {e}"));
        assert_eq!(tx.input.len(), 2, "channel {i}");
        assert!(tx.input.iter().all(|input| !input.witness.is_empty()));
        assert_eq!(
            tx.output
                .iter()
                .filter(|o| o.value.to_sat() == AMOUNT)
                .count(),
            2,
            "channel {i}"
        );
        // The round's private lines went over the taker's channel.
        match i {
            1 => assert!(directory.received().iter().any(|(from, kind, line)| {
                *from == taker_nick
                    && *kind == vortex_ng_onion::wire::PRIVMSG
                    && line.starts_with(&format!("{taker_nick}!{maker_nick}!fill "))
            })),
            2 => assert!(irc.received().iter().any(|(from, line)| {
                *from == taker_nick && line.starts_with(&format!("PRIVMSG {maker_nick} :!fill "))
            })),
            _ => {}
        }
        set.shutdown().await;
    }
    assert!(!maker.is_finished(), "the maker kept serving");
    maker.abort();
}

/// A whole round where the directory only introduces: two makers serve (on loopback, as on regtest), the
/// directory's peer list says where, and the taker talks to each over a direct connection (#45, #46). None of
/// the taker's private lines goes through the directory.
#[tokio::test(flavor = "multi_thread")]
async fn a_whole_coinjoin_over_direct_connections() {
    coinjoin_over_direct_connections(false).await;
}

/// The same with a taker that connects as joinmarket-clientserver's does: it sends `!fill` through the
/// directory and connects to the maker as it does. The makers answer that `!fill` there, then follow the
/// taker onto the connection with its `!auth`: nothing else of the round goes through the directory (#46).
#[tokio::test(flavor = "multi_thread")]
async fn a_taker_that_connects_after_its_fill_has_the_rest_of_the_round_direct() {
    coinjoin_over_direct_connections(true).await;
}

/// An onion channel that opens a direct connection to a maker only once it has sent the maker its `!fill`,
/// through the directory: joinmarket-clientserver's taker (`onionmc.py`, `_privmsg`).
struct ConnectsAfterFill(vortex_ng_onion::OnionChannel);

impl Channel for ConnectsAfterFill {
    type Route = vortex_ng_onion::OnionRoute;

    fn nick(&self) -> &str {
        self.0.nick()
    }

    fn authenticates(&self, route: &Self::Route) -> bool {
        self.0.authenticates(route)
    }

    async fn listen(&self, offers: bool, public: bool) -> Result<(), ChannelError> {
        self.0.listen(offers, public).await
    }

    async fn send_private(
        &self,
        route: &Self::Route,
        to: &str,
        command: &str,
        body: &str,
    ) -> Result<(), ChannelError> {
        self.0.send_private(route, to, command, body).await?;
        if command == "fill" {
            self.0.prepare(&[(to.to_string(), route.clone())]).await;
        }
        Ok(())
    }

    async fn ask_orderbook(&self) -> Result<(), ChannelError> {
        self.0.ask_orderbook().await
    }

    async fn announce_offers(&self, pit: Pit, offers: &[Offer]) -> Result<(), ChannelError> {
        self.0.announce_offers(pit, offers).await
    }

    async fn withdraw_offers(&self, pit: Pit) -> Result<(), ChannelError> {
        self.0.withdraw_offers(pit).await
    }

    async fn publish_unlinked(&self, line: &str) -> Result<(), ChannelError> {
        self.0.publish_unlinked(line).await
    }

    async fn receive(&mut self, wait: Duration) -> Next<Self::Route> {
        self.0.receive(wait).await
    }

    async fn shutdown(&self) {
        self.0.shutdown().await
    }
}

async fn coinjoin_over_direct_connections(late: bool) {
    use vortex_ng_channel::set::{ChannelSet, DynChannel};
    use vortex_ng_channel::socks::Outbound;
    use vortex_ng_core::nick::NickIdentity;
    use vortex_ng_onion::testing::TestDirectory;
    use vortex_ng_onion::{OnionChannel, OnionConfig, PeerPolicy, Serve};

    let directory = TestDirectory::start("regtest", None).await;
    let config = |peers, serve| OnionConfig {
        directories: vec![directory.directory()],
        network: "regtest".into(),
        timeout: Duration::from_secs(5),
        peers,
        serve,
        tunnel: None,
    };
    let pit = Pit::Sw0;
    let mut utxos = HashMap::new();
    let maker_wallets: Vec<PitWallet> = (0..2u8)
        .map(|i| {
            let bond = Some(1_000_000 + u64::from(i));
            funded(
                pit,
                &format!("direct-maker{i}"),
                500_000,
                bond,
                80 + i,
                &mut utxos,
            )
        })
        .collect();
    let mut taker_wallet = funded(pit, "direct-taker", 600_000, None, 90, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let until = Instant::now() + Duration::from_secs(90);

    let mut handles = Vec::new();
    let mut entries = Vec::new();
    let mut maker_nicks = Vec::new();
    for (i, wallet) in maker_wallets.into_iter().enumerate() {
        let mut channel = OnionChannel::connect(
            NickIdentity::generate(),
            config(PeerPolicy::Relay, Serve::Loopback),
            &Outbound::Direct,
        )
        .await
        .unwrap();
        maker_nicks.push(channel.nick().to_string());
        entries.push(format!(
            "{};{}",
            channel.nick(),
            channel.location().unwrap()
        ));
        let chain = chain.clone();
        handles.push(tokio::spawn(async move {
            let offer =
                Offer::parse("sw0absoffer", &format!("{i} 10000 10000000 100 500")).unwrap();
            let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
            run_maker(&mut maker, &mut channel, &chain, "regtest", until).await
        }));
    }
    // The directory names the makers when asked (JoinMarket-NG's way).
    directory.set_peerlist(&entries);
    for _ in 0..100 {
        if directory.nicks().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        network: Network::Regtest,
        amount: AMOUNT,
        makers: 2,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 2_500,
        max_maker_utxos: 20,
        bondless_makers_allowance: vortex_ng_taker::DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: Default::default(),
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap();
    let onion = OnionChannel::connect(
        NickIdentity::generate(),
        config(PeerPolicy::Local, Serve::None),
        &Outbound::Direct,
    )
    .await
    .unwrap();
    let taker_nick = onion.nick().to_string();
    let channels: Vec<Box<dyn DynChannel>> = if late {
        vec![Box::new(ConnectsAfterFill(onion))]
    } else {
        vec![Box::new(onion)]
    };
    let mut client = ChannelSet::new(channels).unwrap();
    let tx = run_taker(
        &mut taker,
        &taker_wallet,
        &mut client,
        &chain,
        &cfg,
        Duration::from_secs(3),
        until,
    )
    .await
    .unwrap();
    assert_eq!(tx.input.len(), 3);
    assert!(tx.input.iter().all(|i| !i.witness.is_empty()));
    let received = directory.received();
    let private_from = |nick: &str| -> Vec<String> {
        received
            .iter()
            .filter(|(from, kind, _)| from == nick && *kind == vortex_ng_onion::wire::PRIVMSG)
            .map(|(_, _, line)| line.clone())
            .collect()
    };
    // The directory carried the taker's `!orderbook`; of its private lines, at most the `!fill`s.
    assert!(
        received
            .iter()
            .any(|(from, kind, _)| *from == taker_nick && *kind == vortex_ng_onion::wire::PUBMSG)
    );
    let taker_lines = private_from(&taker_nick);
    if late {
        assert_eq!(taker_lines.len(), 2, "{taker_lines:?}");
        assert!(taker_lines.iter().all(|line| line.contains("!fill ")));
    } else {
        assert!(taker_lines.is_empty(), "{taker_lines:?}");
    }
    // Of each maker's round lines, only the `!pubkey` answering a `!fill` that came that way.
    for nick in &maker_nicks {
        let round: Vec<String> = private_from(nick)
            .into_iter()
            .filter(|line| {
                ["!pubkey ", "!ioauth ", "!sig "]
                    .iter()
                    .any(|c| line.contains(c))
            })
            .collect();
        if late {
            assert_eq!(round.len(), 1, "{round:?}");
            assert!(round[0].contains("!pubkey "), "{round:?}");
        } else {
            assert!(round.is_empty(), "{round:?}");
        }
    }
    for handle in handles {
        handle.abort();
    }
}

/// Somebody who reads only on a relay that takes connections and never says a word asks a maker for its offers. The
/// next to ask is answered all the same, long before that relay has had its time.
#[tokio::test(flavor = "multi_thread")]
async fn a_maker_answers_others_while_one_askers_relay_is_silent() {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let mut utxos = HashMap::new();
    let wallet = funded(Pit::Sw0, "beset", 500_000, None, 130, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let connect = || {
        NickClient::connect(
            NickKeys::generate(),
            "regtest",
            std::slice::from_ref(&url),
            None,
            CONNECT_TIMEOUT,
        )
    };
    let (mut maker_client, stranger, mut taker) = (
        connect().await.unwrap(),
        connect().await.unwrap(),
        connect().await.unwrap(),
    );
    let maker_nick = maker_client.nick().to_string();
    let maker = tokio::spawn(async move {
        let offer = Offer::parse("sw0absoffer", "0 10000 10000000 100 500").unwrap();
        let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
        let until = Instant::now() + Duration::from_secs(60);
        run_maker(&mut maker, &mut maker_client, &chain, "regtest", until).await
    });
    // Its offer is out, so it listens.
    taker.listen(true, false).await.unwrap();
    let hear = async |taker: &mut NickClient, wanted: fn(&Incoming<_>) -> bool, within: u64| {
        let until = Instant::now() + Duration::from_secs(within);
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            match taker.receive(left).await {
                Next::Message(message) if wanted(&message) => return true,
                _ => {}
            }
        }
        false
    };
    assert!(hear(&mut taker, |m| matches!(m, Incoming::Offers { .. }), 10).await);
    let silent = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let reads_on = format!("ws://{}", silent.local_addr().unwrap());
    let ask = public_event(
        stranger.keys(),
        "regtest",
        "!orderbook",
        &[&reads_on],
        unix_now(),
    )
    .unwrap();
    stranger.publish(&ask).await.unwrap();
    let (_held, _) = tokio::time::timeout(Duration::from_secs(10), silent.accept())
        .await
        .expect("the maker answers the stranger")
        .unwrap();
    taker.ask_orderbook().await.unwrap();
    // The silent relay has half a minute to take its line.
    assert!(
        hear(&mut taker, |m| matches!(m, Incoming::Private { .. }), 5).await,
        "{maker_nick} did not answer in time"
    );
    maker.abort();
}

/// A third maker announces an offer and then never answers its `!fill`: a taker allowed to go on with two does.
#[tokio::test(flavor = "multi_thread")]
async fn a_round_goes_on_without_a_maker_that_never_answers() {
    round_without_the_third_maker(true, 2).await.finished();
}

/// The same, and the taker needs all three. The two that answered do not keep their coins for it for as long as it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_round_that_needs_a_silent_maker_ends_before_the_others_let_go() {
    let ended = round_without_the_third_maker(true, 3).await;
    match ended.round {
        Err(NodeError::Taker(TakerError::Maker(nick, _))) => assert_eq!(nick, ended.third),
        other => panic!("{other:?}"),
    }
    assert!(ended.left > Duration::from_secs(25), "{:?}", ended.left);
}

/// The same with a third maker whose offer names only a relay that nobody can reach, so that no `!fill` gets there.
#[tokio::test(flavor = "multi_thread")]
async fn a_round_goes_on_without_a_maker_its_fill_cannot_reach() {
    round_without_the_third_maker(false, 2).await.finished();
}

/// How a round of three makers ended whose third one gives no answer.
struct WithoutTheThird {
    round: Result<Transaction, NodeError>,
    makers: usize,
    third: String,
    /// The time the round had left.
    left: Duration,
}

impl WithoutTheThird {
    /// The other two and the taker have finished it.
    fn finished(self) {
        let tx = self.round.unwrap();
        assert_eq!(self.makers, 2);
        assert_eq!(tx.input.len(), 3);
        assert!(tx.input.iter().all(|i| !i.witness.is_empty()));
    }
}

async fn round_without_the_third_maker(reachable: bool, min_makers: usize) -> WithoutTheThird {
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let pit = Pit::Sw0;
    let mut utxos = HashMap::new();
    let maker_wallets: Vec<PitWallet> = (0..2u8)
        .map(|i| funded(pit, &format!("left{i}"), 500_000, None, 100 + i, &mut utxos))
        .collect();
    let mut taker_wallet = funded(pit, "left-taker", 600_000, None, 110, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    // Half a minute goes by before a `!fill` that cannot go is given up.
    let time = match (reachable, min_makers) {
        (false, _) => 75,
        (true, 3) => 75,
        (true, _) => 24,
    };
    let until = Instant::now() + Duration::from_secs(time);
    let mut handles = Vec::new();
    for (i, wallet) in maker_wallets.into_iter().enumerate() {
        let (chain, url) = (chain.clone(), url.clone());
        handles.push(tokio::spawn(async move {
            let offer =
                Offer::parse("sw0absoffer", &format!("{i} 10000 10000000 100 500")).unwrap();
            let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
            let keys = NickKeys::generate();
            let mut client = NickClient::connect(keys, "regtest", &[url], None, CONNECT_TIMEOUT)
                .await
                .unwrap();
            run_maker(&mut maker, &mut client, &chain, "regtest", until).await
        }));
    }
    // Nobody listens there any more.
    let closed = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let gone = format!("ws://{}", closed.local_addr().unwrap());
    drop(closed);
    let taker_keys = NickKeys::generate();
    let taker_key = taker_keys.nostr().public_key();
    // Answers `!orderbook` like any maker, and nothing else.
    let mut silent = NickClient::connect(
        NickKeys::generate(),
        "regtest",
        std::slice::from_ref(&url),
        None,
        CONNECT_TIMEOUT,
    )
    .await
    .unwrap();
    silent.listen(false, true).await.unwrap();
    let third = silent.nick().to_string();
    let quiet = tokio::spawn(async move {
        while Instant::now() < until {
            let next = silent.receive(Duration::from_millis(200)).await;
            let Next::Message(Incoming::Public { nick, commands, .. }) = next else {
                continue;
            };
            if commands.iter().any(|c| matches!(c, Command::Orderbook)) {
                let line = sign_line(
                    &Secp256k1::signing_only(),
                    silent.keys().secret(),
                    &nick,
                    "sw0absoffer",
                    "2 10000 10000000 100 500",
                    NOSTR_HOSTID,
                )
                .unwrap();
                let read_on = if reachable {
                    silent.relays()
                } else {
                    std::slice::from_ref(&gone)
                };
                for wrap in
                    wrap_line(silent.keys(), &taker_key, &line, read_on, unix_now()).unwrap()
                {
                    let _ = silent.publish(&wrap).await;
                }
            }
        }
    });

    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        makers: 3,
        bondless_require_zero_fee: false,
        ..pit_config()
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap()
    .allow_fewer_makers(min_makers)
    .unwrap();
    let mut client = NickClient::connect(
        taker_keys,
        "regtest",
        std::slice::from_ref(&url),
        None,
        CONNECT_TIMEOUT,
    )
    .await
    .unwrap();
    let round = run_taker(
        &mut taker,
        &taker_wallet,
        &mut client,
        &chain,
        &cfg,
        Duration::from_secs(3),
        until,
    )
    .await;
    let left = until.saturating_duration_since(Instant::now());
    quiet.abort();
    for handle in handles {
        handle.abort();
    }
    WithoutTheThird {
        round,
        makers: taker.makers_in_round(),
        third,
        left,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_round_ends_when_its_channels_close() {
    use vortex_ng_channel::testing::{Sent, mock_channel};
    use vortex_ng_core::nick::NickIdentity;

    let pit = Pit::Sw0;
    let mut utxos = HashMap::new();
    let mut taker_wallet = funded(pit, "closing-taker", 600_000, None, 120, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        makers: 1,
        bondless_require_zero_fee: false,
        ..pit_config()
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap();
    let (mut channel, handle) = mock_channel("J5taker", true);
    let maker = NickIdentity::generate();
    handle.deliver_private(
        &maker,
        "J5taker",
        "sw0absoffer",
        "0 10000 10000000 100 500",
        "a",
    );
    let closer = handle.clone();
    tokio::spawn(async move {
        loop {
            let filled = closer
                .sent()
                .iter()
                .any(|s| matches!(s, Sent::Private { command, .. } if command == "fill"));
            if filled {
                closer.close();
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let started = Instant::now();
    let round = run_taker(
        &mut taker,
        &taker_wallet,
        &mut channel,
        &chain,
        &cfg,
        Duration::from_millis(200),
        started + Duration::from_secs(30),
    )
    .await;
    assert!(matches!(round, Err(NodeError::Channel(_))), "{round:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_flood_of_orderbook_requests_leaves_room_for_real_takers() {
    let start = Instant::now();
    let mut limiter = OrderbookLimiter::new();
    // A burst on channel 0 spends that channel's bucket, and only that channel's.
    let answered = (0..ORDERBOOK_BURST * 10)
        .filter(|i| limiter.allow(0, &format!("J5flood{i}"), start))
        .count();
    assert_eq!(answered, ORDERBOOK_BURST as usize);
    assert!(!limiter.allow(0, "J5real", start));
    assert!(limiter.allow(1, "J5real", start));
    // The budget comes back over time, so a burst at the start of a minute cannot spend the minute.
    let soon = start + Duration::from_secs(1);
    assert!(limiter.allow(0, "J5real", soon));
    assert!(limiter.allow(0, "J5second", soon));
    assert!(!limiter.allow(0, "J5third", soon));
    // A nick is answered once per interval.
    let later = soon + Duration::from_secs(2);
    assert!(!limiter.allow(0, "J5real", later));
    // A quiet time refills the bucket, but no further than one burst.
    let quiet = soon + Duration::from_secs(3_600);
    let answered = (0..ORDERBOOK_BURST * 2)
        .filter(|i| limiter.allow(0, &format!("J5after{i}"), quiet))
        .count();
    assert_eq!(answered, ORDERBOOK_BURST as usize);
}

#[test]
fn a_line_of_thousands_of_commands_is_not_read() {
    let msg = |body: String| PrivMsg {
        from: "J5maker".into(),
        to: "J5taker".into(),
        command: "sw0absoffer".into(),
        body,
        key: *NickKeys::generate().identity().public(),
    };
    let flood = format!("0 10000 100000000 0 500{}", "!a".repeat(30_000));
    assert!(commands(&msg(flood)).is_empty());
    let answer = "0 10000 100000000 0 500!sw0absoffer 1 10000 100000000 0 500".to_string();
    assert_eq!(commands(&msg(answer)).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_line_of_several_commands_gets_one_answer() {
    use vortex_ng_channel::testing::{MockRoute, Sent, mock_channel};
    use vortex_ng_core::nick::NickIdentity;

    let mut utxos = HashMap::new();
    let wallet = funded(Pit::Tr0, "one-answer", 500_000, None, 60, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let offer = Offer::parse("tr0absoffer", "0 10000 10000000 100 500").unwrap();
    let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
    let (mut channel, handle) = mock_channel("J5maker", true);
    // No offer has this number, so each `!fill` alone is answered with an `!error`.
    let fill = format!("7 1000000 {} P{}", "ab".repeat(32), "cd".repeat(32));
    let more = format!("{fill}!fill {fill}!fill {fill}");
    // What gets no answer does not count as the one that does.
    let after_a_stray = format!("1!fill {fill}!fill {fill}");
    let lines = [
        ("a", "fill", &fill),
        ("b", "fill", &more),
        ("c", "cancel", &after_a_stray),
    ];
    for (route, command, body) in lines {
        handle.deliver_private(&NickIdentity::generate(), "J5maker", command, body, route);
    }
    handle.close();
    let until = Instant::now() + Duration::from_secs(30);
    run_maker(&mut maker, &mut channel, &chain, "regtest", until)
        .await
        .unwrap();
    let answers: Vec<(MockRoute, String)> = handle
        .sent()
        .into_iter()
        .filter_map(|sent| match sent {
            Sent::Private { route, command, .. } => Some((route, command)),
            _ => None,
        })
        .collect();
    let one = |route: &str| (MockRoute(route.into()), "error".to_string());
    assert_eq!(answers, [one("a"), one("b"), one("c")]);
}

/// The maker has its channel keep a taker's connection once the taker's `!auth` has shown a coin, and again when its
/// `!tx` is signed: the connection that line came on. A `!fill`, which costs nothing, does not do it.
#[tokio::test(flavor = "multi_thread")]
async fn a_taker_that_has_shown_a_coin_keeps_its_connection() {
    use vortex_ng_channel::set::ChannelSet;
    use vortex_ng_channel::testing::{MockRoute, Sent, mock_channel};
    use vortex_ng_core::nick::NickIdentity;

    let mut utxos = HashMap::new();
    let wallet = funded(Pit::Sw0, "keep-maker", 500_000, None, 61, &mut utxos);
    let mut taker_wallet = funded(Pit::Sw0, "keep-taker", 600_000, None, 62, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let until = Instant::now() + Duration::from_secs(60);
    let (taker_nick, maker_nick) = (NickIdentity::generate(), NickIdentity::generate());
    let (mut channel, on_taker) = mock_channel(taker_nick.nick(), true);
    let (served, on_maker) = mock_channel(maker_nick.nick(), true);
    let maker_chain = chain.clone();
    let serving = tokio::spawn(async move {
        let offer = Offer::parse("sw0absoffer", "0 10000 10000000 100 500").unwrap();
        let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
        let mut set = ChannelSet::new(vec![Box::new(served)]).unwrap();
        run_maker(&mut maker, &mut set, &maker_chain, "regtest", until).await
    });
    // Each line gets to the other side by a route named after its command.
    let maker_log = on_maker.clone();
    let carrying = tokio::spawn(async move {
        let ways = [
            (&on_taker, &taker_nick, &on_maker),
            (&on_maker, &maker_nick, &on_taker),
        ];
        let mut carried = [0, 0];
        loop {
            for ((from, who, to), carried) in ways.iter().zip(&mut carried) {
                for sent in from.sent().split_off(*carried) {
                    *carried += 1;
                    match sent {
                        Sent::Private {
                            to: nick,
                            command,
                            body,
                            ..
                        } => to.deliver_private(who, &nick, &command, &body, &command),
                        Sent::AskOrderbook => to.deliver(Incoming::Public {
                            nick: who.nick().to_string(),
                            commands: vec![Command::Orderbook],
                            route: MockRoute("orderbook".into()),
                        }),
                        _ => {}
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit: Pit::Sw0,
        makers: 1,
        bondless_require_zero_fee: false,
        ..pit_config()
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap();
    let gather = Duration::from_secs(1);
    let tx = run_taker(
        &mut taker,
        &taker_wallet,
        &mut channel,
        &chain,
        &cfg,
        gather,
        until,
    )
    .await
    .unwrap();
    assert_eq!(tx.input.len(), 2);
    let kept: Vec<String> = maker_log
        .sent()
        .into_iter()
        .filter_map(|sent| match sent {
            Sent::Keep(route) => Some(route.0),
            _ => None,
        })
        .collect();
    assert_eq!(kept, ["auth", "tx"]);
    carrying.abort();
    serving.abort();
}

#[test]
fn past_the_cap_a_channel_keeps_a_sample_of_who_answered() {
    let mut book: ChannelAnswers<u8> = ChannelAnswers::new();
    let mut no_bonds = |_: &str, _: &str| None;
    for i in 0..MAX_ANSWERING_NICKS {
        assert!(
            book.place(&format!("J5first{i}"), &0, i as u64, 0, None, &mut no_bonds)
                .is_some()
        );
    }
    // A later nick gets a place when its draw lands inside the table, and pushes one out.
    let heard = MAX_ANSWERING_NICKS as u64 + 1;
    assert!(
        book.place("J5late", &0, heard, 3, None, &mut no_bonds)
            .is_some()
    );
    assert_eq!(book.answers.len(), MAX_ANSWERING_NICKS);
    assert!(book.answers.contains_key("J5late"));
    // When it lands past the table it does not, and nothing moves.
    let past = MAX_ANSWERING_NICKS as u64 + 1;
    assert!(
        book.place("J5unlucky", &0, heard + 1, past, None, &mut no_bonds)
            .is_none()
    );
    assert!(!book.answers.contains_key("J5unlucky"));
    assert_eq!(book.answers.len(), MAX_ANSWERING_NICKS);
}

/// Bond number `n`, worth `value`.
fn numbered_bond(n: usize, value: u64) -> VerifiedBond {
    let outpoint = OutPoint {
        txid: Txid::from_byte_array([7; 32]),
        vout: n as u32,
    };
    VerifiedBond { outpoint, value }
}

/// A claim to bond number `n`, whose proof is just that number.
fn claim(n: usize) -> Option<Claim> {
    Some(Claim {
        proof: n.to_string(),
        bond: numbered_bond(n, 0).outpoint,
    })
}

#[test]
fn past_the_cap_a_real_bond_keeps_its_place_and_gets_one() {
    let mut book: ChannelAnswers<u8> = ChannelAnswers::new();
    let asked = std::cell::Cell::new(0usize);
    let mut real = |maker: &str, proof: &str| {
        asked.set(asked.get() + 1);
        let real = maker.starts_with("J5bond");
        real.then(|| numbered_bond(proof.parse().unwrap(), 1))
    };
    // Every nick claims a bond; only two of the bonds are real.
    for i in 0..MAX_ANSWERING_NICKS {
        let nick = if i == 0 {
            "J5bond0".to_string()
        } else {
            format!("J5first{i}")
        };
        assert!(
            book.place(&nick, &0, i as u64, 0, claim(i), &mut real)
                .is_some()
        );
    }
    // Nothing is asked of the chain while there are places left.
    assert_eq!(asked.get(), 0);
    // Later nicks land inside the table and push others out, but never the bond.
    for i in 0..5 * MAX_ANSWERING_NICKS {
        let (nick, draw) = (format!("J5later{i}"), i as u64 * 7_919);
        book.place(&nick, &0, 0, draw, claim(10_000 + i), &mut real);
    }
    assert!(book.answers.contains_key("J5bond0"));
    assert_eq!(book.answers.len(), MAX_ANSWERING_NICKS);
    // A draw past the table turns a newcomer away, unless its bond is real.
    let past = MAX_ANSWERING_NICKS as u64;
    assert!(
        book.place("J5plain", &0, 0, past, claim(20_000), &mut real)
            .is_none()
    );
    assert!(
        book.place("J5bond1", &0, 0, past, claim(20_001), &mut real)
            .is_some()
    );
    assert!(book.answers.contains_key("J5bond0") && book.answers.contains_key("J5bond1"));
    // The proofs held when the places ran out, then one per newcomer.
    assert!(asked.get() > MAX_ANSWERING_NICKS);
}

#[test]
fn a_bond_holds_one_place_however_many_nicks_show_it() {
    let mut book: ChannelAnswers<u8> = ChannelAnswers::new();
    let asked = std::cell::Cell::new(0usize);
    let mut real = |_: &str, proof: &str| {
        asked.set(asked.get() + 1);
        Some(numbered_bond(proof.parse().unwrap(), 1))
    };
    for i in 0..MAX_ANSWERING_NICKS {
        let nick = format!("J5same{i}");
        assert!(book.place(&nick, &0, 0, 0, claim(1), &mut real).is_some());
    }
    // A maker with a bond of its own gets a place, and keeps it whatever comes after.
    assert!(
        book.place("J5other", &0, 0, 0, claim(2), &mut real)
            .is_some()
    );
    for i in 0..5 * MAX_ANSWERING_NICKS {
        let nick = format!("J5again{i}");
        book.place(&nick, &0, 0, i as u64 * 7_919, claim(1), &mut real);
    }
    // A nick that claims it only once it has a place holds that place without it.
    book.place("J5slow", &0, 0, 0, None, &mut real).unwrap();
    let slow = book.placed("J5slow", claim(1), &mut real).unwrap();
    assert!(slow.claim.is_some() && slow.bond.is_none());
    assert!(book.answers.contains_key("J5other"));
    let held = book.answers.values().filter(|a| a.bond.is_some()).count();
    assert_eq!(held, 2);
    assert_eq!(asked.get(), 2, "once per bond, not per nick");
}

#[test]
fn when_every_place_is_held_by_a_bond_the_more_valuable_ones_stay() {
    let mut book: ChannelAnswers<u8> = ChannelAnswers::new();
    // Each bond is worth its number.
    let mut real = |_: &str, proof: &str| {
        let n = proof.parse().unwrap();
        Some(numbered_bond(n, n as u64))
    };
    for i in 0..MAX_ANSWERING_NICKS {
        let nick = format!("J5bond{}", 100 + i);
        assert!(
            book.place(&nick, &0, 0, 0, claim(100 + i), &mut real)
                .is_some()
        );
    }
    // Worth less than the least of them, or nothing: turned away, however lucky the draw.
    assert!(
        book.place("J5small", &0, 0, 0, claim(99), &mut real)
            .is_none()
    );
    assert!(book.place("J5plain", &0, 0, 0, None, &mut real).is_none());
    // Worth more: the least valuable goes, even if the draw is unlucky.
    let unlucky = MAX_ANSWERING_NICKS as u64;
    assert!(
        book.place("J5large", &0, 0, unlucky, claim(50_000), &mut real)
            .is_some()
    );
    assert!(!book.answers.contains_key("J5bond100"));
    assert!(book.answers.contains_key("J5bond101"));
    assert_eq!(book.answers.len(), MAX_ANSWERING_NICKS);
}

#[tokio::test]
async fn a_line_relabelled_on_one_channel_does_not_take_the_maker_off_another() {
    use vortex_ng_channel::set::ChannelSet;
    use vortex_ng_channel::testing::mock_channel;
    use vortex_ng_core::nick::NickIdentity;

    let (a, on_a) = mock_channel("J5takerOnA", false);
    let (b, on_b) = mock_channel("J5takerOnB", false);
    let mut set = ChannelSet::new(vec![Box::new(a), Box::new(b)]).unwrap();
    let maker = NickIdentity::generate();
    let body = "0 10000 100000000 0 500";
    // First, on channel A, its sw0 offer shown as one of another pit. Then the real one on channel B.
    on_a.deliver_private(&maker, "J5takerOnA", "tr0absoffer", body, "a");
    let (later, late_maker) = (on_b.clone(), maker.clone());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        later.deliver_private(&late_maker, "J5takerOnB", "sw0absoffer", body, "b");
    });
    let usable = |offer: &Offer| (offer.offer_type.pit == Pit::Sw0).then_some(0);
    let book = fetch_orderbook_for(&mut set, "regtest", Duration::from_millis(400), usable)
        .await
        .unwrap();
    assert_eq!(book.offers.len(), 1, "{:?}", book.offers);
    assert_eq!(book.offers[0].1.offer_type.pit, Pit::Sw0);
    assert_eq!(set.channel_of(book.route(maker.nick()).unwrap()), 1);
}

#[tokio::test]
async fn a_maker_heard_just_after_the_request_is_asked_again() {
    use vortex_ng_channel::testing::{MockRoute, Sent, mock_channel};

    let (mut channel, handle) = mock_channel("J5taker", true);
    // Relays do not store `!orderbook`: a maker that began listening just after it went out missed it, and
    // the offers it then announces, well within the re-ask interval, may be all the taker hears of it.
    for _ in 0..5 {
        handle.deliver(Incoming::Offers {
            nick: "J5maker".into(),
            offers: Vec::new(),
            route: MockRoute("a".into()),
        });
    }
    let gather = REASK_INTERVAL + Duration::from_millis(400);
    fetch_orderbook_for(&mut channel, "regtest", gather, |_| Some(0))
        .await
        .unwrap();
    let asks = handle
        .sent()
        .iter()
        .filter(|sent| matches!(sent, Sent::AskOrderbook))
        .count();
    assert_eq!(
        asks, 2,
        "once more after the interval, however many offers came"
    );
}

#[tokio::test]
async fn offers_a_taker_cannot_use_do_not_take_the_place_of_one_it_can() {
    use vortex_ng_channel::testing::mock_channel;
    use vortex_ng_core::nick::NickIdentity;

    let (mut channel, handle) = mock_channel("J5taker", false);
    let maker = NickIdentity::generate();
    // On the one channel: enough of its lines shown under another pit to fill its place, and copies of the
    // real offer, before the real one.
    for i in 0..MAX_OFFERS_PER_NICK {
        let body = format!("{i} 10000 100000000 0 500");
        handle.deliver_private(&maker, "J5taker", "tr0absoffer", &body, "a");
    }
    for _ in 0..2 {
        let real = "99 10000 100000000 0 500";
        handle.deliver_private(&maker, "J5taker", "sw0absoffer", real, "a");
    }
    let usable = |offer: &Offer| (offer.offer_type.pit == Pit::Sw0).then_some(0);
    let book = fetch_orderbook_for(&mut channel, "regtest", Duration::from_millis(300), usable)
        .await
        .unwrap();
    assert_eq!(book.offers.len(), 1, "{:?}", book.offers);
    assert_eq!(book.offers[0].1.oid, 99);
    assert!(book.route(maker.nick()).is_some());
}

#[tokio::test]
async fn an_older_dearer_offer_delivered_first_does_not_replace_the_real_one() {
    use vortex_ng_channel::testing::mock_channel;
    use vortex_ng_core::nick::NickIdentity;
    use vortex_ng_core::offer::CjFee;

    let (dear, cheap) = ("0 10000 100000000 0 900", "0 10000 100000000 0 500");
    for order in [[dear, cheap], [cheap, dear]] {
        let (mut channel, handle) = mock_channel("J5taker", false);
        let maker = NickIdentity::generate();
        for body in order {
            handle.deliver_private(&maker, "J5taker", "sw0absoffer", body, "a");
        }
        let cost = |offer: &Offer| offer.fee_for(100_000);
        let book = fetch_orderbook_for(&mut channel, "regtest", Duration::from_millis(200), cost)
            .await
            .unwrap();
        assert_eq!(book.offers.len(), 1, "{:?}", book.offers);
        assert_eq!(book.offers[0].1.cjfee, CjFee::Absolute(500));
    }
}

#[tokio::test]
async fn a_replayed_offer_does_not_cost_a_maker_its_bond_or_its_route() {
    use vortex_ng_channel::set::ChannelSet;
    use vortex_ng_channel::testing::mock_channel;
    use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
    use vortex_ng_core::bond::BondTemplate;
    use vortex_ng_core::nick::NickIdentity;

    let secp = Secp256k1::new();
    let key = SecretKey::from_slice(&[7; 32]).unwrap();
    let outpoint = OutPoint {
        txid: Txid::from_byte_array([9; 32]),
        vout: 0,
    };
    let bond = BondTemplate::new(&secp, &key, outpoint, 1_893_456_000, 300);
    let (a, on_a) = mock_channel("J5takerOnA", false);
    let (b, on_b) = mock_channel("J5takerOnB", false);
    let mut set = ChannelSet::new(vec![Box::new(a), Box::new(b)]).unwrap();
    let maker = NickIdentity::generate();
    let line = |taker: &str| {
        let proof = bond.proof(&secp, taker, maker.nick()).to_base64().unwrap();
        format!("0 10000 100000000 0 500!tbond {proof}")
    };
    // Its answer to somebody else, delivered first on channel A, even relabelled as a `!fill`.
    on_a.deliver_private(&maker, "J5takerOnA", "fill", &line("J5someoneElse"), "a");
    on_a.deliver_private(
        &maker,
        "J5takerOnA",
        "sw0absoffer",
        &line("J5someoneElse"),
        "a",
    );
    // Its real answer, on channel B.
    let (later, real_line) = (on_b.clone(), line("J5takerOnB"));
    let late_maker = maker.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        later.deliver_private(&late_maker, "J5takerOnB", "sw0absoffer", &real_line, "b");
    });
    let book = fetch_orderbook(&mut set, "regtest", Duration::from_millis(400))
        .await
        .unwrap();
    assert_eq!(book.offers.len(), 1, "the replay's offer is gone");
    assert_eq!(set.channel_of(book.route(maker.nick()).unwrap()), 1);
    let kept = BondProof::from_base64(&book.proofs[maker.nick()]).unwrap();
    assert!(
        kept.verify_signatures(&secp, "J5takerOnB", maker.nick())
            .is_ok(),
        "the proof made out to us"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_of_nicks_does_not_push_out_a_real_bond() {
    use vortex_ng_channel::testing::mock_channel;
    use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
    use vortex_ng_core::bond::BondTemplate;
    use vortex_ng_core::nick::NickIdentity;

    let secp = Secp256k1::new();
    let bond = |byte: u8| {
        let key = SecretKey::from_slice(&[byte; 32]).unwrap();
        let outpoint = OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout: 0,
        };
        BondTemplate::new(&secp, &key, outpoint, 1_893_456_000, 300)
    };
    let line = |maker: &NickIdentity, template: &BondTemplate| {
        let proof = template.proof(&secp, "J5taker", maker.nick());
        format!(
            "0 10000 100000000 0 500!tbond {}",
            proof.to_base64().unwrap()
        )
    };
    let (mut channel, handle) = mock_channel("J5taker", false);
    // A maker with a real bond answers first, and another one once the flood has filled the places. Every nick
    // of the flood shows a proof of its own: signed, made out to us, and backed by nothing.
    let (early, late) = (NickIdentity::generate(), NickIdentity::generate());
    let (early_bond, late_bond, nothing) = (bond(1), bond(2), bond(3));
    handle.deliver_private(
        &early,
        "J5taker",
        "sw0absoffer",
        &line(&early, &early_bond),
        "a",
    );
    // Enough nicks after the places run out to use up the lookups allowed.
    for i in 0..2 * MAX_ANSWERING_NICKS + 100 {
        if i == MAX_ANSWERING_NICKS + 500 {
            handle.deliver_private(
                &late,
                "J5taker",
                "sw0absoffer",
                &line(&late, &late_bond),
                "a",
            );
        }
        let sybil = NickIdentity::generate();
        handle.deliver_private(
            &sybil,
            "J5taker",
            "sw0absoffer",
            &line(&sybil, &nothing),
            "a",
        );
    }
    // The gathering ends with the last line, however long a busy machine takes to check them all.
    handle.close();
    let bonded = [early.nick().to_string(), late.nick().to_string()];
    let mut asked = 0usize;
    let book = fetch_orderbook_with_bonds(
        &mut channel,
        "regtest",
        Duration::from_secs(300),
        |_| Some(0),
        |maker, _proof, us| {
            asked += 1;
            assert_eq!(us, "J5taker");
            let n = bonded.iter().position(|nick| nick == maker)?;
            Some(numbered_bond(n, 1))
        },
    )
    .await
    .unwrap();
    // It did: had its time run out instead, some of the flood would still be there to read.
    let left = channel.receive(Duration::from_millis(100)).await;
    assert!(matches!(left, Next::Timeout), "{left:?} was not read");
    for nick in &bonded {
        assert!(book.proofs.contains_key(nick), "{nick} kept its place");
    }
    let makers: std::collections::HashSet<&String> =
        book.offers.iter().map(|(nick, _)| nick).collect();
    assert_eq!(makers.len(), MAX_ANSWERING_NICKS);
    // The chain was asked only after the places ran out, and no more than allowed.
    assert!(
        asked > MAX_ANSWERING_NICKS && asked <= MAX_BOND_LOOKUPS,
        "{asked}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_bond_shown_by_many_nicks_does_not_keep_out_another() {
    use vortex_ng_channel::testing::mock_channel;
    use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
    use vortex_ng_core::bond::BondTemplate;
    use vortex_ng_core::nick::NickIdentity;

    let secp = Secp256k1::new();
    let (mut channel, handle) = mock_channel("J5taker", false);
    let answer = |maker: &NickIdentity, bond: u8| {
        let key = SecretKey::from_slice(&[bond; 32]).unwrap();
        let outpoint = numbered_bond(bond.into(), 1).outpoint;
        let proof = BondTemplate::new(&secp, &key, outpoint, 1_893_456_000, 300)
            .proof(&secp, "J5taker", maker.nick())
            .to_base64()
            .unwrap();
        let line = format!("0 10000 100000000 0 500!tbond {proof}");
        handle.deliver_private(maker, "J5taker", "sw0absoffer", &line, "a");
    };
    // As many nicks as there are places answer first, all with the same real bond, then a maker with its own.
    for _ in 0..MAX_ANSWERING_NICKS {
        answer(&NickIdentity::generate(), 1);
    }
    let late = NickIdentity::generate();
    answer(&late, 2);
    handle.close();
    let mut asked = 0usize;
    let book = fetch_orderbook_with_bonds(
        &mut channel,
        "regtest",
        // The gathering ends with the last line, however long that takes in an unoptimised build.
        Duration::from_secs(300),
        |_| Some(0),
        |_, proof, _| {
            asked += 1;
            let outpoint = BondProof::from_base64(proof).unwrap().outpoint;
            Some(VerifiedBond { outpoint, value: 1 })
        },
    )
    .await
    .unwrap();
    assert!(book.proofs.contains_key(late.nick()), "it got no place");
    assert_eq!(asked, 2, "once per bond, not per nick");
}

/// A mock channel whose lines with `command` all wait until as many of them as `gate` has places have been asked
/// for: sent one after another, the first would wait for ever.
struct Together {
    channel: vortex_ng_channel::testing::MockChannel,
    command: &'static str,
    gate: Arc<tokio::sync::Barrier>,
}

impl Channel for Together {
    type Route = vortex_ng_channel::testing::MockRoute;

    fn nick(&self) -> &str {
        self.channel.nick()
    }

    fn authenticates(&self, route: &Self::Route) -> bool {
        self.channel.authenticates(route)
    }

    async fn listen(&self, offers: bool, public: bool) -> Result<(), ChannelError> {
        self.channel.listen(offers, public).await
    }

    async fn send_private(
        &self,
        route: &Self::Route,
        to: &str,
        command: &str,
        body: &str,
    ) -> Result<(), ChannelError> {
        if command == self.command {
            self.gate.wait().await;
        }
        self.channel.send_private(route, to, command, body).await
    }

    async fn ask_orderbook(&self) -> Result<(), ChannelError> {
        self.channel.ask_orderbook().await
    }

    async fn announce_offers(&self, pit: Pit, offers: &[Offer]) -> Result<(), ChannelError> {
        self.channel.announce_offers(pit, offers).await
    }

    async fn withdraw_offers(&self, pit: Pit) -> Result<(), ChannelError> {
        self.channel.withdraw_offers(pit).await
    }

    async fn publish_unlinked(&self, line: &str) -> Result<(), ChannelError> {
        self.channel.publish_unlinked(line).await
    }

    async fn receive(&mut self, wait: Duration) -> Next<Self::Route> {
        self.channel.receive(wait).await
    }

    async fn shutdown(&self) {
        self.channel.shutdown().await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fills_of_a_round_go_out_together() {
    use vortex_ng_channel::testing::{MockRoute, Sent, mock_channel};

    let (channel, handle) = mock_channel("J5taker", false);
    let client = Together {
        channel,
        command: "fill",
        gate: Arc::new(tokio::sync::Barrier::new(3)),
    };
    let nicks = ["J5makerA", "J5makerB", "J5makerC"];
    let peers: HashMap<String, MockRoute> = nicks
        .iter()
        .map(|nick| (nick.to_string(), MockRoute("a".into())))
        .collect();
    let fills: Vec<Outgoing> = nicks
        .iter()
        .map(|nick| Outgoing::Private {
            to: nick.to_string(),
            command: "fill".into(),
            body: "0 100000 ab P00".into(),
        })
        .collect();
    let chain = SharedChain(Arc::new(HashMap::new()));
    // Sent one at a time, the first waits for the other two, which never start.
    let unreached = tokio::time::timeout(
        Duration::from_secs(10),
        send_at_once(&client, &peers, &chain, fills),
    )
    .await
    .expect("every fill is asked for before any has gone");
    assert!(unreached.is_empty(), "{unreached:?}");
    let filled = handle
        .sent()
        .iter()
        .filter(|s| matches!(s, Sent::Private { command, .. } if command == "fill"))
        .count();
    assert_eq!(filled, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_transaction_of_a_round_goes_to_its_makers_together() {
    use vortex_ng_channel::testing::{Sent, mock_channel};
    use vortex_ng_core::nick::NickIdentity;

    let pit = Pit::Sw0;
    let mut utxos = HashMap::new();
    let (channel, handle) = mock_channel("J5taker", false);
    let mut makers = Vec::new();
    for i in 0..2u8 {
        let wallet = funded(
            pit,
            &format!("together{i}"),
            500_000,
            None,
            150 + i,
            &mut utxos,
        );
        let line = format!("{i} 10000 10000000 100 500");
        let offer = Offer::parse("sw0absoffer", &line).unwrap();
        let maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
        let identity = NickIdentity::generate();
        handle.deliver_private(&identity, "J5taker", "sw0absoffer", &line, "a");
        makers.push((identity, maker));
    }
    let mut taker_wallet = funded(pit, "together-taker", 600_000, None, 152, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        makers: 2,
        bondless_require_zero_fee: false,
        ..pit_config()
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let coins = vec![(utxo.outpoint, utxo.txout.clone())];
    let mut taker = Taker::new(cfg.clone(), 0, coins, podle, cj, change).unwrap();
    let mut client = Together {
        channel,
        command: "tx",
        gate: Arc::new(tokio::sync::Barrier::new(2)),
    };

    // The makers, driven by hand: each answers what the taker sent it.
    let driver = {
        let chain = chain.clone();
        tokio::spawn(async move {
            let mut seen = 0;
            loop {
                let sent = handle.sent();
                for line in &sent[seen..] {
                    let Sent::Private {
                        to, command, body, ..
                    } = line
                    else {
                        continue;
                    };
                    let asked = makers.iter_mut().find(|(who, _)| who.nick() == to);
                    let Some((identity, maker)) = asked else {
                        continue;
                    };
                    for cmd in parse_plaintext(&format!("!{command} {body}")).unwrap_or_default() {
                        for out in maker.handle("J5taker", cmd, &chain, unix_now()) {
                            if let Outgoing::Private { command, body, .. } = out {
                                handle.deliver_private(identity, "J5taker", &command, &body, "a");
                            }
                        }
                    }
                }
                seen = sent.len();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    let round = run_taker(
        &mut taker,
        &taker_wallet,
        &mut client,
        &chain,
        &cfg,
        Duration::from_secs(1),
        Instant::now() + Duration::from_secs(20),
    );
    // Sent one at a time, the first waits for the other, which never starts.
    let tx = tokio::time::timeout(Duration::from_secs(40), round)
        .await
        .expect("both are asked for before either has gone")
        .unwrap();
    driver.abort();
    assert_eq!(tx.input.len(), 3);
}

/// What `scripted_round` found.
struct Scripted {
    round: Result<Transaction, NodeError>,
    /// The `!auth` lines the taker sent on channel A.
    auths: usize,
}

/// A taker with one maker on two channels (A and B, a nick on each), a real maker answering on A, and mischief:
/// after the `!fill`, `junk_on_a` signed `!pubkey` lines of the maker's, from another exchange, reach the
/// taker on A as relayed, `junk_on_b` more on channel B, and then the maker's real answers, on route
/// `real_route` of channel A. With `strict` the taker answers first-hand keys only.
async fn scripted_round(
    strict: bool,
    junk_on_a: usize,
    junk_on_b: usize,
    real_route: &str,
) -> Scripted {
    use vortex_ng_channel::set::ChannelSet;
    use vortex_ng_channel::testing::{Sent, mock_channel};
    use vortex_ng_core::nick::NickIdentity;

    let pit = Pit::Sw0;
    let mut utxos = HashMap::new();
    let maker_wallet = funded(pit, "scripted-maker", 500_000, None, 140, &mut utxos);
    let mut taker_wallet = funded(pit, "scripted-taker", 600_000, None, 141, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        makers: 1,
        bondless_require_zero_fee: false,
        ..pit_config()
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap();
    if strict {
        taker = taker.require_first_hand();
    }
    let (a, on_a) = mock_channel("J5takerOnA", false);
    let (b, on_b) = mock_channel("J5takerOnB", false);
    let mut client = ChannelSet::new(vec![Box::new(a), Box::new(b)]).unwrap();
    let identity = NickIdentity::generate();
    on_a.deliver_private(
        &identity,
        "J5takerOnA",
        "sw0absoffer",
        "0 10000 10000000 100 500",
        "a",
    );

    // The maker, driven by hand: it answers what the taker sent it on A.
    let driver = {
        let (on_a, on_b, identity, chain) =
            (on_a.clone(), on_b.clone(), identity.clone(), chain.clone());
        let real_route = real_route.to_string();
        let offer = Offer::parse("sw0absoffer", "0 10000 10000000 100 500").unwrap();
        let mut maker = Maker::new(MakerConfig::new(vec![offer]), maker_wallet).unwrap();
        tokio::spawn(async move {
            let mut seen = 0;
            loop {
                let sent = on_a.sent();
                for line in &sent[seen..] {
                    let Sent::Private {
                        to, command, body, ..
                    } = line
                    else {
                        continue;
                    };
                    if to != identity.nick() {
                        continue;
                    }
                    if command == "fill" {
                        for _ in 0..junk_on_a {
                            let key = vortex_ng_core::nacl::NaclKeypair::generate().public_hex();
                            on_a.deliver_private(&identity, "J5takerOnA", "pubkey", &key, "a");
                        }
                        for _ in 0..junk_on_b {
                            let key = vortex_ng_core::nacl::NaclKeypair::generate().public_hex();
                            on_b.deliver_private(&identity, "J5takerOnB", "pubkey", &key, "b");
                        }
                    }
                    for cmd in parse_plaintext(&format!("!{command} {body}")).unwrap_or_default() {
                        for out in maker.handle("J5takerOnA", cmd, &chain, unix_now()) {
                            if let Outgoing::Private { command, body, .. } = out {
                                on_a.deliver_private(
                                    &identity,
                                    "J5takerOnA",
                                    &command,
                                    &body,
                                    &real_route,
                                );
                            }
                        }
                    }
                }
                seen = sent.len();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    let round = run_taker(
        &mut taker,
        &taker_wallet,
        &mut client,
        &chain,
        &cfg,
        Duration::from_secs(1),
        Instant::now() + Duration::from_secs(20),
    )
    .await;
    driver.abort();
    let auths = on_a
        .sent()
        .iter()
        .filter(|s| matches!(s, Sent::Private { command, .. } if command == "auth"))
        .count();
    Scripted { round, auths }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_makers_signed_lines_on_another_channel_than_its_fill_are_not_answered() {
    // Keys harvested from the maker, delivered on channel B, where our `!fill` never went: no `!auth` is
    // encrypted to any of them, and the round on A completes.
    let found = scripted_round(false, 0, 5, "a").await;
    let tx = found.round.expect("the round completes");
    assert_eq!(tx.input.len(), 2);
    assert_eq!(found.auths, 1, "one `!auth`, to the maker's own key");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_makers_first_hand_key_is_answered_after_a_flood_of_relayed_ones() {
    // More relayed keys than the taker will answer come first; the maker's own, on a direct route, is heard.
    let found = scripted_round(false, MAX_PUBKEY_CANDIDATES + 4, 0, "direct").await;
    let tx = found.round.expect("the round completes");
    assert_eq!(tx.input.len(), 2);
    assert_eq!(found.auths, MAX_PUBKEY_CANDIDATES + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_strict_taker_sends_its_auth_to_first_hand_keys_only() {
    let found = scripted_round(true, 3, 0, "direct").await;
    let tx = found.round.expect("the round completes");
    assert_eq!(tx.input.len(), 2);
    assert_eq!(found.auths, 1, "none of the relayed keys was answered");
    // Its maker answered through a relay only: nothing is first-hand, and nothing is answered.
    let silent = scripted_round(true, 0, 0, "a").await;
    assert!(silent.round.is_err());
    assert_eq!(silent.auths, 0);
}

/// A chain that does not say how high it is, as a node that is away while the makers are chosen.
struct NoTip(SharedChain);

impl ChainLookup for NoTip {
    fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
        self.0.utxo(outpoint)
    }
    fn tip_height(&self) -> Result<u32, String> {
        Err("the node is away".into())
    }
    fn block_time(&self, height: u32) -> Result<u32, String> {
        self.0.block_time(height)
    }
}

/// Counts how often a round came to the point of filling its makers.
#[derive(Default)]
struct Fills(usize);

impl RoundSteps for Fills {
    fn before_fill(&mut self) -> Result<(), String> {
        self.0 += 1;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_round_leaves_out_the_makers_it_is_told_to_avoid() {
    // Three bonded makers offer. One is avoided by its nick, another by its bond (as a maker with a new nick
    // would show the same bond); the round must go to the third, and report it with its bond.
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let pit = Pit::Tr0;
    let mut utxos = HashMap::new();
    let maker_wallets: Vec<PitWallet> = (0..3)
        .map(|i| {
            let bond = Some(1_000_000 + u64::from(i));
            funded(pit, &format!("maker{i}"), 500_000, bond, 10 + i, &mut utxos)
        })
        .collect();
    let maker_bonds: Vec<OutPoint> = maker_wallets
        .iter()
        .map(|wallet| wallet.bonds()[0].outpoint)
        .collect();
    let mut taker_wallet = funded(pit, "taker", 600_000, None, 20, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let until = Instant::now() + Duration::from_secs(60);
    let mut maker_nicks = Vec::new();
    let mut handles = Vec::new();
    for (i, wallet) in maker_wallets.into_iter().enumerate() {
        let (chain, url) = (chain.clone(), url.clone());
        let keys = NickKeys::generate();
        maker_nicks.push(keys.nick().to_string());
        handles.push(tokio::spawn(async move {
            let offer =
                Offer::parse("tr0absoffer", &format!("{i} 10000 10000000 100 500")).unwrap();
            let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
            let mut client = NickClient::connect(keys, "regtest", &[url], None, CONNECT_TIMEOUT)
                .await
                .unwrap();
            run_maker(&mut maker, &mut client, &chain, "regtest", until).await
        }));
    }
    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        network: Network::Regtest,
        amount: AMOUNT,
        makers: 1,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 2_500,
        max_maker_utxos: 20,
        bondless_makers_allowance: vortex_ng_taker::DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: Default::default(),
    };
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap();
    let mut client = NickClient::connect(
        NickKeys::generate(),
        "regtest",
        std::slice::from_ref(&url),
        None,
        CONNECT_TIMEOUT,
    )
    .await
    .unwrap();
    // Two avoided by nick, the third by its bond, while the node cannot say whether that bond is real: it is left
    // out all the same. Nobody is left to fill, so the round ends before the step that uses its commitment.
    let mut other = NickClient::connect(
        NickKeys::generate(),
        "regtest",
        std::slice::from_ref(&url),
        None,
        CONNECT_TIMEOUT,
    )
    .await
    .unwrap();
    let none_left = Avoid {
        nicks: HashSet::from([maker_nicks[0].clone(), maker_nicks[2].clone()]),
        bonds: HashSet::from([maker_bonds[1]]),
    };
    let any_fee = TakerConfig {
        bondless_require_zero_fee: false,
        ..cfg.clone()
    };
    let mut fills = Fills::default();
    let refused = run_taker_with(
        &mut taker,
        &taker_wallet,
        &mut other,
        &NoTip(chain.clone()),
        &any_fee,
        Duration::from_secs(3),
        until,
        &none_left,
        &mut fills,
    )
    .await;
    assert!(
        matches!(&refused, Err(NodeError::Taker(TakerError::Funds(why))) if why.contains("not enough")),
        "{refused:?}"
    );
    assert_eq!(fills.0, 0);

    let avoid = Avoid {
        nicks: HashSet::from([maker_nicks[0].clone()]),
        bonds: HashSet::from([maker_bonds[1]]),
    };
    let (tx, used) = run_taker_with(
        &mut taker,
        &taker_wallet,
        &mut client,
        &chain,
        &cfg,
        Duration::from_secs(3),
        until,
        &avoid,
        &mut fills,
    )
    .await
    .unwrap();
    assert_eq!(fills.0, 1);
    assert_eq!(
        used,
        vec![UsedMaker {
            nick: maker_nicks[2].clone(),
            bond: Some(maker_bonds[2]),
        }]
    );
    assert_eq!(tx.input.len(), 2, "the taker's coin and the third maker's");
    for handle in handles {
        handle.abort();
    }
}

/// Keeps the transactions it is shown before the taker signs, and lets the round go on or not.
struct Watch {
    seen: Vec<Transaction>,
    passes: bool,
}

impl RoundSteps for Watch {
    fn before_signing(&mut self, tx: &Transaction, prevouts: &[TxOut]) -> Result<(), String> {
        assert_eq!(prevouts.len(), tx.input.len());
        assert!(
            tx.input.iter().all(|i| i.witness.is_empty()),
            "nothing signed yet"
        );
        self.seen.push(tx.clone());
        if self.passes {
            Ok(())
        } else {
            Err("the peer never signed".to_string())
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_taker_signs_only_after_the_step_before_signing_has_passed() {
    // The step a channel's funding_signed waits in. First it fails: the round ends with nothing of the
    // taker's signed. Then, with a fresh commitment, it passes: it saw the whole unsigned transaction paying
    // the taker's output, before any signature of the taker's.
    let relay = mock_relay().await;
    let url = relay.url().await.to_string();
    let pit = Pit::Tr0;
    let mut utxos = HashMap::new();
    let maker_wallets: Vec<PitWallet> = (0..2)
        .map(|i| {
            let bond = Some(1_000_000 + u64::from(i));
            funded(pit, &format!("maker{i}"), 500_000, bond, 10 + i, &mut utxos)
        })
        .collect();
    let mut taker_wallet = funded(pit, "taker", 600_000, None, 20, &mut utxos);
    let chain = SharedChain(Arc::new(utxos));
    let until = Instant::now() + Duration::from_secs(120);
    let mut handles = Vec::new();
    for (i, wallet) in maker_wallets.into_iter().enumerate() {
        let (chain, url) = (chain.clone(), url.clone());
        let keys = NickKeys::generate();
        handles.push(tokio::spawn(async move {
            let offer =
                Offer::parse("tr0absoffer", &format!("{i} 10000 10000000 100 500")).unwrap();
            let mut maker = Maker::new(MakerConfig::new(vec![offer]), wallet).unwrap();
            let mut client = NickClient::connect(keys, "regtest", &[url], None, CONNECT_TIMEOUT)
                .await
                .unwrap();
            run_maker(&mut maker, &mut client, &chain, "regtest", until).await
        }));
    }
    let cfg = TakerConfig {
        pit,
        network: Network::Regtest,
        amount: AMOUNT,
        makers: 2,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 2_500,
        max_maker_utxos: 20,
        bondless_makers_allowance: vortex_ng_taker::DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: Default::default(),
    };
    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    for (round, podle_index) in [("failing", 0u8), ("passing", 1)] {
        let podle = podle_for(&taker_wallet, 0, &utxo, podle_index).unwrap();
        let mut taker = Taker::new(
            cfg.clone(),
            0,
            vec![(utxo.outpoint, utxo.txout.clone())],
            podle,
            cj.clone(),
            change.clone(),
        )
        .unwrap();
        let mut client = NickClient::connect(
            NickKeys::generate(),
            "regtest",
            std::slice::from_ref(&url),
            None,
            CONNECT_TIMEOUT,
        )
        .await
        .unwrap();
        let mut step = Watch {
            seen: Vec::new(),
            passes: round == "passing",
        };
        let result = run_taker_with(
            &mut taker,
            &taker_wallet,
            &mut client,
            &chain,
            &cfg,
            Duration::from_secs(3),
            until,
            &Avoid::default(),
            &mut step,
        )
        .await;
        client.shutdown().await;
        let seen = step.seen;
        assert_eq!(seen.len(), 1, "{round}: the step ran once");
        assert!(
            seen[0]
                .output
                .iter()
                .any(|o| o.script_pubkey == cj && o.value.to_sat() == AMOUNT),
            "{round}: the step saw the taker's output"
        );
        match round {
            "failing" => assert!(
                matches!(result, Err(NodeError::BeforeSigning(ref why)) if why == "the peer never signed"),
                "{result:?}"
            ),
            _ => {
                let (tx, _) = result.unwrap();
                assert_eq!(
                    tx.compute_txid(),
                    seen[0].compute_txid(),
                    "the txid the step saw"
                );
                assert!(
                    tx.input.iter().all(|i| !i.witness.is_empty()),
                    "every input signed"
                );
            }
        }
    }
    for handle in handles {
        handle.abort();
    }
}
