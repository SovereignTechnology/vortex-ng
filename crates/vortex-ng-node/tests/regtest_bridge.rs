//! A taker that reaches the onion directory only through a bridge over Nostr (the onion bridge draft, #48)
//! completes a CoinJoin with a maker connected to the directory directly, against a real regtest node.
//!
//! The directory asks for nick authentication (JMP-0005), which the taker answers itself through the tunnel;
//! the bridge asks for proof of work on `open`. The maker charges a fee, so the taker chooses it only if its
//! bond proof, made out to the taker's nick and relayed through the bridge, verifies against the node. The
//! round's private lines cross the directory, so the directory must have seen the maker's answers to the
//! taker's nick, and the bridge must hold exactly one session while the round runs.
//!
//! Skipped unless `VORTEX_NG_REGTEST_RPC` and `VORTEX_NG_REGTEST_COOKIE` are set (`tools/itest/run.sh` sets
//! them). A test binary of its own: it mines blocks, and the other regtest tests count confirmations.

// A test harness: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nostr::prelude::Keys;
use nostr_sdk::prelude::MockRelay;
use vortex_ng_bridge::Limits;
use vortex_ng_bridge::announce::AnnouncedDirectory;
use vortex_ng_bridge::frame::Admission;
use vortex_ng_bridge::service::{Bridge, BridgeConfig, Timeouts};
use vortex_ng_bridge::tunnel::BridgeTunnel;
use vortex_ng_chain::{Auth, CoreRpc};
use vortex_ng_channel::Channel;
use vortex_ng_channel::set::{ChannelSet, DynChannel};
use vortex_ng_channel::socks::Outbound;
use vortex_ng_core::bitcoin::{Amount, Network, OutPoint};
use vortex_ng_core::nick::NickIdentity;
use vortex_ng_core::offer::Pit;
use vortex_ng_maker::{Maker, MakerConfig};
use vortex_ng_node::{MakerReport, MakerService, OfferFee, OfferPolicy, run_taker, serve_maker};
use vortex_ng_onion::testing::TestDirectory;
use vortex_ng_onion::{OnionChannel, OnionConfig, PeerPolicy, Serve, Tunnel};
use vortex_ng_taker::{DEFAULT_BONDLESS_ALLOWANCE, Taker, TakerConfig, podle_for};
use vortex_ng_wallet::{MIXDEPTHS, PitWallet, Seed};

const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const AMOUNT: u64 = 1_000_000;
const CJFEE: u64 = 500;
const TXFEE: u64 = 100;
/// The bond timelock: timenumber 120, January 2030.
const BOND_TIMENUMBER: u32 = 120;
/// How often the maker brings its wallet to the tip and sizes its offer.
const UPKEEP: Duration = Duration::from_secs(1);
/// The work the bridge asks for each session.
const POW_BITS: u8 = 8;

fn wallet(who: &str) -> PitWallet {
    let seed = Seed::from_mnemonic(WORDS, &format!("bridge-{who}"), Network::Regtest).unwrap();
    PitWallet::new(&seed, Pit::Sw0).unwrap()
}

fn total(wallet: &PitWallet) -> Amount {
    (0..MIXDEPTHS)
        .map(|m| wallet.confirmed_balance(m).unwrap())
        .sum()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bridged_taker_confirms_a_round_with_a_maker_on_the_directory() {
    let (Ok(url), Ok(cookie)) = (
        std::env::var("VORTEX_NG_REGTEST_RPC"),
        std::env::var("VORTEX_NG_REGTEST_COOKIE"),
    ) else {
        println!(
            "skipped: set VORTEX_NG_REGTEST_RPC and VORTEX_NG_REGTEST_COOKIE (tools/itest/run.sh)"
        );
        return;
    };
    let cookie = PathBuf::from(cookie);
    let connect = || {
        CoreRpc::new(
            &url,
            &Auth::CookieFile(cookie.clone()),
            Duration::from_secs(60),
        )
        .unwrap()
    };
    let rpc = connect();
    assert_eq!(rpc.network().unwrap(), Network::Regtest, "regtest only");
    let birthday = rpc.tip_height().unwrap();

    // Fund: the maker's coin and bond, the taker's coin, then 100 blocks to mature them.
    let mut maker_wallet = wallet("maker");
    rpc.generate_to_address(1, &maker_wallet.next_receive_address(0).unwrap())
        .unwrap();
    rpc.generate_to_address(1, &maker_wallet.bond_address(BOND_TIMENUMBER).unwrap())
        .unwrap();
    let mut taker_wallet = wallet("taker");
    rpc.generate_to_address(1, &taker_wallet.next_receive_address(0).unwrap())
        .unwrap();
    let sink = wallet("sink").next_receive_address(0).unwrap();
    rpc.generate_to_address(100, &sink).unwrap();
    maker_wallet.sync(&rpc, birthday).unwrap();
    assert_eq!(maker_wallet.bonds().len(), 1);
    let before = total(&maker_wallet);
    taker_wallet.sync(&rpc, birthday).unwrap();

    // The directory (with nick authentication), a relay, and a bridge to the directory over that relay.
    let directory = TestDirectory::start("regtest", Some("test-directory:5222")).await;
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let here = directory.directory();
    let bridge = Bridge::start(BridgeConfig {
        keys: Keys::generate(),
        network: "regtest".into(),
        relays: vec![relay_url],
        directories: vec![AnnouncedDirectory {
            location: format!("{}:{}", here.host, here.port),
            id: here.id.clone(),
        }],
        admission: Admission::Pow(POW_BITS),
        tokens: None,
        limits: Limits::default(),
        relay_outbound: Outbound::Direct,
        directory_outbound: Outbound::Direct,
        timeouts: Timeouts::default(),
    })
    .await
    .unwrap();
    let config = |tunnel: Option<Arc<dyn Tunnel>>| OnionConfig {
        directories: vec![directory.directory()],
        network: "regtest".into(),
        timeout: Duration::from_secs(30),
        peers: PeerPolicy::Relay,
        serve: Serve::None,
        tunnel,
    };

    // The maker, on the directory directly.
    let identity = NickIdentity::generate();
    let maker_channel: Box<dyn DynChannel> = Box::new(
        OnionChannel::connect(identity.clone(), config(None), &Outbound::Direct)
            .await
            .unwrap(),
    );
    let mut maker_set = ChannelSet::new(vec![maker_channel]).unwrap();
    let maker_nick = maker_set.nick().to_string();
    let mut maker = Maker::new(MakerConfig::new(Vec::new()), maker_wallet).unwrap();
    let service = MakerService {
        policy: OfferPolicy {
            fee: OfferFee::Absolute(CJFEE),
            txfee: TXFEE,
            min_size: 100_000,
            max_size: None,
        },
        birthday,
        upkeep: UPKEEP,
    };
    let offering = AtomicBool::new(false);
    let mut report = |report: MakerReport| match report {
        MakerReport::Offering { offer: Some(_), .. } => offering.store(true, Ordering::SeqCst),
        MakerReport::Offering { offer: None, .. } => {}
        MakerReport::Trouble(why) => eprintln!("maker upkeep: {why}"),
    };
    let until = Instant::now() + Duration::from_secs(300);
    let maker_rpc = connect();
    let serving = serve_maker(
        &mut maker,
        &mut maker_set,
        &maker_rpc,
        "regtest",
        &service,
        Some(until),
        &mut report,
    );

    let round = async {
        let ready = Instant::now() + Duration::from_secs(30);
        while !(offering.load(Ordering::SeqCst) && directory.nicks().contains(&maker_nick)) {
            assert!(Instant::now() < ready, "the maker did not come up");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // The taker: its only way to the directory is the bridge.
        let tunnel = BridgeTunnel::new(
            bridge.announcement(),
            Outbound::Direct,
            POW_BITS,
            Duration::from_secs(20),
        );
        let taker_channel: Box<dyn DynChannel> = Box::new(
            OnionChannel::connect(
                NickIdentity::generate(),
                config(Some(Arc::new(tunnel))),
                &Outbound::Direct,
            )
            .await
            .unwrap(),
        );
        let mut set = ChannelSet::new(vec![taker_channel]).unwrap();
        let taker_nick = set.nick().to_string();
        assert!(directory.verified().contains(&taker_nick));
        assert_eq!(bridge.sessions(), 1);

        let utxo = taker_wallet.utxos(0).unwrap().remove(0);
        let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
        let cfg = TakerConfig {
            pit: Pit::Sw0,
            network: Network::Regtest,
            amount: AMOUNT,
            makers: 1,
            max_cjfee: 1_000,
            fee_rate_sat_per_kwu: 2_500,
            max_maker_utxos: 20,
            bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
            // The maker charges a fee: it is chosen only if its bond proof verifies.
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
            &rpc,
            &cfg,
            Duration::from_secs(20),
            until,
        )
        .await
        .unwrap_or_else(|e| panic!("the bridged round failed: {e}"));
        set.shutdown().await;

        rpc.test_accept(&tx)
            .unwrap()
            .unwrap_or_else(|why| panic!("the node refuses the CoinJoin: {why}"));
        let txid = rpc.broadcast(&tx).unwrap();
        rpc.generate_to_address(1, &sink).unwrap();
        for vout in 0..tx.output.len() as u32 {
            let out = rpc
                .utxo(&OutPoint { txid, vout })
                .unwrap()
                .expect("confirmed output");
            assert_eq!(out.confirmations, 1);
        }
        assert_eq!(tx.input.len(), 2);
        assert_eq!(
            tx.output
                .iter()
                .filter(|o| o.value.to_sat() == AMOUNT)
                .count(),
            2
        );
        taker_wallet.sync(&rpc, birthday).unwrap();
        assert_eq!(
            taker_wallet.confirmed_balance(1).unwrap(),
            Amount::from_sat(AMOUNT)
        );
        // The maker's answers crossed the directory to the taker's nick, which only the bridge carried.
        assert!(directory.received().iter().any(|(from, kind, line)| {
            *from == maker_nick
                && *kind == vortex_ng_onion::wire::PRIVMSG
                && line.starts_with(&format!("{maker_nick}!{taker_nick}!"))
        }));
        println!(
            "CoinJoin {txid} confirmed: the taker reached the directory only through the bridge"
        );
        tokio::time::sleep(UPKEEP * 3).await;
    };
    tokio::select! {
        stopped = serving => panic!("the maker stopped: {stopped:?}"),
        () = round => {}
    }
    maker_set.shutdown().await;
    for _ in 0..100 {
        if bridge.sessions() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        bridge.sessions(),
        0,
        "the bridge closed the taker's session"
    );

    let mut restored = wallet("maker");
    restored.sync(&rpc, birthday).unwrap();
    assert_eq!(
        total(&restored),
        before + Amount::from_sat(CJFEE - TXFEE),
        "the maker's coins, plus its fee, less its mining-fee share"
    );
}
