//! Whole CoinJoins in memory: a vortex-ng taker and two vortex-ng makers exchange the real protocol
//! messages (commands, NaCl, PoDLE, `!ioauth`, `!tx`, `!sig`) over a fake chain, in every pit.

use std::collections::{HashMap, VecDeque};

use vortex_ng_chain::Utxo;
use vortex_ng_core::bitcoin::block::{Header, Version as BlockVersion};
use vortex_ng_core::bitcoin::blockdata::constants::genesis_block;
use vortex_ng_core::bitcoin::hashes::Hash;
use vortex_ng_core::bitcoin::{Block, BlockHash, CompactTarget, TxMerkleNode, Txid, absolute};
use vortex_ng_core::command::{ENCRYPTED, parse_plaintext};
use vortex_ng_maker::{Maker, MakerConfig};
use vortex_ng_wallet::Seed;

use super::*;

const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const AMOUNT: u64 = 300_000;
const NOW: u64 = 1_800_000_000;

#[derive(Default)]
struct FakeChain {
    utxos: HashMap<OutPoint, Utxo>,
}

impl ChainLookup for FakeChain {
    fn utxo(&self, outpoint: &OutPoint) -> Result<Option<Utxo>, String> {
        Ok(self.utxos.get(outpoint).cloned())
    }
    fn tip_height(&self) -> Result<u32, String> {
        Ok(300)
    }
    fn block_time(&self, height: u32) -> Result<u32, String> {
        Ok(1_700_000_000 + height * 600)
    }
}

/// A wallet for `pit` (seed passphrase `who`) with one confirmed UTXO of `value` in mixdepth 0, also
/// registered in `chain`.
fn funded(pit: Pit, who: &str, value: u64, salt: u8, chain: &mut FakeChain) -> PitWallet {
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
                txid: Txid::from_byte_array([salt; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey: address.script_pubkey(),
        }],
    };
    let genesis = genesis_block(Network::Regtest);
    let block = Block {
        header: Header {
            version: BlockVersion::TWO,
            prev_blockhash: genesis.block_hash(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: genesis.header.time + 600,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: u32::from(salt),
        },
        txdata: vec![funding.clone()],
    };
    wallet.apply_block(&block, 1).unwrap();
    chain.utxos.insert(
        OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        },
        Utxo {
            value: Amount::from_sat(value),
            script_pubkey: address.script_pubkey(),
            confirmations: 10,
            coinbase: false,
        },
    );
    let _ = BlockHash::all_zeros();
    wallet
}

fn to_command(command: &str, body: &str) -> Command {
    if ENCRYPTED.contains(&command) {
        Command::Encrypted {
            name: command.into(),
            ciphertext: body.into(),
        }
    } else {
        parse_plaintext(&format!("!{command} {body}"))
            .unwrap()
            .remove(0)
    }
}

fn offer(pit: Pit, oid: u64) -> Offer {
    offer_with(pit, oid, 100)
}

/// A maker's offer charging 500 sat and giving `txfee` toward the mining fee.
fn offer_with(pit: Pit, oid: u64, txfee: u64) -> Offer {
    Offer::parse(
        &format!("{}absoffer", pit.prefix()),
        &format!("{oid} 10000 10000000 {txfee} 500"),
    )
    .unwrap()
}

/// Run one CoinJoin in `pit`; returns the final transaction and the taker's wallet.
/// Whether a reply is the maker's fixed refusal.
fn is_refusal(out: &Outgoing) -> bool {
    matches!(out, Outgoing::Private { command, .. } if command == "error")
}

/// Whether a reply to a repeated `!fill` from `taker` is the `!pubkey` the maker already gave it.
fn is_same_pubkey(out: &Outgoing, taker: &str, earlier: Option<&String>) -> bool {
    matches!(out, Outgoing::Private { to, command, body }
        if command == "pubkey" && to == taker && Some(body) == earlier)
}

/// A round between the taker and two makers. With `noisy`, the channel misbehaves as a directory or IRC
/// server may: every line arrives twice, every line seen so far is delivered again after each step, and every
/// line the taker sent also reaches the other maker. None of that may change the round. A maker may answer a
/// repeated `!fill` with the `!pubkey` it already sent (the taker may have moved to another connection).
fn coinjoin_with(pit: Pit, noisy: bool) -> (Transaction, PitWallet) {
    coinjoin_after(pit, noisy, 0, false)
}

/// As [`coinjoin_with`]. `stale_pubkeys` `!pubkey` lines of each maker from other exchanges (keys the round
/// does not use) reach the taker before anything else, relayed. With `first_hand` the makers' own lines come
/// first-hand, as on Nostr or a direct connection.
fn coinjoin_after(
    pit: Pit,
    noisy: bool,
    stale_pubkeys: usize,
    first_hand: bool,
) -> (Transaction, PitWallet) {
    let (tx, wallet, _) = coinjoin_full(pit, noisy, stale_pubkeys, first_hand, None);
    (tx, wallet)
}

/// As [`coinjoin_after`]; with `sweep: Some(bound)` the taker sweeps its coin ([`Taker::sweep`]) for at
/// most `bound`, the makers holding 1,000,000 sat each so that they cover it. Also returns the round's amount.
fn coinjoin_full(
    pit: Pit,
    noisy: bool,
    stale_pubkeys: usize,
    first_hand: bool,
    sweep: Option<u64>,
) -> (Transaction, PitWallet, u64) {
    let mut chain = FakeChain::default();
    let mut makers: BTreeMap<String, Maker> = BTreeMap::new();
    let maker_value = if sweep.is_some() { 1_000_000 } else { 500_000 };
    for (i, nick) in ["J5makerA", "J5makerB"].iter().enumerate() {
        let wallet = funded(pit, nick, maker_value, 10 + i as u8, &mut chain);
        makers.insert(
            nick.to_string(),
            Maker::new(MakerConfig::new(vec![offer(pit, i as u64)]), wallet).unwrap(),
        );
    }
    let mut taker_wallet = funded(pit, "taker", 600_000, 20, &mut chain);
    let utxo = taker_wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&taker_wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        pit,
        network: Network::Regtest,
        amount: sweep.unwrap_or(AMOUNT),
        makers: 2,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 2_500,
        max_maker_utxos: 20,
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: false,
        bond_params: BondValueParams::default(),
    };
    let offers: Vec<(String, Offer)> = makers
        .iter()
        .map(|(n, m)| {
            (
                n.clone(),
                offer(m.pit(), if n == "J5makerA" { 0 } else { 1 }),
            )
        })
        .collect();
    let chosen = select_makers(&offers, &HashMap::new(), &cfg);
    assert_eq!(chosen.len(), 2);
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg,
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        cj,
        change,
    )
    .unwrap();
    if sweep.is_some() {
        taker = taker.sweep();
    }

    let mut queue: VecDeque<(String, Outgoing)> = taker
        .start(chosen)
        .unwrap()
        .into_iter()
        .map(|o| ("J5taker".to_string(), o))
        .collect();
    let mut stale: std::collections::HashSet<String> = std::collections::HashSet::new();
    for _ in 0..stale_pubkeys {
        for nick in makers.keys() {
            let body = vortex_ng_core::nacl::NaclKeypair::generate().public_hex();
            stale.insert(body.clone());
            queue.push_front((
                nick.clone(),
                Outgoing::Private {
                    to: "J5taker".into(),
                    command: "pubkey".into(),
                    body,
                },
            ));
        }
    }
    let mut progress = Progress::Waiting;
    let mut seen: Vec<(String, String, String, String)> = Vec::new();
    // Each maker's `!pubkey` of this round, as it first sent it.
    let mut pubkeys: BTreeMap<String, String> = BTreeMap::new();
    while let Some((from, message)) = queue.pop_front() {
        let Outgoing::Private { to, command, body } = message else {
            continue;
        };
        let cmd = to_command(&command, &body);
        if let Some(maker) = makers.get_mut(&to) {
            for out in maker.handle(&from, cmd, &chain, NOW) {
                if let Outgoing::Private { command, body, .. } = &out
                    && command == "pubkey"
                {
                    pubkeys.entry(to.clone()).or_insert_with(|| body.clone());
                }
                queue.push_back((to.clone(), out));
            }
        } else {
            assert_eq!(to, "J5taker");
            // The stale keys are what someone delivered again; the maker's own lines may be first-hand.
            let own = first_hand && !(command == "pubkey" && stale.contains(&body));
            let (outs, p) = taker.handle_from(&from, cmd, &chain, own).unwrap();
            progress = p;
            queue.extend(outs.into_iter().map(|o| ("J5taker".to_string(), o)));
        }
        if !noisy {
            continue;
        }
        seen.push((from, to, command, body));
        for (from, to, command, body) in &seen {
            let mut targets = vec![to.clone()];
            if from == "J5taker" {
                targets.extend(makers.keys().filter(|nick| *nick != to).cloned());
            }
            for target in targets {
                let cmd = to_command(command, body);
                if let Some(maker) = makers.get_mut(&target) {
                    // Nothing but a refusal of a fill that was never this maker's; the refusal goes nowhere
                    // the taker would act on (a driver drops a lone `!error` on such a channel). Its own fill,
                    // repeated, gets the same `!pubkey` again and nothing new.
                    let outs = maker.handle(from, cmd, &chain, NOW);
                    let repeat = command == "fill" && *to == target;
                    assert!(
                        outs.iter().all(|out| is_refusal(out)
                            || (repeat && is_same_pubkey(out, from, pubkeys.get(&target)))),
                        "{pit:?}: {target} answered a stray !{command}: {outs:?}"
                    );
                } else {
                    let (outs, p) = taker.handle(from, cmd, &chain).unwrap_or_else(|e| {
                        panic!("{pit:?}: a stray !{command} ended the round: {e}")
                    });
                    assert!(
                        outs.is_empty(),
                        "{pit:?}: the taker answered a stray !{command}"
                    );
                    assert_eq!(p, progress, "{pit:?}: a stray !{command} moved the round");
                }
            }
        }
    }
    assert_eq!(progress, Progress::MakersSigned, "{pit:?}");
    // Here a channel's funding_signed would be awaited; then the taker signs last.
    let tx = taker.finish(&taker_wallet).unwrap();
    taker_wallet.utxos(0).unwrap();
    let amount = taker.amount();
    (tx, taker_wallet, amount)
}

fn check(pit: Pit) {
    check_with(pit, false);
}

#[test]
fn a_pubkey_from_another_exchange_does_not_end_the_round() {
    // As many as leave room for the real key, which then still wins.
    for stale in [1, MAX_PUBKEY_CANDIDATES - 1] {
        let (tx, _) = coinjoin_after(Pit::Sw0, false, stale, false);
        assert_eq!(tx.input.len(), 3);
        assert!(tx.input.iter().all(|i| !i.witness.is_empty()));
    }
}

fn check_with(pit: Pit, noisy: bool) {
    let (tx, _) = coinjoin_with(pit, noisy);
    assert_eq!(tx.input.len(), 3);
    assert!(
        tx.input.iter().all(|i| !i.witness.is_empty()),
        "{pit:?}: every input signed"
    );
    let equal = tx
        .output
        .iter()
        .filter(|o| o.value.to_sat() == AMOUNT)
        .count();
    assert_eq!(equal, 3, "{pit:?}: three equal outputs");
    // Each maker's change: 500,000 - 300,000 - txfee 100 + cjfee 500.
    assert_eq!(
        tx.output
            .iter()
            .filter(|o| o.value.to_sat() == 200_400)
            .count(),
        2,
        "{pit:?}"
    );
    let total_in = 500_000 * 2 + 600_000u64;
    let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    assert!(
        total_out < total_in && total_in - total_out < 10_000,
        "{pit:?}: fee {}",
        total_in - total_out
    );
    assert!(
        tx.output.iter().all(|o| in_family(pit, &o.script_pubkey)),
        "{pit:?}: one script family"
    );
}

#[test]
fn sw0_coinjoin_end_to_end() {
    check(Pit::Sw0);
}

#[test]
fn tr0_coinjoin_end_to_end() {
    check(Pit::Tr0);
}

#[test]
fn wsh0_coinjoin_end_to_end() {
    check(Pit::Wsh0);
}

#[test]
fn duplicated_and_replayed_lines_do_not_change_the_round() {
    for pit in [Pit::Sw0, Pit::Tr0, Pit::Wsh0] {
        check_with(pit, true);
    }
}

#[test]
fn a_maker_line_out_of_place_is_ignored() {
    // Garbage where a maker's encrypted lines go, before anything was asked of it: no error, nothing sent.
    let (taker, chain) = {
        let mut chain = FakeChain::default();
        let wallet = funded(Pit::Sw0, "taker", 600_000, 20, &mut chain);
        let utxo = wallet.utxos(0).unwrap().remove(0);
        let podle = podle_for(&wallet, 0, &utxo, 0).unwrap();
        let cj = wallet.peek_address(1, false, 0).unwrap().script_pubkey();
        let change = wallet.peek_address(0, true, 0).unwrap().script_pubkey();
        let cfg = choice_cfg(AMOUNT);
        let taker =
            Taker::new(cfg, 0, vec![(utxo.outpoint, utxo.txout)], podle, cj, change).unwrap();
        (taker, chain)
    };
    let mut taker = taker;
    let chosen = vec![
        ("J5makerA".to_string(), offer(Pit::Sw0, 0)),
        ("J5makerB".to_string(), offer(Pit::Sw0, 1)),
    ];
    assert_eq!(taker.start(chosen).unwrap().len(), 2);
    for (from, cmd) in [
        ("J5makerA", to_command("ioauth", "AAAA")),
        ("J5makerA", to_command("sig", "AAAA")),
        ("J5makerA", Command::Orderbook),
        ("J5stranger", to_command("pubkey", &"ab".repeat(32))),
    ] {
        let (outs, p) = taker.handle(from, cmd, &chain).unwrap();
        assert!(outs.is_empty() && p == Progress::Waiting);
    }
    // A maker's `!error` is still an error to the state machine; whether to pass it on is the driver's call.
    assert!(
        taker
            .handle("J5makerA", Command::Error("no".into()), &chain)
            .is_err()
    );
}

/// A taker and three makers (`J5makerA`, `B`, `C`), the `!fill`s queued and not yet delivered.
struct Round {
    chain: FakeChain,
    makers: BTreeMap<String, Maker>,
    taker: Taker,
    wallet: PitWallet,
    queue: VecDeque<(String, Outgoing)>,
}

const MAKER_C: &str = "J5makerC";

fn round_of_three(min_makers: usize) -> Round {
    round_with(min_makers, false)
}

/// With `twins`, `MAKER_C` runs `J5makerA`'s wallet, so the two declare the same coin and addresses.
fn round_with(min_makers: usize, twins: bool) -> Round {
    let pit = Pit::Sw0;
    let mut chain = FakeChain::default();
    let mut makers = BTreeMap::new();
    let mut chosen = Vec::new();
    for (i, nick) in ["J5makerA", "J5makerB", MAKER_C].iter().enumerate() {
        let (who, salt) = if twins && *nick == MAKER_C {
            ("J5makerA", 10)
        } else {
            (*nick, 10 + i as u8)
        };
        let wallet = funded(pit, who, 500_000, salt, &mut chain);
        let maker = Maker::new(MakerConfig::new(vec![offer(pit, i as u64)]), wallet).unwrap();
        makers.insert(nick.to_string(), maker);
        chosen.push((nick.to_string(), offer(pit, i as u64)));
    }
    let mut wallet = funded(pit, "taker", 600_000, 20, &mut chain);
    let utxo = wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&wallet, 0, &utxo, 0).unwrap();
    let cfg = TakerConfig {
        makers: 3,
        ..choice_cfg(AMOUNT)
    };
    let cj = wallet.next_receive_address(1).unwrap().script_pubkey();
    let change = wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(cfg, 0, vec![(utxo.outpoint, utxo.txout)], podle, cj, change)
        .unwrap()
        .allow_fewer_makers(min_makers)
        .unwrap();
    let queue = taker
        .start(chosen)
        .unwrap()
        .into_iter()
        .map(|out| ("J5taker".to_string(), out))
        .collect();
    Round {
        chain,
        makers,
        taker,
        wallet,
        queue,
    }
}

impl Round {
    /// Carry every queued line and what it leads to, except lines to the makers in `silent`.
    fn carry(&mut self, silent: &[&str]) -> Result<Progress, TakerError> {
        let mut progress = Progress::Waiting;
        while let Some((from, message)) = self.queue.pop_front() {
            let Outgoing::Private { to, command, body } = message else {
                continue;
            };
            if silent.contains(&to.as_str()) {
                continue;
            }
            let cmd = to_command(&command, &body);
            if let Some(maker) = self.makers.get_mut(&to) {
                for out in maker.handle(&from, cmd, &self.chain, NOW) {
                    self.queue.push_back((to.clone(), out));
                }
            } else {
                let (outs, now) = self.taker.handle(&from, cmd, &self.chain)?;
                progress = now;
                self.queue
                    .extend(outs.into_iter().map(|o| ("J5taker".to_string(), o)));
            }
        }
        Ok(progress)
    }

    fn send(&mut self, outs: Vec<Outgoing>) {
        self.queue
            .extend(outs.into_iter().map(|o| ("J5taker".to_string(), o)));
    }

    /// Take the queued lines to `nick` out of the queue, to deliver late.
    fn hold(&mut self, nick: &str) -> Vec<(String, Outgoing)> {
        let (held, rest): (Vec<_>, Vec<_>) = self
            .queue
            .drain(..)
            .partition(|(_, out)| matches!(out, Outgoing::Private { to, .. } if to == nick));
        self.queue = rest.into();
        held
    }

    /// `MAKER_C` as a maker whose `!ioauth` decrypts and is nonsense: only it could have written that.
    fn bad_ioauth(&mut self) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        let key = vortex_ng_core::nacl::NaclKeypair::generate();
        let pubkey = to_command("pubkey", &key.public_hex());
        let (auth, _) = self.taker.handle(MAKER_C, pubkey, &self.chain).unwrap();
        assert_eq!(auth.len(), 1);
        let session = key.session(&self.taker.nacl.public_hex()).unwrap();
        let ioauth = Command::Encrypted {
            name: "ioauth".into(),
            ciphertext: session.encrypt("not an ioauth").unwrap(),
        };
        self.taker.handle(MAKER_C, ioauth, &self.chain)
    }

    /// The finished round has the taker and two makers in it, each with an equal output.
    fn assert_two_makers_signed(mut self) {
        assert_eq!(self.taker.makers_in_round(), 2);
        let tx = self.taker.finish(&self.wallet).unwrap();
        assert_eq!(tx.input.len(), 3);
        assert!(tx.input.iter().all(|i| !i.witness.is_empty()));
        let equal = tx
            .output
            .iter()
            .filter(|o| o.value.to_sat() == AMOUNT)
            .count();
        assert_eq!(equal, 3);
    }
}

#[test]
fn a_silent_maker_is_left_out_once_its_time_is_up() {
    let mut round = round_of_three(2);
    assert_eq!(round.carry(&[MAKER_C]).unwrap(), Progress::Waiting);
    let txs = round.taker.go_on_without_silent(&round.chain).unwrap();
    assert_eq!(txs.len(), 2, "one !tx for each maker that answered");
    round.send(txs);
    assert_eq!(round.carry(&[]).unwrap(), Progress::MakersSigned);
    round.assert_two_makers_signed();
}

#[test]
fn by_default_a_round_waits_for_every_maker() {
    let mut round = round_of_three(3);
    let late = round.hold(MAKER_C);
    assert_eq!(round.carry(&[]).unwrap(), Progress::Waiting);
    assert!(
        round
            .taker
            .go_on_without_silent(&round.chain)
            .unwrap()
            .is_empty()
    );
    assert_eq!(round.taker.makers_in_round(), 3);
    round.queue.extend(late);
    assert_eq!(round.carry(&[]).unwrap(), Progress::MakersSigned);
    let tx = round.taker.finish(&round.wallet).unwrap();
    assert_eq!(tx.input.len(), 4);
}

#[test]
fn too_few_answers_wait_for_a_late_one() {
    let mut round = round_of_three(2);
    let late_b = round.hold("J5makerB");
    let _never = round.hold(MAKER_C);
    assert_eq!(round.carry(&[]).unwrap(), Progress::Waiting);
    // One answer of the two needed: nobody is dropped yet.
    assert!(
        round
            .taker
            .go_on_without_silent(&round.chain)
            .unwrap()
            .is_empty()
    );
    assert_eq!(round.taker.makers_in_round(), 3);
    round.queue.extend(late_b);
    assert_eq!(round.carry(&[]).unwrap(), Progress::Waiting);
    let txs = round.taker.go_on_without_silent(&round.chain).unwrap();
    assert_eq!(txs.len(), 2);
    round.send(txs);
    assert_eq!(round.carry(&[]).unwrap(), Progress::MakersSigned);
    round.assert_two_makers_signed();
}

#[test]
fn a_round_with_too_few_answers_ends_when_the_others_wait_no_longer() {
    // Enough of them answered: they go on.
    let mut round = round_of_three(2);
    assert_eq!(round.carry(&[MAKER_C]).unwrap(), Progress::Waiting);
    let txs = round.taker.wait_no_longer(&round.chain).unwrap();
    assert_eq!(txs.len(), 2);
    // The transaction is out: it ends nothing any more.
    assert!(round.taker.wait_no_longer(&round.chain).unwrap().is_empty());
    round.send(txs);
    assert_eq!(round.carry(&[]).unwrap(), Progress::MakersSigned);
    round.assert_two_makers_signed();

    let mut round = round_of_three(3);
    assert_eq!(round.carry(&[MAKER_C]).unwrap(), Progress::Waiting);
    match round.taker.wait_no_longer(&round.chain) {
        Err(TakerError::Maker(nick, _)) => assert_eq!(nick, MAKER_C),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_maker_whose_ioauth_does_not_hold_up_is_left_out() {
    // It fails first: the others then finish the round.
    let mut round = round_of_three(2);
    let (outs, _) = round.bad_ioauth().unwrap();
    assert!(outs.is_empty());
    assert_eq!(round.taker.makers_in_round(), 2);
    assert_eq!(round.carry(&[MAKER_C]).unwrap(), Progress::MakersSigned);
    round.assert_two_makers_signed();

    // It fails last: dropping it is what lets the transaction go out.
    let mut round = round_of_three(2);
    assert_eq!(round.carry(&[MAKER_C]).unwrap(), Progress::Waiting);
    let (txs, _) = round.bad_ioauth().unwrap();
    assert_eq!(txs.len(), 2);
    round.send(txs);
    assert_eq!(round.carry(&[]).unwrap(), Progress::MakersSigned);
    round.assert_two_makers_signed();

    // Without room to lose it, the round ends and names it.
    let mut round = round_of_three(3);
    match round.bad_ioauth() {
        Err(TakerError::Maker(nick, _)) => assert_eq!(nick, MAKER_C),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_maker_with_a_mining_reward_too_young_to_be_spent_is_left_out() {
    let mut only = FakeChain::default();
    funded(Pit::Sw0, MAKER_C, 500_000, 12, &mut only);
    let coin = only.utxos.keys().next().unwrap();
    for (deep, stay) in [(COINBASE_MATURITY - 1, 2), (COINBASE_MATURITY, 3)] {
        let mut round = round_of_three(2);
        // It shows the coin all the same: on its own chain that is an ordinary one.
        let theirs = FakeChain {
            utxos: round.chain.utxos.clone(),
        };
        let reward = round.chain.utxos.get_mut(coin).unwrap();
        (reward.coinbase, reward.confirmations) = (true, deep);
        let mut maker = round.makers.remove(MAKER_C).unwrap();
        let mut said = Vec::new();
        let mut lines = round.hold(MAKER_C);
        while let Some((_, line)) = lines.pop() {
            let (command, body) = private(line);
            for answer in maker.handle("J5taker", to_command(&command, &body), &theirs, NOW) {
                // It also announces the commitment to everybody.
                let Outgoing::Private { command, body, .. } = answer else {
                    continue;
                };
                let line = to_command(&command, &body);
                said.push(command);
                let (more, _) = round.taker.handle(MAKER_C, line, &round.chain).unwrap();
                round.send(more);
            }
            lines.extend(round.hold(MAKER_C));
        }
        assert_eq!(said, ["pubkey", "ioauth"]);
        assert_eq!(round.taker.makers_in_round(), stay, "{deep} blocks deep");
    }
}

/// The command and the body of a private line.
fn private(line: Outgoing) -> (String, String) {
    let Outgoing::Private { command, body, .. } = line else {
        panic!("a public line")
    };
    (command, body)
}

#[test]
fn a_maker_that_says_error_is_left_out_and_not_heard_again() {
    let mut round = round_of_three(2);
    assert_eq!(round.carry(&[MAKER_C]).unwrap(), Progress::Waiting);
    let (txs, _) = round
        .taker
        .handle(MAKER_C, Command::Error("no".into()), &round.chain)
        .unwrap();
    assert_eq!(txs.len(), 2);
    let pubkey = to_command("pubkey", &"ab".repeat(32));
    let (outs, _) = round.taker.handle(MAKER_C, pubkey, &round.chain).unwrap();
    assert!(outs.is_empty(), "no !auth for a maker that left the round");
    round.send(txs);
    assert_eq!(round.carry(&[]).unwrap(), Progress::MakersSigned);
    round.assert_two_makers_signed();
}

#[test]
fn once_the_transaction_is_out_every_maker_in_it_is_needed() {
    let mut round = round_of_three(1);
    assert_eq!(round.carry(&[MAKER_C]).unwrap(), Progress::Waiting);
    assert_eq!(
        round
            .taker
            .go_on_without_silent(&round.chain)
            .unwrap()
            .len(),
        2
    );
    assert!(round.taker.unsigned_tx().is_some());
    let failed = round
        .taker
        .handle("J5makerA", Command::Error("no".into()), &round.chain);
    assert!(matches!(failed, Err(TakerError::Maker(..))), "{failed:?}");
    assert_eq!(round.taker.makers_in_round(), 2);
}

#[test]
fn two_makers_claiming_one_coin_both_leave() {
    // Which of them lied cannot be told, so neither stays: the first to claim a coin gains nothing.
    let mut round = round_with(1, true);
    assert_eq!(round.carry(&[]).unwrap(), Progress::MakersSigned);
    assert_eq!(round.taker.makers_in_round(), 1);
    let tx = round.taker.finish(&round.wallet).unwrap();
    assert_eq!(tx.input.len(), 2, "the taker and the one maker left");

    // Without room to lose both, the round ends.
    let mut round = round_with(2, true);
    assert!(matches!(round.carry(&[]), Err(TakerError::Maker(..))));
}

#[test]
fn a_line_the_maker_need_not_have_written_does_not_take_it_out() {
    let mut round = round_of_three(1);
    for cmd in [
        to_command("ioauth", "AAAA"),
        to_command("sig", "AAAA"),
        Command::Pubkey {
            nacl_pubkey: "not a key".into(),
            extensions: Vec::new(),
        },
    ] {
        let (outs, _) = round.taker.handle(MAKER_C, cmd, &round.chain).unwrap();
        assert!(outs.is_empty());
    }
    assert_eq!(round.taker.makers_in_round(), 3);
}

#[test]
fn the_floor_is_between_one_and_the_makers_asked_for() {
    let taker = |min| {
        let mut chain = FakeChain::default();
        let wallet = funded(Pit::Sw0, "taker", 600_000, 20, &mut chain);
        let utxo = wallet.utxos(0).unwrap().remove(0);
        let podle = podle_for(&wallet, 0, &utxo, 0).unwrap();
        let cj = wallet.peek_address(1, false, 0).unwrap().script_pubkey();
        let change = wallet.peek_address(0, true, 0).unwrap().script_pubkey();
        let cfg = TakerConfig {
            makers: 3,
            ..choice_cfg(AMOUNT)
        };
        Taker::new(cfg, 0, vec![(utxo.outpoint, utxo.txout)], podle, cj, change)
            .unwrap()
            .allow_fewer_makers(min)
    };
    assert!(taker(0).is_err());
    assert!(taker(1).is_ok());
    assert!(taker(3).is_ok());
    assert!(taker(4).is_err());
}

#[test]
fn maker_selection() {
    let cfg = TakerConfig {
        pit: Pit::Sw0,
        network: Network::Regtest,
        amount: 100_000,
        makers: 2,
        max_cjfee: 300,
        fee_rate_sat_per_kwu: 1_000,
        max_maker_utxos: 20,
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: false,
        bond_params: BondValueParams::default(),
    };
    let o = |cmd: &str, args: &str| Offer::parse(cmd, args).unwrap();
    let offers = vec![
        ("A".to_string(), o("sw0absoffer", "0 10000 1000000 0 250")),
        ("A".to_string(), o("sw0absoffer", "1 10000 1000000 0 200")), // A's cheaper offer
        ("B".to_string(), o("sw0reloffer", "0 10000 1000000 0 0.001")), // 100 sat
        ("C".to_string(), o("sw0absoffer", "0 10000 1000000 0 400")), // above max
        ("D".to_string(), o("tr0absoffer", "0 10000 1000000 0 1")),   // other pit
        ("E".to_string(), o("sw0absoffer", "0 200000 1000000 0 1")),  // amount below minsize
        ("F".to_string(), o("sw0absoffer", "0 10000 1000000 500 100")), // unprofitable for the maker
    ];
    let chosen = select_makers(&offers, &HashMap::new(), &cfg);
    let names: Vec<&str> = chosen.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["B", "A"]);
    assert_eq!(chosen[1].1.oid, 1);
}

#[test]
fn a_maker_reusing_a_round_address_is_rejected() {
    let pit = Pit::Sw0;
    let mut chain = FakeChain::default();
    let maker_wallet = funded(pit, "J5makerA", 500_000, 10, &mut chain);
    let mut maker = Maker::new(MakerConfig::new(vec![offer(pit, 0)]), maker_wallet).unwrap();
    let mut taker_wallet = funded(pit, "taker", 600_000, 20, &mut chain);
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
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: false,
        bond_params: BondValueParams::default(),
    };
    // The taker's own coinjoin address is the one the maker will announce as its change (simulated by
    // taking the maker wallet's next change address, which the maker hands out at !auth).
    let maker_change = maker
        .wallet_mut()
        .peek_address(0, true, 0)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        cfg,
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle,
        maker_change,
        change,
    )
    .unwrap();
    let mut queue: VecDeque<(String, Outgoing)> = taker
        .start(vec![("J5makerA".to_string(), offer(pit, 0))])
        .unwrap()
        .into_iter()
        .map(|o| ("J5taker".to_string(), o))
        .collect();
    let mut failure = None;
    while let Some((from, Outgoing::Private { to, command, body })) = queue.pop_front() {
        let cmd = to_command(&command, &body);
        if to == "J5makerA" {
            queue.extend(
                maker
                    .handle(&from, cmd, &chain, NOW)
                    .into_iter()
                    .map(|o| ("J5makerA".to_string(), o)),
            );
        } else {
            match taker.handle(&from, cmd, &chain) {
                Ok((outs, _)) => queue.extend(outs.into_iter().map(|o| ("J5taker".to_string(), o))),
                Err(e) => failure = Some(e),
            }
        }
    }
    assert_eq!(
        failure,
        Some(TakerError::Maker(
            "J5makerA".into(),
            "address already used in this round".into()
        ))
    );
}

#[test]
fn bonds_are_verified_against_the_chain() {
    use vortex_ng_core::bitcoin::secp256k1::PublicKey;
    use vortex_ng_core::bond::{BondTemplate, freeze_script, timenumber_locktime};
    let secp = Secp256k1::new();
    let utxo_key = SecretKey::from_slice(&[3; 32]).unwrap();
    let locktime = timenumber_locktime(120).unwrap();
    let outpoint = OutPoint {
        txid: Txid::from_byte_array([4; 32]),
        vout: 1,
    };
    let spk = ScriptBuf::new_p2wsh(
        &freeze_script(&PublicKey::from_secret_key(&secp, &utxo_key), locktime).wscript_hash(),
    );
    let proof = BondTemplate::new(&secp, &utxo_key, outpoint, locktime, 300)
        .proof(&secp, "J5taker", "J5maker")
        .to_base64()
        .unwrap();
    let params = BondValueParams::default();
    let mut chain = FakeChain::default();
    // Missing UTXO.
    assert!(verify_bond(&proof, "J5taker", "J5maker", &chain, 300, NOW, params).is_err());
    chain.utxos.insert(
        outpoint,
        Utxo {
            value: Amount::from_sat(2_000_000),
            script_pubkey: spk.clone(),
            confirmations: 10,
            coinbase: false,
        },
    );
    let bond = verify_bond(&proof, "J5taker", "J5maker", &chain, 300, NOW, params).unwrap();
    // Confirmed in block 291 (tip 300, 10 confirmations).
    let expected = bond_value(
        2_000_000,
        1_700_000_000 + 291 * 600,
        u64::from(locktime),
        NOW,
        params,
    );
    assert_eq!(
        bond,
        VerifiedBond {
            outpoint,
            value: expected
        }
    );
    assert!(bond.value > 0);
    // A proof made for another taker, or shown by another maker nick, is refused.
    assert!(verify_bond(&proof, "J5other", "J5maker", &chain, 300, NOW, params).is_err());
    assert!(verify_bond(&proof, "J5taker", "J5thief", &chain, 300, NOW, params).is_err());
    // The bond a proof names is read without the chain, and only from a proof made out to these two.
    assert_eq!(claimed_bond(&proof, "J5taker", "J5maker"), Some(outpoint));
    assert_eq!(claimed_bond(&proof, "J5other", "J5maker"), None);
    assert_eq!(claimed_bond(&proof, "J5taker", "J5thief"), None);
    assert_eq!(claimed_bond("not a proof", "J5taker", "J5maker"), None);
    // A UTXO paying anything but the freeze script, or unconfirmed, is refused.
    chain.utxos.get_mut(&outpoint).unwrap().confirmations = 0;
    assert!(verify_bond(&proof, "J5taker", "J5maker", &chain, 300, NOW, params).is_err());
    let u = chain.utxos.get_mut(&outpoint).unwrap();
    u.confirmations = 10;
    u.script_pubkey = ScriptBuf::new_p2wsh(
        &freeze_script(&PublicKey::from_secret_key(&secp, &utxo_key), locktime + 1).wscript_hash(),
    );
    assert!(verify_bond(&proof, "J5taker", "J5maker", &chain, 300, NOW, params).is_err());
}

#[test]
fn selection_is_weighted_by_bond_value() {
    let o = |cmd: &str, args: &str| Offer::parse(cmd, args).unwrap();
    let bond = |byte: u8, value: u64| VerifiedBond {
        outpoint: OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout: 0,
        },
        value,
    };
    let offers = vec![
        ("A".to_string(), o("sw0absoffer", "0 10000 1000000 0 100")),
        ("B".to_string(), o("sw0absoffer", "0 10000 1000000 0 150")),
        ("C".to_string(), o("sw0absoffer", "0 10000 1000000 0 50")), // bondless, charges a fee
        ("D".to_string(), o("sw0absoffer", "0 10000 1000000 0 0")),  // bondless, free
        ("E".to_string(), o("sw0absoffer", "0 10000 1000000 0 120")), // shows B's bond, cheaper
    ];
    let bonds: HashMap<String, VerifiedBond> = [
        ("A".to_string(), bond(1, 1_000)),
        ("B".to_string(), bond(2, 3_000)),
        ("E".to_string(), bond(2, 3_000)),
    ]
    .into();
    let mut cfg = TakerConfig {
        pit: Pit::Sw0,
        network: Network::Regtest,
        amount: 100_000,
        makers: 1,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 1_000,
        max_maker_utxos: 20,
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: BondValueParams::default(),
    };
    // xorshift64*: deterministic, so the counts are reproducible.
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut rng = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let mut counts: HashMap<String, u32> = HashMap::new();
    let runs = 4_000;
    for _ in 0..runs {
        for (nick, _) in select_makers_with(&offers, &bonds, &cfg, &mut rng) {
            *counts.entry(nick).or_default() += 1;
        }
    }
    let share = |n: &str| f64::from(counts.get(n).copied().unwrap_or(0)) / f64::from(runs);
    // B is dropped for E (same bond, cheaper); C is bondless and charges a fee.
    assert_eq!(share("B"), 0.0);
    assert_eq!(share("C"), 0.0);
    // E: 0.95 * 3/4; A: 0.95 * 1/4; D only through the 5 % allowance.
    assert!((0.66..0.77).contains(&share("E")), "E {}", share("E"));
    assert!((0.19..0.29).contains(&share("A")), "A {}", share("A"));
    assert!((0.02..0.09).contains(&share("D")), "D {}", share("D"));

    // Without the zero-fee rule a bondless maker charging a fee may fill an allowance slot.
    cfg.bondless_require_zero_fee = false;
    cfg.bondless_makers_allowance = 1.0;
    let mut seen_c = false;
    for _ in 0..200 {
        seen_c |= select_makers_with(&offers, &bonds, &cfg, &mut rng)
            .iter()
            .any(|(n, _)| n == "C");
    }
    assert!(seen_c);
    // Too few qualify: every one is taken, cheapest first.
    cfg.bondless_require_zero_fee = true;
    cfg.makers = 3;
    let all: Vec<String> = select_makers_with(&offers, &bonds, &cfg, &mut rng)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(all, ["D", "A", "E"]);
}

#[test]
fn candidate_nicks_are_the_makers_selection_would_consider() {
    let o = |cmd: &str, args: &str| Offer::parse(cmd, args).unwrap();
    let offers = vec![
        ("A".to_string(), o("sw0absoffer", "0 10000 1000000 0 250")),
        ("A".to_string(), o("sw0absoffer", "1 10000 1000000 0 200")),
        ("C".to_string(), o("sw0absoffer", "0 10000 1000000 0 400")), // above max_cjfee
        ("D".to_string(), o("tr0absoffer", "0 10000 1000000 0 1")),   // other pit
        ("E".to_string(), o("sw0absoffer", "0 200000 1000000 0 1")),  // amount below minsize
    ];
    let cfg = TakerConfig {
        pit: Pit::Sw0,
        network: Network::Regtest,
        amount: 100_000,
        makers: 2,
        max_cjfee: 300,
        fee_rate_sat_per_kwu: 1_000,
        max_maker_utxos: 20,
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: BondValueParams::default(),
    };
    assert_eq!(
        candidate_nicks(&offers, &cfg),
        HashSet::from(["A".to_string()])
    );
}

fn coin(byte: u8, value: u64, confirmations: u32) -> Coin {
    use vortex_ng_wallet::bdk_wallet::KeychainKind;
    use vortex_ng_wallet::bdk_wallet::chain::ChainPosition;

    Coin {
        utxo: LocalOutput {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([byte; 32]),
                vout: 0,
            },
            txout: TxOut {
                value: Amount::from_sat(value),
                script_pubkey: ScriptBuf::new(),
            },
            keychain: KeychainKind::External,
            is_spent: false,
            derivation_index: u32::from(byte),
            chain_position: ChainPosition::Unconfirmed {
                first_seen: None,
                last_seen: None,
            },
        },
        confirmations,
    }
}

fn choice_cfg(amount: u64) -> TakerConfig {
    TakerConfig {
        pit: Pit::Sw0,
        network: Network::Regtest,
        amount,
        makers: 2,
        max_cjfee: 1_000,
        fee_rate_sat_per_kwu: 2_500,
        max_maker_utxos: 20,
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: true,
        bond_params: BondValueParams::default(),
    }
}

#[test]
fn the_cost_estimate_counts_maker_fees_and_the_whole_mining_fee() {
    let cfg = choice_cfg(1_000_000);
    // Two makers at 1,000 each; 1 + 2 * 3 inputs and 3 * 2 outputs of sw0 at 2.5 sat per weight unit.
    let weight = 42 + 7 * 272 + 6 * 124;
    assert_eq!(
        estimated_cost(&cfg, 1, ASSUMED_MAKER_INPUTS),
        2_000 + (weight * 2_500u64).div_ceil(1000)
    );
    // One more input of ours costs its weight.
    assert_eq!(
        estimated_cost(&cfg, 2, ASSUMED_MAKER_INPUTS)
            - estimated_cost(&cfg, 1, ASSUMED_MAKER_INPUTS),
        680
    );
    // Absurd settings saturate instead of wrapping.
    let absurd = TakerConfig {
        max_cjfee: u64::MAX,
        fee_rate_sat_per_kwu: u64::MAX,
        ..cfg
    };
    assert_eq!(estimated_cost(&absurd, usize::MAX, usize::MAX), u64::MAX);
}

#[test]
fn coins_are_chosen_for_the_commitment_first_and_no_more_than_needed() {
    let ids = |coins: &[Coin]| -> Vec<u8> {
        coins
            .iter()
            .map(|c| c.utxo.outpoint.txid.to_byte_array()[0])
            .collect()
    };
    let cfg = choice_cfg(1_000_000);

    // One coin covers it: only that coin, though others are there.
    let chosen = choose_coins(
        &cfg,
        vec![
            coin(1, 300_000, 10),
            coin(2, 5_000_000, 10),
            coin(3, 900_000, 10),
        ],
    )
    .unwrap();
    assert_eq!(ids(&chosen), [2]);

    // The largest coin is too young to commit to: the largest that is fit comes first, then the
    // largest of the rest until the round is covered.
    let chosen = choose_coins(
        &cfg,
        vec![
            coin(1, 300_000, 10),
            coin(2, 600_000, 4),
            coin(3, 250_000, 5),
            coin(4, 200_000, 100),
        ],
    )
    .unwrap();
    assert_eq!(ids(&chosen), [1, 2, 3]);

    // A coin worth less than a fifth of the amount cannot carry the commitment, however old.
    assert!(!coin(1, 199_999, 100).fit_to_commit(1_000_000));
    assert!(coin(1, 200_000, 5).fit_to_commit(1_000_000));
    let none = choose_coins(&cfg, vec![coin(1, 5_000_000, 4), coin(2, 199_999, 100)]);
    assert!(matches!(none, Err(TakerError::Funds(why)) if why.contains("no coin to commit to")));
    assert!(matches!(
        choose_coins(&cfg, Vec::new()),
        Err(TakerError::Funds(_))
    ));

    // Not enough in all: said with both numbers. Exactly enough is enough.
    let need = 1_000_000 + estimated_cost(&cfg, 2, ASSUMED_MAKER_INPUTS);
    let short = choose_coins(
        &cfg,
        vec![coin(1, 600_000, 10), coin(2, need - 600_001, 10)],
    );
    assert!(
        matches!(&short, Err(TakerError::Funds(why)) if why.contains(&format!("needs about {need}"))),
        "{short:?}"
    );
    let exact = choose_coins(
        &cfg,
        vec![coin(1, 600_000, 10), coin(2, need - 600_000, 10)],
    )
    .unwrap();
    assert_eq!(exact.len(), 2);
}

#[test]
fn choosing_a_nodes_coins_takes_one_unless_told_to_merge() {
    let cfg = TakerConfig {
        pit: Pit::Sw0,
        network: Network::Regtest,
        amount: 1_000_000,
        makers: 2,
        max_cjfee: 2_000,
        fee_rate_sat_per_kwu: 500,
        max_maker_utxos: 20,
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: false,
        bond_params: Default::default(),
    };
    let held = |byte: u8, sats: u64| {
        (
            OutPoint {
                txid: Txid::from_byte_array([byte; 32]),
                vout: 0,
            },
            TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: ScriptBuf::new(),
            },
        )
    };
    let value = |coins: &[(OutPoint, TxOut)]| -> Vec<u64> {
        coins.iter().map(|(_, out)| out.value.to_sat()).collect()
    };
    // The smallest coin that covers it, so the least change: not the largest.
    let chosen = choose_external(
        &cfg,
        vec![held(1, 9_000_000), held(2, 1_100_000), held(3, 400_000)],
        false,
    )
    .unwrap();
    assert_eq!(value(&chosen), vec![1_100_000]);
    // No single coin covers it: refused unless merging was asked for, and then the fewest, largest first.
    let short = vec![held(1, 700_000), held(2, 600_000), held(3, 100_000)];
    assert!(matches!(
        choose_external(&cfg, short.clone(), false),
        Err(TakerError::Funds(_))
    ));
    assert_eq!(
        value(&choose_external(&cfg, short, true).unwrap()),
        vec![700_000, 600_000]
    );
    assert!(choose_external(&cfg, vec![held(1, 500)], true).is_err());
    assert!(choose_external(&cfg, Vec::new(), true).is_err());
}

#[test]
fn harvested_keys_cannot_crowd_out_a_makers_own() {
    // More stale keys than the relayed table holds, delivered first: the maker's own lines, first-hand, have
    // a table of their own and the round completes.
    let (tx, _) = coinjoin_after(Pit::Sw0, false, MAX_PUBKEY_CANDIDATES + 8, true);
    assert_eq!(tx.input.len(), 3);
    assert!(tx.input.iter().all(|i| !i.witness.is_empty()));
}

/// A taker with two makers, `J5makerA` and `J5makerB`, whose `!fill`s have gone out.
fn started_taker() -> (Taker, FakeChain) {
    let mut chain = FakeChain::default();
    let wallet = funded(Pit::Sw0, "taker", 600_000, 20, &mut chain);
    let utxo = wallet.utxos(0).unwrap().remove(0);
    let podle = podle_for(&wallet, 0, &utxo, 0).unwrap();
    let mut wallet = wallet;
    let cj = wallet.next_receive_address(1).unwrap().script_pubkey();
    let change = wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(
        choice_cfg(AMOUNT),
        0,
        vec![(utxo.outpoint, utxo.txout)],
        podle,
        cj,
        change,
    )
    .unwrap();
    let chosen = vec![
        ("J5makerA".to_string(), offer(Pit::Sw0, 0)),
        ("J5makerB".to_string(), offer(Pit::Sw0, 1)),
    ];
    assert_eq!(taker.start(chosen).unwrap().len(), 2);
    (taker, chain)
}

fn new_key() -> String {
    vortex_ng_core::nacl::NaclKeypair::generate().public_hex()
}

/// How many `!auth` lines `outs` holds.
fn auths(outs: &[Outgoing]) -> usize {
    outs.iter()
        .filter(|o| matches!(o, Outgoing::Private { command, .. } if command == "auth"))
        .count()
}

#[test]
fn relayed_and_first_hand_keys_have_tables_of_their_own() {
    let (mut taker, chain) = started_taker();
    let mut answered = 0;
    for _ in 0..MAX_PUBKEY_CANDIDATES + 5 {
        let (outs, _) = taker
            .handle("J5makerA", to_command("pubkey", &new_key()), &chain)
            .unwrap();
        answered += auths(&outs);
    }
    assert_eq!(
        answered, MAX_PUBKEY_CANDIDATES,
        "relayed keys: the first ones"
    );
    // The maker's own key, first-hand, still gets its `!auth`; and so does a first-hand one after it.
    for _ in 0..2 {
        let (outs, _) = taker
            .handle_from("J5makerA", to_command("pubkey", &new_key()), &chain, true)
            .unwrap();
        assert_eq!(auths(&outs), 1);
    }
    // Another maker's table is its own.
    let (outs, _) = taker
        .handle("J5makerB", to_command("pubkey", &new_key()), &chain)
        .unwrap();
    assert_eq!(auths(&outs), 1);
}

#[test]
fn a_makers_newest_first_hand_keys_are_the_ones_kept() {
    let (mut taker, chain) = started_taker();
    let keys: Vec<String> = (0..MAX_FIRST_HAND_PUBKEYS + 2).map(|_| new_key()).collect();
    for key in &keys {
        let (outs, _) = taker
            .handle_from("J5makerA", to_command("pubkey", key), &chain, true)
            .unwrap();
        assert_eq!(auths(&outs), 1, "each is answered");
    }
    let kept: Vec<&str> = taker.makers["J5makerA"]
        .candidates
        .iter()
        .map(|c| c.key.as_str())
        .collect();
    assert_eq!(kept.len(), MAX_FIRST_HAND_PUBKEYS);
    assert_eq!(
        kept,
        keys[2..].iter().map(String::as_str).collect::<Vec<_>>()
    );
}

#[test]
fn a_taker_that_requires_first_hand_keys_answers_no_relayed_one() {
    let (taker, chain) = started_taker();
    let mut taker = taker.require_first_hand();
    for _ in 0..3 {
        let (outs, progress) = taker
            .handle("J5makerA", to_command("pubkey", &new_key()), &chain)
            .unwrap();
        assert!(outs.is_empty() && progress == Progress::Waiting);
    }
    let (outs, _) = taker
        .handle_from("J5makerA", to_command("pubkey", &new_key()), &chain, true)
        .unwrap();
    assert_eq!(auths(&outs), 1);
}

#[test]
fn a_sweep_spends_the_whole_coin_with_no_change() {
    // The taker's one coin of 600,000 sat; each maker charges 500 sat and gives 100 toward the mining fee
    // (`offer`). The amount is the coin less the maker fees and the mining fee estimated for 3 inputs per
    // maker, our 1, and 5 outputs at 2,500 sat/kwu.
    for (pit, expected) in [
        (Pit::Sw0, 592_785),
        (Pit::Tr0, 592_920),
        (Pit::Wsh0, 590_190),
    ] {
        let (tx, _, amount) = coinjoin_full(pit, false, 0, false, Some(600_000));
        assert_eq!(amount, expected, "{pit:?}");
        assert_eq!(
            tx.output.len(),
            5,
            "{pit:?}: three coinjoin outputs, two maker changes, none of ours"
        );
        let equal = tx
            .output
            .iter()
            .filter(|o| o.value.to_sat() == amount)
            .count();
        assert_eq!(equal, 3, "{pit:?}");
        // Each maker's change: 1,000,000 - amount - txfee 100 + cjfee 500.
        let maker_change = 1_000_000 - amount + 400;
        assert_eq!(
            tx.output
                .iter()
                .filter(|o| o.value.to_sat() == maker_change)
                .count(),
            2,
            "{pit:?}"
        );
        // What the taker did not pay out is the mining fee: the whole estimate, as nothing came back.
        let total_in = 600_000 + 2 * 1_000_000u64;
        let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(
            total_in - total_out,
            600_000 + 200 - 1_000 - amount,
            "{pit:?}"
        );
        assert!(tx.input.iter().all(|i| !i.witness.is_empty()), "{pit:?}");
    }
}

fn sweep_offers(cjfee: &str, minsize: u64) -> Vec<(String, Offer)> {
    ["J5makerA", "J5makerB"]
        .iter()
        .enumerate()
        .map(|(i, nick)| {
            let kind = if cjfee.contains('.') {
                "reloffer"
            } else {
                "absoffer"
            };
            let offer = Offer::parse(
                &format!("{}{kind}", Pit::Tr0.prefix()),
                &format!("{i} {minsize} 10000000 100 {cjfee}"),
            )
            .unwrap();
            (nick.to_string(), offer)
        })
        .collect()
}

#[test]
fn a_sweep_with_relative_fees_takes_the_largest_amount_that_fits() {
    let mut cfg = choice_cfg(10_000_000);
    cfg.pit = Pit::Tr0;
    let chosen = sweep_offers("0.0015", 10_000);
    let our_total = 1_234_567;
    let amount = sweep_amount(&cfg, 2, our_total, &chosen).unwrap();
    // Weight: 42 + (2 + 2 * 3) * 230 + 5 * 172 = 2,742 wu; at 2,500 sat/kwu, 6,855 sat.
    let budget = our_total + 200 - 6_855;
    let fees = |a: u64| -> u64 { chosen.iter().map(|(_, o)| o.fee_for(a).unwrap()).sum() };
    assert!(amount + fees(amount) <= budget, "{amount} fits");
    assert!(
        amount + 1 + fees(amount + 1) > budget,
        "{amount} is the largest that fits"
    );
}

#[test]
fn a_sweep_with_high_relative_fees_leaves_nothing_unpriced() {
    // One coin and one tr0 maker: 42 + (1 + 3) * 230 + 3 * 172 = 1,478 wu, 3,695 sat. Fees of a percent and more
    // are within the default limit for a small sweep (2,000 sat), and each step of a search that moves by the
    // last fee overshoots there.
    for (rate, makers) in [("0.1", 1), ("0.1", 2), ("0.03", 2), ("0.01", 2), ("0.3", 2)] {
        for our_total in [30_000u64, 1_000_000, 987_654_321] {
            let mut cfg = choice_cfg(our_total);
            cfg.pit = Pit::Tr0;
            let chosen: Vec<(String, Offer)> = sweep_offers(rate, 1_000)
                .into_iter()
                .take(makers)
                .map(|(nick, offer)| {
                    let wide = Offer {
                        maxsize: u64::MAX,
                        ..offer
                    };
                    (nick, wide)
                })
                .collect();
            let amount = sweep_amount(&cfg, 1, our_total, &chosen).unwrap();
            let budget = our_total + 100 * makers as u64 - sweep_mining_estimate(&cfg, 1, makers);
            let fees = |a: u64| -> u64 { chosen.iter().map(|(_, o)| o.fee_for(a).unwrap()).sum() };
            let left = budget - amount - fees(amount);
            assert!(
                left <= makers as u64,
                "{rate} x{makers} of {our_total}: {left} sat unpriced"
            );
        }
    }
}

#[test]
fn a_sweep_asks_no_offer_for_a_fee_below_its_least_size() {
    // The largest amount, about 992,900 sat, is just inside the offers; half of it, say, is not.
    let mut cfg = choice_cfg(1_000_000);
    cfg.pit = Pit::Tr0;
    let amount = sweep_amount(&cfg, 1, 1_000_000, &sweep_offers("0.0005", 990_000)).unwrap();
    assert!((990_000..1_000_000).contains(&amount), "{amount}");
    // What is left once the fees are paid does not reach the least size: the maker is named.
    let refused = sweep_amount(&cfg, 1, 1_000_000, &sweep_offers("0.0005", 999_000));
    assert!(
        matches!(&refused, Err(TakerError::Maker(_, why)) if why.contains("outside its offer")),
        "{refused:?}"
    );
}

#[test]
fn a_sweep_never_goes_above_the_bound_its_offers_were_chosen_for() {
    let mut cfg = choice_cfg(400_000);
    cfg.pit = Pit::Tr0;
    let amount = sweep_amount(&cfg, 1, 600_000, &sweep_offers("500", 10_000)).unwrap();
    assert_eq!(amount, 400_000);
}

#[test]
fn a_sweep_that_cannot_pay_its_way_is_refused() {
    let mut cfg = choice_cfg(10_000_000);
    cfg.pit = Pit::Tr0;
    // Less than the mining fee estimate.
    assert!(matches!(
        sweep_amount(&cfg, 1, 5_000, &sweep_offers("500", 1_000)),
        Err(TakerError::Funds(_))
    ));
    // Enough for the mining fee, not for a non-dust amount after the makers' fees.
    assert!(matches!(
        sweep_amount(
            &cfg,
            1,
            6_280 - 200 + 1_000 + TAKER_DUST_SAT,
            &sweep_offers("500", 1_000)
        ),
        Err(TakerError::Funds(_))
    ));
    // An amount below what an offer takes.
    assert!(matches!(
        sweep_amount(&cfg, 1, 600_000, &sweep_offers("500", 2_000_000)),
        Err(TakerError::Maker(_, _))
    ));
}

/// A wallet for `pit` (seed passphrase `who`) with one confirmed coin per value in `values`, all in mixdepth 0
/// and registered in `chain`.
fn funded_coins(pit: Pit, who: &str, values: &[u64], salt: u8, chain: &mut FakeChain) -> PitWallet {
    let mut wallet = PitWallet::new(
        &Seed::from_mnemonic(WORDS, who, Network::Regtest).unwrap(),
        pit,
    )
    .unwrap();
    let scripts: Vec<ScriptBuf> = values
        .iter()
        .map(|_| wallet.next_receive_address(0).unwrap().script_pubkey())
        .collect();
    let funding = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([salt; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: values
            .iter()
            .zip(&scripts)
            .map(|(value, script)| TxOut {
                value: Amount::from_sat(*value),
                script_pubkey: script.clone(),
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
            nonce: u32::from(salt),
        },
        txdata: vec![funding.clone()],
    };
    wallet.apply_block(&block, 1).unwrap();
    for (vout, out) in funding.output.iter().enumerate() {
        chain.utxos.insert(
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
    wallet
}

/// A sweep round in `pit` between the taker (one coin of 600,000 sat) and two makers of 1,000,000 sat (fee 500,
/// txfee 100), its amount held to at most `bound`. Returns the taker's first error, if any.
fn sweep_round(pit: Pit, bound: u64) -> Result<Transaction, TakerError> {
    sweep_round_with(pit, bound, &[vec![1_000_000], vec![1_000_000]], 2)
}

/// As [`sweep_round`], with one maker per entry of `maker_coins` holding those coins, and the round allowed to go
/// on with `min_makers`.
fn sweep_round_with(
    pit: Pit,
    bound: u64,
    maker_coins: &[Vec<u64>],
    min_makers: usize,
) -> Result<Transaction, TakerError> {
    sweep_round_from(pit, &[600_000], bound, maker_coins, min_makers)
}

/// As [`sweep_round_with`], the taker sweeping one coin per entry of `taker_coins` and committing to the largest.
fn sweep_round_from(
    pit: Pit,
    taker_coins: &[u64],
    bound: u64,
    maker_coins: &[Vec<u64>],
    min_makers: usize,
) -> Result<Transaction, TakerError> {
    sweep_round_priced(pit, taker_coins, bound, maker_coins, min_makers, 2_500, 100)
}

/// As [`sweep_round_from`], at `fee_rate` sat/kwu, each maker giving `txfee` toward the mining fee.
fn sweep_round_priced(
    pit: Pit,
    taker_coins: &[u64],
    bound: u64,
    maker_coins: &[Vec<u64>],
    min_makers: usize,
    fee_rate: u64,
    txfee: u64,
) -> Result<Transaction, TakerError> {
    let mut chain = FakeChain::default();
    let mut makers: BTreeMap<String, Maker> = BTreeMap::new();
    for (i, coins) in maker_coins.iter().enumerate() {
        let nick = format!("J5maker{i:02}");
        let wallet = funded_coins(pit, &nick, coins, 10 + i as u8, &mut chain);
        makers.insert(
            nick,
            Maker::new(
                MakerConfig::new(vec![offer_with(pit, i as u64, txfee)]),
                wallet,
            )
            .unwrap(),
        );
    }
    let mut taker_wallet = funded_coins(pit, "taker", taker_coins, 200, &mut chain);
    let utxos = taker_wallet.utxos(0).unwrap();
    let largest = utxos.iter().max_by_key(|utxo| utxo.txout.value).unwrap();
    let podle = podle_for(&taker_wallet, 0, largest, 0).unwrap();
    let inputs = utxos
        .iter()
        .map(|utxo| (utxo.outpoint, utxo.txout.clone()))
        .collect();
    let cfg = TakerConfig {
        pit,
        network: Network::Regtest,
        amount: bound,
        makers: maker_coins.len(),
        // As much as a command line allows by default on a large coin: the ceiling must not lean on it.
        max_cjfee: 200_000,
        fee_rate_sat_per_kwu: fee_rate,
        max_maker_utxos: 20,
        bondless_makers_allowance: DEFAULT_BONDLESS_ALLOWANCE,
        bondless_require_zero_fee: false,
        bond_params: BondValueParams::default(),
    };
    let offers: Vec<(String, Offer)> = makers
        .keys()
        .enumerate()
        .map(|(i, n)| (n.clone(), offer_with(pit, i as u64, txfee)))
        .collect();
    let chosen = select_makers(&offers, &HashMap::new(), &cfg);
    let cj = taker_wallet
        .next_receive_address(1)
        .unwrap()
        .script_pubkey();
    let change = taker_wallet.next_change_address(0).unwrap().script_pubkey();
    let mut taker = Taker::new(cfg, 0, inputs, podle, cj, change)
        .unwrap()
        .allow_fewer_makers(min_makers)
        .unwrap()
        .sweep();
    let mut queue: VecDeque<(String, Outgoing)> = taker
        .start(chosen)?
        .into_iter()
        .map(|o| ("J5taker".to_string(), o))
        .collect();
    let mut progress = Progress::Waiting;
    while let Some((from, message)) = queue.pop_front() {
        let Outgoing::Private { to, command, body } = message else {
            continue;
        };
        let cmd = to_command(&command, &body);
        if let Some(maker) = makers.get_mut(&to) {
            for out in maker.handle(&from, cmd, &chain, NOW) {
                queue.push_back((to.clone(), out));
            }
        } else {
            let (outs, p) = taker.handle_from(&from, cmd, &chain, false)?;
            progress = p;
            queue.extend(outs.into_iter().map(|o| ("J5taker".to_string(), o)));
        }
    }
    assert_eq!(progress, Progress::MakersSigned, "{pit:?}");
    let tx = taker.finish(&taker_wallet)?;
    let sats_in: u64 = tx
        .input
        .iter()
        .map(|i| chain.utxos[&i.previous_output].value.to_sat())
        .sum();
    let sats_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    assert_eq!(taker.mining_fee(), Some(sats_in - sats_out));
    Ok(tx)
}

#[test]
fn a_sweep_held_below_its_coins_is_refused_rather_than_paid_to_the_miners() {
    // Held to 400,000 sat out of 600,000, nearly 200,000 would be left as mining fee: refused, before any `!fill`.
    // So is a hundred satoshis too many: with 600,000 + 200 - 6,280 - 1,000 = 592,920 sat to send, a bound of
    // 592,820 leaves them.
    for bound in [400_000, 592_820] {
        let refused = sweep_round(Pit::Tr0, bound);
        assert!(
            matches!(&refused, Err(TakerError::Internal(why)) if why.contains("the sweep is held to")),
            "{bound}: {refused:?}"
        );
    }
    // Held to just what it can send, nothing is left over.
    assert!(sweep_round(Pit::Tr0, 592_920).is_ok());
    // With the coin's whole value as the bound, the same round goes through.
    let tx = sweep_round(Pit::Tr0, 600_000).unwrap();
    assert_eq!(tx.output.len(), 5);
}

#[test]
fn a_sweep_checks_its_commitment_against_the_amount_it_sends() {
    let makers = [vec![1_000_000], vec![1_000_000]];
    // Five coins of 100,000 sat and one of 4,000: none is worth 20 % of the 504,000 sat total. The sweep sends
    // what is left once the makers' 1,000 sat and the mining fee for 6 + 2 * 3 inputs and 5 outputs are paid
    // (42 + 12 * 230 + 5 * 172 = 3,662 wu, 9,155 sat), plus their 200 sat toward it: 494,045 sat, of which
    // 100,000 is more than 20 %. The makers check that amount, and take the commitment.
    let mut coins = vec![100_000u64; 5];
    coins.push(4_000);
    let tx = sweep_round_from(Pit::Tr0, &coins, 504_000, &makers, 2).unwrap();
    assert_eq!(
        tx.output
            .iter()
            .filter(|o| o.value.to_sat() == 494_045)
            .count(),
        3
    );
    // With 30,000 in place of the 4,000 the sweep would send 520,045 sat, more than five times the largest coin:
    // refused before any `!fill`.
    coins[5] = 30_000;
    let refused = sweep_round_from(Pit::Tr0, &coins, 530_000, &makers, 2);
    assert!(
        matches!(&refused, Err(TakerError::Funds(why)) if why.contains("no coin to commit to")),
        "{refused:?}"
    );
}

#[test]
fn the_least_a_sweep_can_come_to_is_never_above_what_it_sends() {
    // Two makers at most 1,000 sat each; 6 coins of ours, 504,000 sat. The most the makers and the mining fee
    // can take: 2 * 1,000 + (42 + 12 * 230 + 3 * 2 * 172 = 3,834 wu, 9,585 sat) = 11,585 sat.
    let mut cfg = choice_cfg(504_000);
    cfg.pit = Pit::Tr0;
    let least = least_sweep_amount(&cfg, 6);
    assert_eq!(least, 492_415);
    for cjfee in ["0", "500", "1000", "0.002"] {
        let amount = sweep_amount(&cfg, 6, 504_000, &sweep_offers(cjfee, 10_000)).unwrap();
        assert!(least <= amount, "{least} <= {amount} at a fee of {cjfee}");
    }
    // A coin of 100,000 sat fits the least the sweep can send, though not its total.
    assert!(coin(1, 100_000, 10).fit_to_commit(least));
    assert!(!coin(1, 100_000, 10).fit_to_commit(504_000));
}

#[test]
fn a_sweep_takes_only_offers_that_cover_the_least_it_can_send() {
    let mut chain = FakeChain::default();
    let mut wallet = funded_coins(Pit::Tr0, "taker", &[504_000], 200, &mut chain);
    let utxo = wallet.utxos(0).unwrap().remove(0);
    let mut cfg = choice_cfg(504_000);
    cfg.pit = Pit::Tr0;
    let least = least_sweep_amount(&cfg, 1);
    let cj = wallet.next_receive_address(1).unwrap().script_pubkey();
    let change = wallet.next_change_address(0).unwrap().script_pubkey();
    let taker = Taker::new(
        cfg.clone(),
        0,
        vec![(utxo.outpoint, utxo.txout.clone())],
        podle_for(&wallet, 0, &utxo, 0).unwrap(),
        cj,
        change,
    )
    .unwrap();
    let from = |minsize: u64| sweep_offers("500", minsize).remove(0).1;
    // Each covers the bound the offers are chosen for, so the choice alone would take it.
    assert!(usable_fee(&from(least + 1), &cfg).is_some());
    // An ordinary round sends just that amount; a sweep may come out as low as `least`.
    assert!(taker.covers(&from(least + 1)));
    let sweep = taker.sweep();
    assert!(sweep.covers(&from(least)));
    assert!(!sweep.covers(&from(least + 1)));
    assert_eq!(sweep.mining_fee(), None, "nothing is built yet");
}

#[test]
fn a_sweep_whose_makers_give_more_than_the_mining_fee_goes_through() {
    // At 250 sat/kwu the fee priced for our one coin and two makers is 628 sat (42 + 7 * 230 + 5 * 172 = 2,512
    // wu), and the makers give 500 sat each toward it. The sweep sends 600,000 + 1,000 - 628 - 1,000 = 599,372
    // sat: with the makers' 1,000 sat of fees that is more than our coin, the rest paid by their contributions.
    let makers = [vec![1_000_000], vec![1_000_000]];
    let tx = sweep_round_priced(Pit::Tr0, &[600_000], 600_000, &makers, 2, 250, 500).unwrap();
    assert_eq!(
        tx.output
            .iter()
            .filter(|o| o.value.to_sat() == 599_372)
            .count(),
        3
    );
    // The miners get what was priced: 628 sat, though the transaction needs only 398.
    let total_in = 600_000 + 2 * 1_000_000u64;
    let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    assert_eq!(total_in - total_out, 628);
}

#[test]
fn an_offer_giving_more_toward_the_mining_fee_than_it_charges_is_not_taken() {
    // A maker charging 500 sat and giving 1,000 toward the mining fee is never chosen (`usable_fee`): the round
    // is refused in `start`, before any `!fill`. With every chosen fee at least its contribution, a sweep held to
    // its coins' total always comes out below that bound, so no contribution is left over for the miners
    // (`a_sweep_whose_makers_give_more_than_the_mining_fee_goes_through` is the case of fee and contribution equal).
    let makers = [vec![1_000_000], vec![1_000_000]];
    let refused = sweep_round_priced(Pit::Tr0, &[600_000], 600_000, &makers, 2, 250, 1_000);
    assert!(
        matches!(&refused, Err(TakerError::Funds(why)) if why.contains("not enough suitable offers")),
        "{refused:?}"
    );
}

#[test]
fn a_coinbase_coin_is_spendable_only_once_a_hundred_blocks_deep() {
    assert!(coin(1, 100_000, 1).spendable_now(false));
    assert!(!coin(1, 100_000, 1).spendable_now(true));
    assert!(!coin(1, 100_000, COINBASE_MATURITY - 1).spendable_now(true));
    assert!(coin(1, 100_000, COINBASE_MATURITY).spendable_now(true));
}

#[test]
fn a_sweep_with_many_makers_pays_the_fee_it_priced() {
    // Nineteen sw0 makers with one input each: the fee priced for three inputs apiece is more than twice what
    // the real transaction needs, and is still what the sweep pays.
    let makers: Vec<Vec<u64>> = (0..19).map(|_| vec![1_000_000]).collect();
    let tx = sweep_round_with(Pit::Sw0, 600_000, &makers, 19).unwrap();
    assert_eq!(tx.input.len(), 20);
    assert_eq!(tx.output.len(), 1 + 2 * 19, "no change of ours");
}

#[test]
fn a_sweep_leaves_out_a_maker_that_brings_more_inputs_than_it_allowed_for() {
    // The second maker needs four of its coins to cover the amount: more than the three a sweep allows for. It
    // is left out, and the round goes on with the first.
    let tx = sweep_round_with(Pit::Tr0, 600_000, &[vec![1_000_000], vec![160_000; 5]], 1).unwrap();
    assert_eq!(tx.input.len(), 2, "the taker's coin and the first maker's");
    assert_eq!(
        tx.output.len(),
        3,
        "two coinjoin outputs and the maker's change"
    );
    // Without room to lose it, the round ends and names it.
    match sweep_round_with(Pit::Tr0, 600_000, &[vec![1_000_000], vec![160_000; 5]], 2) {
        Err(TakerError::Maker(nick, why)) => {
            assert_eq!(nick, "J5maker01");
            assert!(why.contains("more inputs than a sweep allows for"), "{why}");
        }
        other => panic!("{other:?}"),
    }
}
