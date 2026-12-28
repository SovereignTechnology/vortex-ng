//! The JoinMarket taker, as a state machine with no I/O.
//!
//! The taker picks makers from offers, sends each `!fill` with one PoDLE commitment, answers each `!pubkey`
//! with `!auth`, checks each `!ioauth` (auth signature over our NaCl key, every declared UTXO on chain and of
//! the pit's family, the auth key's binding to one of them, the addresses), builds the CoinJoin and sends
//! `!tx`, and verifies every `!sig` against its input (JMP-0001; `tr0` per JMP-0010; `wsh0` per its draft).
//! It stops at [`Progress::MakersSigned`] before signing its own inputs: that is where a Lightning channel
//! funding output gets its peer's `funding_signed` (the channel-funding draft), before [`Taker::finish`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub use vortex_ng_chain::COINBASE_MATURITY;
use vortex_ng_chain::ChainLookup;
use vortex_ng_core::bitcoin::absolute::LockTime;
use vortex_ng_core::bitcoin::base64::Engine;
use vortex_ng_core::bitcoin::base64::engine::general_purpose::STANDARD;
use vortex_ng_core::bitcoin::consensus::encode::serialize;
use vortex_ng_core::bitcoin::secp256k1::{Secp256k1, SecretKey};
use vortex_ng_core::bitcoin::transaction::Version;
use vortex_ng_core::bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Witness,
};
use vortex_ng_core::bond::{BondProof, BondValueParams, bond_value};
use vortex_ng_core::command::{Command, Ioauth, Outgoing};
use vortex_ng_core::nacl::{NaclKeypair, Session};
use vortex_ng_core::offer::{Offer, Pit};
use vortex_ng_core::podle::{Podle, generate};
use vortex_ng_core::protocol::MAKER_CHANGE_THRESHOLD_SAT;
use vortex_ng_core::script::{taproot_output_secret, wsh0_script_pubkey};
use vortex_ng_core::sig::{InputSigner, verify_sig};
use vortex_ng_core::sigmsg;
use vortex_ng_core::tx::{random_u64, shuffle};
use vortex_ng_wallet::PitWallet;
use vortex_ng_wallet::bdk_wallet::LocalOutput;

/// The taker discards its own change at or below this (JMP-0001).
pub const TAKER_DUST_SAT: u64 = 2_730;

/// Transaction overhead weight: version, locktime, counts, segwit marker and flag.
const OVERHEAD_WU: u64 = 42;

fn input_weight(pit: Pit) -> u64 {
    match pit {
        Pit::Sw0 => 272,
        Pit::Tr0 => 230,
        Pit::Wsh0 => 386,
    }
}

fn output_weight(pit: Pit) -> u64 {
    match pit {
        Pit::Sw0 => 124,
        Pit::Tr0 | Pit::Wsh0 => 172,
    }
}

fn in_family(pit: Pit, script: &ScriptBuf) -> bool {
    match pit {
        Pit::Sw0 => script.is_p2wpkh(),
        Pit::Tr0 => script.is_p2tr(),
        Pit::Wsh0 => script.is_p2wsh(),
    }
}

/// Taker policy for one CoinJoin.
#[derive(Clone, Debug)]
pub struct TakerConfig {
    /// The pit.
    pub pit: Pit,
    /// The network (addresses in `!ioauth` must be for it).
    pub network: Network,
    /// The CoinJoin amount.
    pub amount: u64,
    /// How many makers.
    pub makers: usize,
    /// Highest coinjoin fee accepted from one maker, satoshis.
    pub max_cjfee: u64,
    /// Mining fee rate, satoshis per 1000 weight units.
    pub fee_rate_sat_per_kwu: u64,
    /// Most inputs one maker may contribute (the taker pays their mining fee).
    pub max_maker_utxos: usize,
    /// Per-slot chance of a uniform pick among zero-fee offers instead of a bond-weighted pick
    /// (joinmarket-ng's `bondless_makers_allowance`; [`DEFAULT_BONDLESS_ALLOWANCE`]).
    pub bondless_makers_allowance: f64,
    /// Admit makers without a bond only at a zero coinjoin fee (joinmarket-ng's
    /// `bondless_require_zero_fee`, on by default there: it keeps sybils from farming fees).
    pub bondless_require_zero_fee: bool,
    /// The bond value formula's parameters.
    pub bond_params: BondValueParams,
}

/// joinmarket-ng's default `bondless_makers_allowance`.
pub const DEFAULT_BONDLESS_ALLOWANCE: f64 = 0.05;

/// A maker's fidelity bond, verified against the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedBond {
    /// The bond UTXO: one bond counts once, whichever nicks present it.
    pub outpoint: OutPoint,
    /// Its value (joinmarket's formula).
    pub value: u64,
}

/// Why a `!tbond` proof does not count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BondError {
    /// It does not hold: a signature fails, or the chain has no such bond.
    Refused(String),
    /// The chain could not be asked, so nobody can say.
    Unknown(String),
}

impl std::fmt::Display for BondError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BondError::Refused(why) | BondError::Unknown(why) => f.write_str(why),
        }
    }
}

/// Verify maker `maker_nick`'s `!tbond` proof to us, `taker_nick`, and value it, as JMP-0001 "Fidelity
/// Bonds" specifies: both signatures verify, the UTXO is confirmed and pays the freeze script's P2WSH, the
/// certificate has not expired at `height` (the tip, read once by the caller). The value counts from the time
/// of the block the UTXO confirmed in. Costs two chain lookups, and none when a signature fails.
pub fn verify_bond(
    proof: &str,
    taker_nick: &str,
    maker_nick: &str,
    chain: &impl ChainLookup,
    height: u32,
    now: u64,
    params: BondValueParams,
) -> Result<VerifiedBond, BondError> {
    let proof = BondProof::from_base64(proof).map_err(|e| BondError::Refused(e.to_string()))?;
    proof
        .verify_signatures(&Secp256k1::verification_only(), taker_nick, maker_nick)
        .map_err(|e| BondError::Refused(e.to_string()))?;
    let utxo = chain.utxo(&proof.outpoint).map_err(BondError::Unknown)?;
    let confirmations = utxo.as_ref().map_or(0, |u| u.confirmations);
    proof
        .check_utxo(
            height,
            utxo.as_ref().map(|u| u.script_pubkey.as_script()),
            confirmations,
        )
        .map_err(|e| BondError::Refused(e.to_string()))?;
    let value = utxo.map_or(0, |u| u.value.to_sat());
    let confirmed_at = height
        .checked_add(1)
        .and_then(|h| h.checked_sub(confirmations))
        .ok_or_else(|| BondError::Unknown("more confirmations than blocks".into()))?;
    let time = chain.block_time(confirmed_at).map_err(BondError::Unknown)?;
    Ok(VerifiedBond {
        outpoint: proof.outpoint,
        value: bond_value(
            value,
            u64::from(time),
            u64::from(proof.locktime),
            now,
            params,
        ),
    })
}

/// The bond a `!tbond` proof names, once its signatures hold for these two nicks; the chain is not asked. Anyone
/// can sign for an output that is not theirs, so this says which bond a maker claims, not that it has it: enough
/// to leave the maker out, never to count the bond for it.
pub fn claimed_bond(proof: &str, taker_nick: &str, maker_nick: &str) -> Option<OutPoint> {
    let proof = BondProof::from_base64(proof).ok()?;
    proof
        .verify_signatures(&Secp256k1::verification_only(), taker_nick, maker_nick)
        .ok()?;
    Some(proof.outpoint)
}

/// The offers a taker would consider: of the pit, covering the amount within the fee limit, the cheapest per
/// nick, cheapest first.
fn ranked_offers<'a>(
    offers: &'a [(String, Offer)],
    cfg: &TakerConfig,
) -> Vec<(&'a str, u64, &'a Offer)> {
    let mut best: BTreeMap<&str, (u64, &Offer)> = BTreeMap::new();
    for (nick, offer) in offers {
        let Some(fee) = usable_fee(offer, cfg) else {
            continue;
        };
        let entry = best.entry(nick.as_str()).or_insert((fee, offer));
        if fee < entry.0 {
            *entry = (fee, offer);
        }
    }
    let mut ranked: Vec<(&str, u64, &Offer)> = best
        .into_iter()
        .map(|(nick, (fee, offer))| (nick, fee, offer))
        .collect();
    ranked.sort_by_key(|(_, fee, _)| *fee);
    ranked
}

/// The fee `offer` asks for this round, if the taker would consider it: of the pit, covering the amount, within
/// the fee limit.
pub fn usable_fee(offer: &Offer, cfg: &TakerConfig) -> Option<u64> {
    if offer.offer_type.pit != cfg.pit {
        return None;
    }
    let fee = offer.fee_for(cfg.amount)?;
    (fee <= cfg.max_cjfee && fee >= offer.txfee).then_some(fee)
}

/// The nicks with an offer the taker would consider. Only these are worth a bond lookup.
pub fn candidate_nicks(offers: &[(String, Offer)], cfg: &TakerConfig) -> HashSet<String> {
    ranked_offers(offers, cfg)
        .into_iter()
        .map(|(nick, _, _)| nick.to_string())
        .collect()
}

/// Pick `cfg.makers` makers from `(nick, offer)` pairs and the bonds verified for their nicks, as
/// joinmarket-ng's `choose_orders` does with `fidelity_bond_weighted_choose`: offers of the pit that cover
/// the amount within the fee limit, the cheapest per nick; one nick per bond (the cheapest); bondless makers
/// only at zero fee when `bondless_require_zero_fee`; then each slot is, with probability
/// `bondless_makers_allowance`, a uniform pick among the zero-fee offers, and otherwise a pick weighted by
/// bond value, each falling back to the other. If no more makers qualify than are wanted, all are taken.
pub fn select_makers(
    offers: &[(String, Offer)],
    bonds: &HashMap<String, VerifiedBond>,
    cfg: &TakerConfig,
) -> Vec<(String, Offer)> {
    select_makers_with(offers, bonds, cfg, &mut random_u64)
}

/// [`select_makers`] drawing its randomness from `rng`.
pub fn select_makers_with(
    offers: &[(String, Offer)],
    bonds: &HashMap<String, VerifiedBond>,
    cfg: &TakerConfig,
    rng: &mut dyn FnMut() -> u64,
) -> Vec<(String, Offer)> {
    let mut ranked = ranked_offers(offers, cfg);
    let value = |nick: &str| bonds.get(nick).map_or(0, |b| b.value);
    // A bond shown by several nicks counts once, for the cheapest of them (`ranked` is cheapest first).
    let mut seen = HashSet::new();
    ranked.retain(|(nick, _, _)| match bonds.get(*nick) {
        Some(bond) if bond.value > 0 => seen.insert(bond.outpoint),
        _ => true,
    });
    if cfg.bondless_require_zero_fee {
        ranked.retain(|(nick, _, offer)| value(nick) > 0 || offer.cjfee.is_zero());
    }
    let take = |picked: Vec<(&str, u64, &Offer)>| {
        picked
            .into_iter()
            .map(|(nick, _, offer)| (nick.to_string(), offer.clone()))
            .collect()
    };
    if ranked.len() <= cfg.makers {
        return take(ranked);
    }
    let unit = |r: u64| (r >> 11) as f64 / (1u64 << 53) as f64;
    let mut chosen = Vec::with_capacity(cfg.makers);
    for _ in 0..cfg.makers {
        let allowance_pool: Vec<usize> = (0..ranked.len())
            .filter(|&i| !cfg.bondless_require_zero_fee || ranked[i].2.cjfee.is_zero())
            .collect();
        let uniform = |rng: &mut dyn FnMut() -> u64| {
            (!allowance_pool.is_empty())
                .then(|| allowance_pool[(rng() % allowance_pool.len() as u64) as usize])
        };
        let weighted = |rng: &mut dyn FnMut() -> u64| {
            let total: f64 = ranked.iter().map(|(n, _, _)| value(n) as f64).sum();
            if total <= 0.0 {
                return None;
            }
            let target = unit(rng()) * total;
            let mut cumulative = 0.0;
            let mut last = None;
            for (i, (nick, _, _)) in ranked.iter().enumerate() {
                let v = value(nick);
                if v == 0 {
                    continue;
                }
                cumulative += v as f64;
                last = Some(i);
                if target < cumulative {
                    return Some(i);
                }
            }
            last
        };
        let pick = if unit(rng()) < cfg.bondless_makers_allowance {
            uniform(rng).or_else(|| weighted(rng))
        } else {
            weighted(rng).or_else(|| uniform(rng))
        };
        let Some(i) = pick else {
            break;
        };
        chosen.push(ranked.remove(i));
    }
    take(chosen)
}

/// Confirmations makers ask of the coin a taker commits to (their `taker_utxo_age` default).
pub const PODLE_MIN_CONFIRMATIONS: u32 = 5;
/// The least a committed coin may be worth, percent of the amount (makers' `taker_utxo_amtpercent`
/// default).
pub const PODLE_MIN_PERCENT: u64 = 20;
/// Inputs each maker is assumed to bring when a round's cost is estimated before any maker is known.
pub const ASSUMED_MAKER_INPUTS: usize = 3;

/// A confirmed coin of ours and how deep it is.
#[derive(Clone, Debug)]
pub struct Coin {
    /// The output.
    pub utxo: LocalOutput,
    /// Its confirmations.
    pub confirmations: u32,
}

impl Coin {
    fn value(&self) -> u64 {
        self.utxo.txout.value.to_sat()
    }

    /// Whether makers with default settings accept a commitment to this coin for `amount`.
    pub fn fit_to_commit(&self, amount: u64) -> bool {
        self.confirmations >= PODLE_MIN_CONFIRMATIONS
            && u128::from(self.value()) * 100 >= u128::from(amount) * u128::from(PODLE_MIN_PERCENT)
    }

    /// Whether the coin can go into a transaction now: any coin but a `coinbase` output fewer than
    /// [`COINBASE_MATURITY`] blocks deep, which would make the whole transaction invalid.
    pub fn spendable_now(&self, coinbase: bool) -> bool {
        !coinbase || self.confirmations >= COINBASE_MATURITY
    }
}

/// What a round is estimated to cost the taker beyond its amount, for choosing coins before any maker is
/// known: the highest fee each maker may charge, plus the mining fee of a transaction with `taker_inputs`
/// of ours and `maker_inputs` from each maker, every party with a coinjoin output and a change output, the
/// makers contributing nothing to the mining fee.
pub fn estimated_cost(cfg: &TakerConfig, taker_inputs: usize, maker_inputs: usize) -> u64 {
    let parties = (cfg.makers as u64).saturating_add(1);
    let inputs = (cfg.makers as u64)
        .saturating_mul(maker_inputs as u64)
        .saturating_add(taker_inputs as u64);
    let weight = OVERHEAD_WU
        .saturating_add(inputs.saturating_mul(input_weight(cfg.pit)))
        .saturating_add(parties.saturating_mul(2 * output_weight(cfg.pit)));
    let mining = weight
        .saturating_mul(cfg.fee_rate_sat_per_kwu)
        .div_ceil(1000);
    (cfg.makers as u64)
        .saturating_mul(cfg.max_cjfee)
        .saturating_add(mining)
}

/// The lowest mining fee rate a sweep's transaction may end up at, satoshis per 1000 weight units (1 sat/vB,
/// what nodes relay by default).
pub const MIN_RELAY_SAT_PER_KWU: u64 = 250;

/// The mining fee a sweep over `taker_inputs` coins with `makers` makers prices: [`ASSUMED_MAKER_INPUTS`] per
/// maker, a coinjoin output and a change output per maker and our coinjoin output alone, at the target rate.
fn sweep_mining_estimate(cfg: &TakerConfig, taker_inputs: usize, makers: usize) -> u64 {
    let makers = makers as u64;
    let inputs = makers
        .saturating_mul(ASSUMED_MAKER_INPUTS as u64)
        .saturating_add(taker_inputs as u64);
    let outputs = makers.saturating_mul(2).saturating_add(1);
    let weight = OVERHEAD_WU
        .saturating_add(inputs.saturating_mul(input_weight(cfg.pit)))
        .saturating_add(outputs.saturating_mul(output_weight(cfg.pit)));
    weight
        .saturating_mul(cfg.fee_rate_sat_per_kwu)
        .div_ceil(1000)
}

/// The amount a sweep of `our_total` (over `taker_inputs` coins) pays to each party with the makers in `chosen`,
/// as joinmarket's sweep works it out: whatever is left once each maker's fee at that amount and the mining fee
/// are paid, with no change of ours. The mining fee is estimated for [`ASSUMED_MAKER_INPUTS`] per maker, a
/// coinjoin output and a change output per maker and our coinjoin output alone; the makers' `txfee`
/// contributions count toward it, as in every round. The amount is never above `cfg.amount`, the bound the
/// offers were chosen for.
pub fn sweep_amount(
    cfg: &TakerConfig,
    taker_inputs: usize,
    our_total: u64,
    chosen: &[(String, Offer)],
) -> Result<u64, TakerError> {
    let mining = sweep_mining_estimate(cfg, taker_inputs, chosen.len());
    let txfees = chosen
        .iter()
        .fold(0u64, |sum, (_, offer)| sum.saturating_add(offer.txfee));
    let budget = our_total
        .saturating_add(txfees)
        .checked_sub(mining)
        .ok_or_else(|| TakerError::Funds("the coins do not cover the mining fee".into()))?;
    let fees = |amount: u64| -> Result<u64, TakerError> {
        chosen.iter().try_fold(0u64, |sum, (nick, offer)| {
            offer
                .fee_for(amount)
                .map(|fee| sum.saturating_add(fee))
                .ok_or_else(|| err(nick, "the sweep's amount is outside its offer"))
        })
    };
    let fits = |amount: u64| -> Result<bool, TakerError> {
        Ok(amount.saturating_add(fees(amount)?) <= budget)
    };
    // The largest amount that fits with its fees. Fees never fall as the amount grows, so everything up to it
    // fits and nothing above it does: halve the range until one amount is left. Nothing below the largest
    // least size is asked about, since an offer has no fee there.
    let mut high = budget.min(cfg.amount);
    let mut low = 0;
    if let Some((nick, offer)) = chosen.iter().max_by_key(|(_, offer)| offer.minsize) {
        low = offer.minsize;
        if low > high || !fits(low)? {
            return Err(err(nick, "the sweep's amount is outside its offer"));
        }
    }
    while low < high {
        let middle = high - (high - low) / 2;
        if fits(middle)? {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    if low <= TAKER_DUST_SAT {
        return Err(TakerError::Funds(
            "too little to sweep once fees are paid".into(),
        ));
    }
    Ok(low)
}

/// The least a sweep of `cfg.amount` over `taker_inputs` coins can send once its makers are chosen: the total
/// less [`estimated_cost`], the most `cfg.makers` makers may charge plus a mining fee at least the one
/// [`sweep_amount`] prices. Makers check the committed coin against the amount they are sent, so before the
/// makers are known a coin is ruled out only when it cannot fit even this.
pub fn least_sweep_amount(cfg: &TakerConfig, taker_inputs: usize) -> u64 {
    cfg.amount
        .saturating_sub(estimated_cost(cfg, taker_inputs, ASSUMED_MAKER_INPUTS))
}

/// Choose the coins of one mixdepth for a round: the largest coin makers will accept a commitment to
/// first, then the largest of the rest until they cover the amount and [`estimated_cost`] (with
/// [`ASSUMED_MAKER_INPUTS`] per maker). No more coins are merged than that needs.
pub fn choose_coins(cfg: &TakerConfig, mut coins: Vec<Coin>) -> Result<Vec<Coin>, TakerError> {
    coins.sort_by_key(|coin| std::cmp::Reverse(coin.value()));
    let Some(first) = coins.iter().position(|coin| coin.fit_to_commit(cfg.amount)) else {
        return Err(TakerError::Funds(format!(
            "no coin to commit to: makers ask for one with {PODLE_MIN_CONFIRMATIONS} confirmations worth \
             {PODLE_MIN_PERCENT} % of the amount"
        )));
    };
    let mut chosen = vec![coins.remove(first)];
    let mut rest = coins.into_iter();
    loop {
        let have: u64 = chosen.iter().map(Coin::value).sum();
        let need =
            cfg.amount
                .saturating_add(estimated_cost(cfg, chosen.len(), ASSUMED_MAKER_INPUTS));
        if have >= need {
            return Ok(chosen);
        }
        match rest.next() {
            Some(coin) => chosen.push(coin),
            None => {
                return Err(TakerError::Funds(format!(
                    "the mixdepth's confirmed coins hold {have} sat; the round needs about {need}"
                )));
            }
        }
    }
}

/// Choose coins held outside this wallet (a Lightning node's). Unlike [`choose_coins`], none of them has to
/// be fit to commit to: the node cannot prove a PoDLE, so the commitment comes from another coin.
///
/// The smallest single coin that covers the amount and [`estimated_cost`] is taken. Merging coins shows
/// they have one owner, and each of these is a different channel's, so it happens only with `merge`, and
/// then largest first.
pub fn choose_external(
    cfg: &TakerConfig,
    mut coins: Vec<(OutPoint, TxOut)>,
    merge: bool,
) -> Result<Vec<(OutPoint, TxOut)>, TakerError> {
    coins.sort_by_key(|(_, out)| out.value);
    let need_one = cfg
        .amount
        .saturating_add(estimated_cost(cfg, 1, ASSUMED_MAKER_INPUTS));
    if let Some(at) = coins
        .iter()
        .position(|(_, out)| out.value.to_sat() >= need_one)
    {
        return Ok(vec![coins.swap_remove(at)]);
    }
    if !merge {
        return Err(TakerError::Funds(format!(
            "no single coin holds the {need_one} sat the round needs, and merging coins of different \
             channels, which links them, was not asked for"
        )));
    }
    coins.reverse();
    let mut chosen = Vec::new();
    let mut have = 0u64;
    for coin in coins {
        have = have.saturating_add(coin.1.value.to_sat());
        chosen.push(coin);
        let need =
            cfg.amount
                .saturating_add(estimated_cost(cfg, chosen.len(), ASSUMED_MAKER_INPUTS));
        if have >= need {
            return Ok(chosen);
        }
    }
    let need = cfg.amount.saturating_add(estimated_cost(
        cfg,
        chosen.len().max(1),
        ASSUMED_MAKER_INPUTS,
    ));
    Err(TakerError::Funds(format!(
        "the coins hold {have} sat; the round needs about {need}"
    )))
}

/// The PoDLE for one of our UTXOs (`tr0` uses the BIP86 output secret, `wsh0` adds the cosigner).
pub fn podle_for(
    wallet: &PitWallet,
    m: u32,
    utxo: &LocalOutput,
    index: u8,
) -> Result<Podle, TakerError> {
    let keys = wallet
        .utxo_keys(m, utxo)
        .map_err(|e| TakerError::Internal(e.to_string()))?;
    let secp = Secp256k1::new();
    let secret: SecretKey = match wallet.pit() {
        Pit::Tr0 => taproot_output_secret(&secp, keys.auth()),
        _ => *keys.auth(),
    };
    generate(
        &secp,
        &secret,
        &utxo.outpoint.to_string(),
        index,
        keys.cosigner_public(),
    )
    .map_err(|e| TakerError::Internal(e.to_string()))
}

/// Why a round failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TakerError {
    /// A maker misbehaved or refused (its nick and why), and the round cannot go on without it.
    Maker(String, String),
    /// We cannot build the transaction (funds, fees).
    Funds(String),
    /// Out of order, or internal.
    Internal(String),
}

impl std::fmt::Display for TakerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "taker: {self:?}")
    }
}

impl std::error::Error for TakerError {}

/// Where the round is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Waiting for makers.
    Waiting,
    /// Every maker input is signed; the taker may now (after a channel's `funding_signed`) call `finish`.
    MakersSigned,
}

struct MakerIo {
    utxos: Vec<(OutPoint, TxOut)>,
    cj_script: ScriptBuf,
    change_script: ScriptBuf,
}

impl MakerIo {
    /// Whether two makers claim one coin or one address.
    fn collides(&self, other: &MakerIo) -> bool {
        self.utxos
            .iter()
            .any(|(ours, _)| other.utxos.iter().any(|(theirs, _)| ours == theirs))
            || [&self.cj_script, &self.change_script]
                .into_iter()
                .any(|script| *script == other.cj_script || *script == other.change_script)
    }
}

struct MakerSlot {
    offer: Offer,
    cjfee: u64,
    /// The session the maker's `!ioauth` proved.
    session: Option<Session>,
    /// That session's NaCl public key from `!pubkey`, lowercase hex: what its `!ioauth` signature covers.
    maker_nacl: String,
    /// Every distinct key signed by this maker that reached us as a `!pubkey`, with its session, each
    /// answered with an `!auth`. A signed `!pubkey` from another exchange can be delivered here, since the
    /// signature does not cover the recipient, so the first one is not necessarily this round's; the one that
    /// decrypts the maker's `!ioauth` is.
    candidates: Vec<Candidate>,
    io: Option<MakerIo>,
}

impl MakerSlot {
    /// What the maker gets back from inputs worth `total`: refused if they do not cover the amount, or leave
    /// less than the change threshold.
    fn change(&self, nick: &str, total: u64, amount: u64) -> Result<u64, TakerError> {
        let change = (total + self.cjfee)
            .checked_sub(amount + self.offer.txfee)
            .ok_or_else(|| err(nick, "inputs do not cover the amount"))?;
        if change < MAKER_CHANGE_THRESHOLD_SAT {
            return Err(err(nick, "maker change below the threshold"));
        }
        Ok(change)
    }
}

/// Most `!pubkey` keys answered per maker that came by a route where anyone could have delivered them (a
/// relaying directory, an IRC server). The first ones stay and later ones are ignored, so keys harvested from
/// the maker and delivered after its real one cannot push that one out, and each costs at most one `!auth`.
pub const MAX_PUBKEY_CANDIDATES: usize = 16;

/// Most `!pubkey` keys answered per maker that came first-hand (see `Channel::first_hand`): only the maker
/// can write those, so they cannot be crowded out by keys harvested from it, and they have a table of their
/// own. A maker that starts the exchange again (joinmarket-clientserver's does when it gets a `!fill` twice)
/// answers with a new key and only that session is live, so when the table is full the newest replaces the
/// oldest.
pub const MAX_FIRST_HAND_PUBKEYS: usize = 4;

/// A key a maker's `!pubkey` offered, and the session with it that its `!auth` was encrypted for.
struct Candidate {
    key: String,
    session: Session,
    /// Whether it came by a route only the maker (or the connection to it) could write to.
    first_hand: bool,
}

/// A taker running one CoinJoin.
pub struct Taker {
    cfg: TakerConfig,
    nacl: NaclKeypair,
    podle: Podle,
    mixdepth: u32,
    inputs: Vec<(OutPoint, TxOut)>,
    cj_script: ScriptBuf,
    change_script: ScriptBuf,
    makers: BTreeMap<String, MakerSlot>,
    /// The fewest makers the round may go on with: all it asked for, unless [`Taker::allow_fewer_makers`]
    /// lowered it. Whoever carries the lines, or another maker in the round, can get an honest maker left
    /// out, so this floor is what stops them from whittling a round down to the makers they run.
    min_makers: usize,
    /// Whether a `!pubkey` that did not come first-hand is ignored altogether
    /// ([`Taker::require_first_hand`]).
    only_first_hand: bool,
    /// Whether every input is spent with no change of ours ([`Taker::sweep`]).
    sweep: bool,
    /// The coinjoin fees of the makers [`Taker::start`] filled: a sweep's mining fee grows by the fees of
    /// makers left out after that, and by nothing else.
    filled_cjfees: u64,
    /// The mining fee a sweep priced in [`Taker::start`] (what it leaves for the miners when every maker
    /// filled stays and brings at most [`ASSUMED_MAKER_INPUTS`]).
    sweep_mining: u64,
    tx: Option<Transaction>,
    prevouts: Vec<TxOut>,
    witnesses: BTreeMap<usize, Witness>,
}

impl std::fmt::Debug for Taker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Taker")
            .field("pit", &self.cfg.pit)
            .field("makers", &self.makers.len())
            .finish()
    }
}

fn err(nick: &str, why: impl Into<String>) -> TakerError {
    TakerError::Maker(nick.to_string(), why.into())
}

impl Taker {
    /// A taker spending `inputs` of mixdepth `mixdepth` (`podle` commits to one of our UTXOs), paying
    /// `cfg.amount` to `cj_script` (an address of ours, or a channel funding output) and change to
    /// `change_script`.
    pub fn new(
        cfg: TakerConfig,
        mixdepth: u32,
        inputs: Vec<(OutPoint, TxOut)>,
        podle: Podle,
        cj_script: ScriptBuf,
        change_script: ScriptBuf,
    ) -> Result<Taker, TakerError> {
        if inputs.is_empty()
            || !inputs
                .iter()
                .all(|(_, o)| in_family(cfg.pit, &o.script_pubkey))
        {
            return Err(TakerError::Funds("inputs must be of the pit".into()));
        }
        if !in_family(cfg.pit, &cj_script) || !in_family(cfg.pit, &change_script) {
            return Err(TakerError::Funds("outputs must be of the pit".into()));
        }
        Ok(Taker {
            min_makers: cfg.makers,
            only_first_hand: false,
            sweep: false,
            filled_cjfees: 0,
            sweep_mining: 0,
            cfg,
            nacl: NaclKeypair::generate(),
            podle,
            mixdepth,
            inputs,
            cj_script,
            change_script,
            makers: BTreeMap::new(),
            tx: None,
            prevouts: Vec::new(),
            witnesses: BTreeMap::new(),
        })
    }

    /// Let the round go on with as few as `min_makers` when others fail. Fewer makers is a smaller anonymity
    /// set, so the default is none: every maker asked for, or no transaction.
    pub fn allow_fewer_makers(mut self, min_makers: usize) -> Result<Taker, TakerError> {
        if min_makers == 0 || min_makers > self.cfg.makers {
            return Err(TakerError::Internal(
                "the minimum of makers must be from 1 to the number asked for".into(),
            ));
        }
        self.min_makers = min_makers;
        Ok(self)
    }

    /// Answer a maker's `!pubkey` only when it came first-hand (`Channel::first_hand`: Nostr, or a direct
    /// onion connection). A relaying directory or an IRC server can deliver any line a maker ever signed, so
    /// the key in a relayed `!pubkey` need not be the maker's own for this round; with this, the taker never
    /// answers one. A maker that answers only through a relay (JoinMarket-NG's makers do, whatever route the
    /// `!fill` took) cannot be filled at all, so it is off by default.
    pub fn require_first_hand(mut self) -> Taker {
        self.only_first_hand = true;
        self
    }

    /// Spend every input with no change output of ours, as joinmarket's sweep does: the round's amount is
    /// worked out in [`Taker::start`] from the chosen makers' fees ([`sweep_amount`]), and `cfg.amount` is only
    /// the most it may be: give the inputs' total, or the amount is held down and the rest would go to the
    /// miners, which `start` refuses. What is left over after the amount and the maker fees is the mining fee;
    /// a maker bringing more than [`ASSUMED_MAKER_INPUTS`] inputs, which the estimate allowed for, is left out
    /// like any whose `!ioauth` does not hold up; a fee left below half the target rate (or 1 sat/vB) is
    /// refused, and so is one above what was priced at the fill plus the fees of makers left out after they
    /// were filled, as a bug. Makers see an ordinary round.
    pub fn sweep(mut self) -> Taker {
        self.sweep = true;
        self
    }

    /// Whether `offer` covers every amount the round can come to. Offers are chosen for `cfg.amount`, but a sweep
    /// sends less, how much less being known only once its makers are: an offer whose least size lies between
    /// the two would be chosen and then end the round.
    pub fn covers(&self, offer: &Offer) -> bool {
        !self.sweep || offer.minsize <= least_sweep_amount(&self.cfg, self.inputs.len())
    }

    /// What the miners get, once the transaction is built.
    pub fn mining_fee(&self) -> Option<u64> {
        let tx = self.tx.as_ref()?;
        let sum = |outs: &[TxOut]| {
            outs.iter()
                .fold(0u64, |sum, out| sum.saturating_add(out.value.to_sat()))
        };
        sum(&self.prevouts).checked_sub(sum(&tx.output))
    }

    /// The round's amount: `cfg.amount`, or for a sweep, once [`Taker::start`] has run, what it worked out.
    pub fn amount(&self) -> u64 {
        self.cfg.amount
    }

    /// How many makers are still in the round.
    pub fn makers_in_round(&self) -> usize {
        self.makers.len()
    }

    /// The nicks of the makers still in the round.
    pub fn maker_nicks(&self) -> Vec<String> {
        self.makers.keys().cloned().collect()
    }

    /// Send `!fill` to the chosen makers.
    pub fn start(&mut self, chosen: Vec<(String, Offer)>) -> Result<Vec<Outgoing>, TakerError> {
        if chosen.len() < self.cfg.makers {
            return Err(TakerError::Funds("not enough suitable offers".into()));
        }
        if self.sweep {
            let total = self
                .inputs
                .iter()
                .fold(0u64, |sum, (_, out)| sum.saturating_add(out.value.to_sat()));
            let bound = self.cfg.amount;
            self.cfg.amount = sweep_amount(&self.cfg, self.inputs.len(), total, &chosen)?;
            // What the miners get once the amount and the fees are paid: the estimate, and the few satoshis that
            // fees in whole satoshis leave over. The contributions first: the amount and the fees can be more
            // than our coins alone.
            let (txfees, cjfees) =
                chosen
                    .iter()
                    .fold((0u64, 0u64), |(txfees, cjfees), (_, offer)| {
                        (
                            txfees.saturating_add(offer.txfee),
                            cjfees.saturating_add(offer.fee_for(self.cfg.amount).unwrap_or(0)),
                        )
                    });
            self.sweep_mining = total
                .saturating_add(txfees)
                .saturating_sub(self.cfg.amount)
                .saturating_sub(cjfees);
            // An amount held down by its bound leaves the rest of the coins to the miners as well. Nobody priced
            // that, so the round ends here, before any `!fill`.
            let estimate = sweep_mining_estimate(&self.cfg, self.inputs.len(), chosen.len());
            if self.cfg.amount == bound && self.sweep_mining > estimate {
                return Err(TakerError::Internal(format!(
                    "the sweep is held to {bound} sat, which would leave {} sat of mining fee where {estimate} \
                     is the estimate",
                    self.sweep_mining
                )));
            }
            // Makers check the committed coin against the amount they are sent, known only now: a coin worth
            // less than they accept is refused here, before any `!fill` goes out.
            let committed = self.podle.outpoint().ok().and_then(|committed| {
                self.inputs
                    .iter()
                    .find(|(outpoint, _)| *outpoint == committed)
            });
            if let Some((_, coin)) = committed
                && u128::from(coin.value.to_sat()) * 100
                    < u128::from(self.cfg.amount) * u128::from(PODLE_MIN_PERCENT)
            {
                return Err(TakerError::Funds(format!(
                    "no coin to commit to: makers ask for one worth {PODLE_MIN_PERCENT} % of the amount, and \
                     the committed coin holds {} sat of the sweep's {} sat once fees are paid",
                    coin.value.to_sat(),
                    self.cfg.amount
                )));
            }
        }
        let commitment = self.podle.commitment_string();
        let mut out = Vec::new();
        for (nick, offer) in chosen {
            let cjfee = offer
                .fee_for(self.cfg.amount)
                .ok_or_else(|| err(&nick, "amount out of range"))?;
            out.push(Outgoing::Private {
                to: nick.clone(),
                command: "fill".into(),
                body: format!(
                    "{} {} {} {commitment}",
                    offer.oid,
                    self.cfg.amount,
                    self.nacl.public_hex()
                ),
            });
            self.makers.insert(
                nick,
                MakerSlot {
                    offer,
                    cjfee,
                    session: None,
                    maker_nacl: String::new(),
                    candidates: Vec::new(),
                    io: None,
                },
            );
        }
        self.filled_cjfees = self
            .makers
            .values()
            .fold(0u64, |sum, slot| sum.saturating_add(slot.cjfee));
        Ok(out)
    }

    /// The unsigned transaction, once built (for a channel's `funding_created`).
    pub fn unsigned_tx(&self) -> Option<&Transaction> {
        self.tx.as_ref()
    }

    /// Every input's prevout, in order, once the transaction is built.
    pub fn prevouts(&self) -> &[TxOut] {
        &self.prevouts
    }

    /// Handle a verified command from maker `from`. A stray line is ignored (`Ok` with nothing to send). A
    /// maker that fails, by an `!ioauth` that does not hold up or by `!error`, leaves the round; an error means
    /// the round cannot go on without it. A driver on a channel that does not authenticate senders should not
    /// pass `!error` on: anyone could have delivered it.
    pub fn handle(
        &mut self,
        from: &str,
        command: Command,
        chain: &impl ChainLookup,
    ) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        self.handle_from(from, command, chain, false)
    }

    /// [`Taker::handle`] for a line that came by a route where `first_hand` says only the maker (or its own
    /// connection to us) could have written it: `Channel::first_hand`. `handle` takes a line as relayed.
    pub fn handle_from(
        &mut self,
        from: &str,
        command: Command,
        chain: &impl ChainLookup,
        first_hand: bool,
    ) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        if !self.makers.contains_key(from) {
            return Ok(self.stray());
        }
        match command {
            Command::Pubkey { nacl_pubkey, .. } => self.on_pubkey(from, &nacl_pubkey, first_hand),
            Command::Encrypted { name, ciphertext } if name == "ioauth" => {
                self.on_ioauth(from, &ciphertext, chain)
            }
            Command::Encrypted { name, ciphertext } if name == "sig" => {
                self.on_sig(from, &ciphertext)
            }
            Command::Error(e) => {
                let why = format!(
                    "maker error: {}",
                    e.chars()
                        .filter(|c| c.is_ascii_graphic() || *c == ' ')
                        .take(80)
                        .collect::<String>()
                );
                self.drop_maker(from, why, chain)
            }
            _ => Ok(self.stray()),
        }
    }

    fn on_pubkey(
        &mut self,
        from: &str,
        maker_nacl: &str,
        first_hand: bool,
    ) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        if self.only_first_hand && !first_hand {
            return Ok(self.stray());
        }
        let revelation = self.podle.revelation();
        let slot = self
            .makers
            .get_mut(from)
            .ok_or_else(|| err(from, "unknown"))?;
        let key = maker_nacl.to_ascii_lowercase();
        let of_this_kind = slot
            .candidates
            .iter()
            .filter(|c| c.first_hand == first_hand)
            .count();
        if slot.session.is_some()
            || (!first_hand && of_this_kind >= MAX_PUBKEY_CANDIDATES)
            || slot.candidates.iter().any(|c| c.key == key)
        {
            return Ok(self.stray());
        }
        // The signature does not cover the command, so this may be another of the maker's lines relabelled:
        // it says nothing against the maker.
        let Ok(session) = self.nacl.session(maker_nacl) else {
            return Ok(self.stray());
        };
        let body = session
            .encrypt(&revelation)
            .map_err(|e| TakerError::Internal(e.to_string()))?;
        if first_hand && of_this_kind >= MAX_FIRST_HAND_PUBKEYS {
            // The maker started again: only its newest key is live.
            if let Some(oldest) = slot.candidates.iter().position(|c| c.first_hand) {
                slot.candidates.remove(oldest);
            }
        }
        slot.candidates.push(Candidate {
            key,
            session,
            first_hand,
        });
        Ok((
            vec![Outgoing::Private {
                to: from.to_string(),
                command: "auth".into(),
                body,
            }],
            Progress::Waiting,
        ))
    }

    fn address_script(&self, from: &str, address: &str) -> Result<ScriptBuf, TakerError> {
        let address: Address = address
            .parse::<Address<vortex_ng_core::bitcoin::address::NetworkUnchecked>>()
            .map_err(|_| err(from, "bad address"))?
            .require_network(self.cfg.network)
            .map_err(|_| err(from, "address for another network"))?;
        let script = address.script_pubkey();
        if !in_family(self.cfg.pit, &script) {
            return Err(err(from, "address not of the pit's type"));
        }
        Ok(script)
    }

    fn on_ioauth(
        &mut self,
        from: &str,
        ciphertext: &str,
        chain: &impl ChainLookup,
    ) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        let Some((candidate, plaintext, maker_nacl)) = self.open_ioauth(from, ciphertext) else {
            return Ok(self.stray());
        };
        // It decrypted with a session of this round, so the maker wrote it: unlike a line that merely verifies,
        // nobody else can have made it fail these checks, which look at nothing another maker declared.
        let io = match self.check_ioauth(from, &plaintext, &maker_nacl, chain) {
            Ok(io) => io,
            Err(TakerError::Maker(_, why)) => return self.drop_maker(from, why, chain),
            Err(other) => return Err(other),
        };
        // Only one key need control a maker's inputs, so a maker can declare another's coin. Who lied cannot
        // be told from here, and keeping the first to claim it would let a liar push out an honest maker.
        let mut claimants: Vec<String> = self
            .makers
            .iter()
            .filter(|(nick, slot)| {
                nick.as_str() != from && slot.io.as_ref().is_some_and(|other| other.collides(&io))
            })
            .map(|(nick, _)| nick.clone())
            .collect();
        if !claimants.is_empty() {
            claimants.push(from.to_string());
            return self.drop_makers(&claimants, "two makers claim one coin or address", chain);
        }
        let slot = self
            .makers
            .get_mut(from)
            .ok_or_else(|| err(from, "unknown"))?;
        let Candidate { session, .. } = slot.candidates.swap_remove(candidate);
        slot.candidates.clear();
        slot.session = Some(session);
        slot.maker_nacl = maker_nacl;
        slot.io = Some(io);
        self.build_when_ready(chain)
    }

    /// The `!ioauth` plaintext, if the line is one this round is waiting for: which candidate session opened
    /// it, the text, and that session's maker key.
    fn open_ioauth(&self, from: &str, ciphertext: &str) -> Option<(usize, String, String)> {
        let slot = self.makers.get(from)?;
        if slot.io.is_some() {
            return None;
        }
        // Before `!pubkey`, or for none of the sessions we offered: not this round's.
        slot.candidates
            .iter()
            .enumerate()
            .find_map(|(i, candidate)| {
                let plaintext = candidate.session.decrypt(ciphertext).ok()?;
                Some((i, plaintext, candidate.key.clone()))
            })
    }

    /// Everything a maker's `!ioauth` claims, against the chain and the rest of the round.
    fn check_ioauth(
        &self,
        from: &str,
        plaintext: &str,
        maker_nacl: &str,
        chain: &impl ChainLookup,
    ) -> Result<MakerIo, TakerError> {
        let secp = Secp256k1::new();
        let pit = self.cfg.pit;
        let io = Ioauth::parse(plaintext).ok_or_else(|| err(from, "malformed !ioauth"))?;
        if io.utxos.len() > self.cfg.max_maker_utxos {
            return Err(err(from, "too many inputs"));
        }
        // A sweep priced its mining fee for this many inputs per maker: more would leave it short, and the
        // maker is left out like any whose !ioauth does not hold up.
        if self.sweep && io.utxos.len() > ASSUMED_MAKER_INPUTS {
            return Err(err(from, "more inputs than a sweep allows for"));
        }
        // The maker's auth key must have signed the maker's own NaCl key, as hex (reference JoinMarket
        // `auth_counterparty`): the key we encrypt to belongs to whoever controls the declared UTXO.
        if !sigmsg::verify(
            &secp,
            maker_nacl.as_bytes(),
            &io.btc_signature,
            &io.auth_pubkey,
        ) {
            return Err(err(from, "auth signature"));
        }
        // Every declared UTXO: none of ours, none twice, on chain, confirmed, of the pit's family.
        let mut seen: BTreeSet<OutPoint> = self.inputs.iter().map(|(o, _)| *o).collect();
        let mut utxos = Vec::with_capacity(io.utxos.len());
        for op in &io.utxos {
            if !seen.insert(*op) {
                return Err(err(from, "duplicate input"));
            }
            let u = chain
                .utxo(op)
                .map_err(TakerError::Internal)?
                .ok_or_else(|| err(from, "input not found"))?;
            if u.confirmations == 0 || !in_family(pit, &u.script_pubkey) {
                return Err(err(from, "input unconfirmed or of another type"));
            }
            if !u.is_ripe() {
                return Err(err(from, "input is a mining reward too young to be spent"));
            }
            utxos.push((
                *op,
                TxOut {
                    value: u.value,
                    script_pubkey: u.script_pubkey,
                },
            ));
        }
        // The auth key controls one of them.
        let auth_spk = match (pit, io.auth_cosigner) {
            (Pit::Sw0, None) => {
                ScriptBuf::new_p2wpkh(&CompressedPublicKey(io.auth_pubkey).wpubkey_hash())
            }
            (Pit::Tr0, None) => {
                let (internal, _) = io.auth_pubkey.x_only_public_key();
                ScriptBuf::new_p2tr(&secp, internal, None)
            }
            (Pit::Wsh0, Some(c)) => {
                wsh0_script_pubkey(&io.auth_pubkey, &c).ok_or_else(|| err(from, "auth keys"))?
            }
            _ => return Err(err(from, "auth key form")),
        };
        if !utxos.iter().any(|(_, o)| o.script_pubkey == auth_spk) {
            return Err(err(from, "auth key controls no declared input"));
        }
        let cj_script = self.address_script(from, &io.cj_address)?;
        let change_script = self.address_script(from, &io.change_address)?;
        if cj_script == change_script {
            return Err(err(from, "same coinjoin and change address"));
        }
        // None of our scripts either (address reuse would link outputs).
        let taken = [&self.cj_script, &self.change_script];
        if taken.contains(&&cj_script) || taken.contains(&&change_script) {
            return Err(err(from, "address already used in this round"));
        }
        let total: u64 = utxos.iter().map(|(_, o)| o.value.to_sat()).sum();
        self.makers
            .get(from)
            .ok_or_else(|| err(from, "unknown"))?
            .change(from, total, self.cfg.amount)?;
        Ok(MakerIo {
            utxos,
            cj_script,
            change_script,
        })
    }

    /// Build and send the transaction once every maker still in the round has answered.
    fn build_when_ready(
        &mut self,
        chain: &impl ChainLookup,
    ) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        if self.tx.is_none() && self.makers.values().all(|s| s.io.is_some()) {
            return self.build_and_send(chain);
        }
        Ok((Vec::new(), Progress::Waiting))
    }

    /// Take a failed maker out of the round ([`Taker::drop_makers`]). Once the transaction has gone out, every maker
    /// in it has to sign that transaction, so the round ends; before that it goes on if enough makers remain.
    fn drop_maker(
        &mut self,
        nick: &str,
        why: impl Into<String>,
        chain: &impl ChainLookup,
    ) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        self.drop_makers(&[nick.to_string()], why, chain)
    }

    /// Take several makers out of the round at once, `why` being what the error says of the first. Once the
    /// transaction has gone out, or when too few makers would remain, the round ends instead. The transaction goes
    /// out now if all that remain have answered.
    pub fn drop_makers(
        &mut self,
        nicks: &[String],
        why: impl Into<String>,
        chain: &impl ChainLookup,
    ) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        let left = self.makers.keys().filter(|n| !nicks.contains(n)).count();
        if self.tx.is_some() || left < self.min_makers {
            let named = nicks.first().map_or("", String::as_str);
            return Err(err(named, why));
        }
        for nick in nicks {
            self.makers.remove(nick);
        }
        self.build_when_ready(chain)
    }

    /// The makers have had their time to answer: go on with those that did, if they are enough, and send them
    /// the transaction. With too few it does nothing, and a late answer can still make up the number.
    pub fn go_on_without_silent(
        &mut self,
        chain: &impl ChainLookup,
    ) -> Result<Vec<Outgoing>, TakerError> {
        let answered = self.makers.values().filter(|s| s.io.is_some()).count();
        if self.tx.is_some() || answered < self.min_makers || answered == self.makers.len() {
            return Ok(Vec::new());
        }
        self.makers.retain(|_, slot| slot.io.is_some());
        Ok(self.build_when_ready(chain)?.0)
    }

    /// The makers that answered will soon keep their coins for us no longer: go on with them now, as
    /// [`Taker::go_on_without_silent`] does. If they are too few the round ends here, and the error names one that did
    /// not answer. It does nothing once the transaction has gone out.
    pub fn wait_no_longer(
        &mut self,
        chain: &impl ChainLookup,
    ) -> Result<Vec<Outgoing>, TakerError> {
        let txs = self.go_on_without_silent(chain)?;
        let silent = self.makers.iter().find(|(_, slot)| slot.io.is_none());
        match silent {
            Some((nick, _)) if self.tx.is_none() => Err(err(
                nick,
                "it did not answer in time, and the round cannot go on without it",
            )),
            _ => Ok(txs),
        }
    }

    fn build_and_send(
        &mut self,
        chain: &impl ChainLookup,
    ) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        let (pit, amount) = (self.cfg.pit, self.cfg.amount);
        let mut inputs: Vec<(OutPoint, TxOut)> = self.inputs.clone();
        let mut outputs = vec![TxOut {
            value: Amount::from_sat(amount),
            script_pubkey: self.cj_script.clone(),
        }];
        let (mut fees_to_makers, mut maker_txfees) = (0u64, 0u64);
        for (nick, slot) in &self.makers {
            let io = slot.io.as_ref().ok_or_else(|| err(nick, "no !ioauth"))?;
            let total: u64 = io.utxos.iter().map(|(_, o)| o.value.to_sat()).sum();
            let change = slot.change(nick, total, amount)?;
            inputs.extend(io.utxos.iter().cloned());
            outputs.push(TxOut {
                value: Amount::from_sat(amount),
                script_pubkey: io.cj_script.clone(),
            });
            outputs.push(TxOut {
                value: Amount::from_sat(change),
                script_pubkey: io.change_script.clone(),
            });
            fees_to_makers += slot.cjfee;
            maker_txfees += slot.offer.txfee;
        }
        let our_total: u64 = self.inputs.iter().map(|(_, o)| o.value.to_sat()).sum();
        let weight = |n_out: usize| {
            OVERHEAD_WU
                + inputs.len() as u64 * input_weight(pit)
                + n_out as u64 * output_weight(pit)
        };
        let fee_for = |w: u64| (w * self.cfg.fee_rate_sat_per_kwu).div_ceil(1000);
        let with_change = fee_for(weight(outputs.len() + 1)).saturating_sub(maker_txfees);
        let spent = amount + fees_to_makers;
        let taker_change = our_total.saturating_sub(spent + with_change);
        if self.sweep {
            // No change: everything left after the amount and the maker fees is the mining fee. The makers' txfee
            // contributions count before the subtraction, as `sweep_amount` counted them: when they are more than
            // the mining fee, the amount and the fees are more than our coins alone.
            let paid = our_total
                .saturating_add(maker_txfees)
                .checked_sub(spent)
                .ok_or_else(|| {
                    TakerError::Funds(
                        "inputs do not cover the sweep's amount and maker fees".into(),
                    )
                })?;
            let w = weight(outputs.len());
            let floor =
                (w * (self.cfg.fee_rate_sat_per_kwu / 2).max(MIN_RELAY_SAT_PER_KWU)).div_ceil(1000);
            if paid < floor {
                return Err(TakerError::Funds(format!(
                    "the makers brought more inputs than the sweep allowed for: {paid} sat of mining fee \
                     left, at least {floor} needed"
                )));
            }
            // Never more than the fee the sweep priced at the fill, plus the fees of makers left out since:
            // anything more is a bug, and would go to the miners.
            let left_out = self.filled_cjfees.saturating_sub(fees_to_makers);
            let ceiling = self.sweep_mining.saturating_add(left_out);
            if paid > ceiling {
                return Err(TakerError::Internal(format!(
                    "the sweep would pay {paid} sat of mining fee where at most {ceiling} was priced"
                )));
            }
        } else if taker_change > TAKER_DUST_SAT {
            outputs.push(TxOut {
                value: Amount::from_sat(taker_change),
                script_pubkey: self.change_script.clone(),
            });
        } else {
            let without = fee_for(weight(outputs.len())).saturating_sub(maker_txfees);
            if our_total < spent + without {
                return Err(TakerError::Funds(
                    "inputs do not cover amount, maker fees and mining fee".into(),
                ));
            }
        }
        shuffle(&mut inputs);
        shuffle(&mut outputs);
        let tip = chain.tip_height().map_err(TakerError::Internal)?;
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_height(tip)
                .map_err(|e| TakerError::Internal(e.to_string()))?,
            input: inputs
                .iter()
                .map(|(o, _)| TxIn {
                    previous_output: *o,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
                    witness: Witness::new(),
                })
                .collect(),
            output: outputs,
        };
        self.prevouts = inputs.into_iter().map(|(_, o)| o).collect();
        let b64 = STANDARD.encode(serialize(&tx));
        let mut out = Vec::new();
        for (nick, slot) in &self.makers {
            let session = slot
                .session
                .as_ref()
                .ok_or_else(|| err(nick, "no session"))?;
            let body = session
                .encrypt(&b64)
                .map_err(|e| err(nick, e.to_string()))?;
            out.push(Outgoing::Private {
                to: nick.clone(),
                command: "tx".into(),
                body,
            });
        }
        self.tx = Some(tx);
        Ok((out, Progress::Waiting))
    }

    fn on_sig(
        &mut self,
        from: &str,
        ciphertext: &str,
    ) -> Result<(Vec<Outgoing>, Progress), TakerError> {
        let Some(tx) = self.tx.as_ref() else {
            return Ok(self.stray());
        };
        let Some(slot) = self.makers.get(from) else {
            return Ok(self.stray());
        };
        let (Some(session), Some(io)) = (slot.session.as_ref(), slot.io.as_ref()) else {
            return Ok(self.stray());
        };
        let Ok(payload) = session.decrypt(ciphertext) else {
            return Ok(self.stray());
        };
        let secp = Secp256k1::verification_only();
        let theirs: BTreeSet<OutPoint> = io.utxos.iter().map(|(o, _)| *o).collect();
        let mut placed = false;
        for (index, input) in tx.input.iter().enumerate() {
            if !theirs.contains(&input.previous_output) || self.witnesses.contains_key(&index) {
                continue;
            }
            if let Ok(witness) =
                verify_sig(&secp, self.cfg.pit, &payload, tx, index, &self.prevouts)
            {
                self.witnesses.insert(index, witness);
                placed = true;
                break;
            }
        }
        // A signature already taken (a duplicate delivery) or one that fits none of the maker's inputs. A maker
        // that never sends a good one fails the round at its deadline.
        if !placed {
            return Ok(self.stray());
        }
        Ok((Vec::new(), self.progress()))
    }

    /// Where the round is: every maker input signed, or still waiting.
    pub fn progress(&self) -> Progress {
        let maker_inputs: usize = self
            .makers
            .values()
            .filter_map(|s| s.io.as_ref())
            .map(|io| io.utxos.len())
            .sum();
        if self.tx.is_some() && self.witnesses.len() == maker_inputs {
            Progress::MakersSigned
        } else {
            Progress::Waiting
        }
    }

    /// A line that verifies but does not belong to the round as it stands: a duplicate, a line from another
    /// exchange, one out of order, or an encrypted line that does not decrypt with the maker's session. It
    /// is ignored, and the round stays where it is (ADR 0007: on channels where a directory or server
    /// forwards lines, anyone who saw a line can deliver it again). A maker that really fails to answer is
    /// caught by the round's deadline.
    fn stray(&self) -> (Vec<Outgoing>, Progress) {
        (Vec::new(), self.progress())
    }

    /// Sign our own inputs (after every maker's, and after any channel's `funding_signed`) and return the
    /// complete transaction.
    pub fn finish(
        &mut self,
        signer: &(impl InputSigner + ?Sized),
    ) -> Result<Transaction, TakerError> {
        let mut tx = self
            .tx
            .clone()
            .ok_or_else(|| TakerError::Internal("no transaction".into()))?;
        let maker_inputs: usize = self
            .makers
            .values()
            .filter_map(|s| s.io.as_ref())
            .map(|io| io.utxos.len())
            .sum();
        if self.witnesses.len() != maker_inputs {
            return Err(TakerError::Internal("makers have not all signed".into()));
        }
        let ours: Vec<OutPoint> = self.inputs.iter().map(|(o, _)| *o).collect();
        let signed = signer
            .sign_own_inputs(self.mixdepth, &tx, &self.prevouts, &ours)
            .map_err(TakerError::Internal)?;
        if signed.len() != ours.len() {
            return Err(TakerError::Internal(
                "could not sign every input of ours".into(),
            ));
        }
        let secp = Secp256k1::verification_only();
        for (index, payload) in signed {
            // A signer outside this process answers for our inputs and no others: a witness it returned
            // for a maker's input must not replace the maker's.
            if !tx
                .input
                .get(index)
                .is_some_and(|input| ours.contains(&input.previous_output))
            {
                return Err(TakerError::Internal(format!(
                    "the signer answered for input {index}, which is not ours"
                )));
            }
            let witness = verify_sig(&secp, self.cfg.pit, &payload, &tx, index, &self.prevouts)
                .map_err(|e| TakerError::Internal(e.to_string()))?;
            self.witnesses.insert(index, witness);
        }
        for (index, witness) in &self.witnesses {
            tx.input[*index].witness = witness.clone();
        }
        if tx.input.iter().any(|i| i.witness.is_empty()) {
            return Err(TakerError::Internal("unsigned input left".into()));
        }
        Ok(tx)
    }
}

#[cfg(test)]
mod tests;
