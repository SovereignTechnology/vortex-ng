//! The PSBTs of a pool's other peers, in either version. What is written here is version 0, which every client reads.
//! But Bitcoin Core makes version 2 (BIP 370) since its release 32, and joinstr's command line client sends what its
//! node has made.

use std::collections::BTreeMap;

use bitcoin::absolute::LockTime;
use bitcoin::base64::Engine as _;
use bitcoin::base64::prelude::BASE64_STANDARD;
use bitcoin::consensus::Decodable;
use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::{OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, VarInt};

use crate::tx::TxError;

/// What every PSBT begins with.
const MAGIC: &[u8] = b"psbt\xff";

/// One map of a PSBT: its values by their keys. A key is the type of a field and what else belongs to it.
type Map = BTreeMap<Vec<u8>, Vec<u8>>;

/// The PSBT in `text` (base64). One of version 2 comes back as the version 0 that says the same.
pub(crate) fn read(text: &str) -> Result<Psbt, TxError> {
    let version_0 = |bytes: &[u8]| Psbt::deserialize(bytes).ok();
    BASE64_STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|bytes| version_0(&bytes).or_else(|| version_0(&from_version_2(&bytes)?)))
        .ok_or(TxError::Registration("unreadable PSBT"))
}

/// A PSBT of version 2 in the form of version 0: the fields that BIP 370 has in place of the unsigned transaction
/// become that transaction, and all others stay. `None` for any other version, and when a field that is needed is
/// missing, is there twice or cannot be read.
fn from_version_2(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut maps = maps(bytes)?;
    let (global, others) = maps.split_first_mut()?;
    let version: u32 = take(global, 0xfb, None)?;
    let VarInt(inputs) = take(global, 0x04, None)?;
    let VarInt(outputs) = take(global, 0x05, None)?;
    let (inputs, others) = others.split_at_mut_checked(usize::try_from(inputs).ok()?)?;
    // rust-bitcoin writes a transaction without inputs in another form, which could be read as another transaction.
    if version != 2 || inputs.is_empty() || usize::try_from(outputs) != Ok(others.len()) {
        return None;
    }
    let tx = Transaction {
        version: take(global, 0x02, None)?,
        lock_time: take(global, 0x03, Some(LockTime::ZERO))?,
        input: inputs.iter_mut().map(input).collect::<Option<_>>()?,
        output: others.iter_mut().map(output).collect::<Option<_>>()?,
    };
    // One that also has the transaction itself is of neither version.
    if global.insert(vec![0x00], serialize(&tx)).is_some() {
        return None;
    }
    Some(written(&maps))
}

/// The input that `map` describes. `None` also for one that asks for a lock time: no transaction of a pool has one.
fn input(map: &mut Map) -> Option<TxIn> {
    if map.contains_key([0x11].as_slice()) || map.contains_key([0x12].as_slice()) {
        return None;
    }
    Some(TxIn {
        previous_output: OutPoint {
            txid: take(map, 0x0e, None)?,
            vout: take(map, 0x0f, None)?,
        },
        sequence: take(map, 0x10, Some(Sequence::MAX))?,
        ..TxIn::default()
    })
}

/// The output that `map` describes.
fn output(map: &mut Map) -> Option<TxOut> {
    Some(TxOut {
        value: take(map, 0x03, None)?,
        script_pubkey: ScriptBuf::from_bytes(map.remove([0x04].as_slice())?),
    })
}

/// What the field of type `kind` holds, which goes out of `map`, or `absent` when there is none.
fn take<T: Decodable>(map: &mut Map, kind: u8, absent: Option<T>) -> Option<T> {
    match map.remove([kind].as_slice()) {
        Some(value) => deserialize(&value).ok(),
        None => absent,
    }
}

/// The maps of a PSBT, up to the end of `bytes`. A key may be in a map once only.
fn maps(bytes: &[u8]) -> Option<Vec<Map>> {
    let mut rest = bytes.strip_prefix(MAGIC)?;
    let mut maps = Vec::new();
    while !rest.is_empty() {
        let mut string = || Vec::<u8>::consensus_decode(&mut rest).ok();
        let mut map = Map::new();
        loop {
            let key = string()?;
            if key.is_empty() {
                break;
            }
            if map.insert(key, string()?).is_some() {
                return None;
            }
        }
        maps.push(map);
    }
    Some(maps)
}

/// The PSBT that consists of `maps`.
fn written(maps: &[Map]) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    for map in maps {
        for string in map.iter().flat_map(|(key, value)| [key, value]) {
            bytes.extend(serialize(string));
        }
        bytes.push(0);
    }
    bytes
}

/// `psbt` in base64, in version 2.
#[cfg(test)]
pub(crate) fn version_2(psbt: &Psbt) -> String {
    let tx = &psbt.unsigned_tx;
    let mut maps = maps(&psbt.serialize()).unwrap();
    let (global, others) = maps.split_first_mut().unwrap();
    let (inputs, outputs) = others.split_at_mut(tx.input.len());
    global.remove([0x00].as_slice()).unwrap();
    global.extend([
        (vec![0x02], serialize(&tx.version)),
        (vec![0x03], serialize(&tx.lock_time)),
        (vec![0x04], serialize(&VarInt::from(tx.input.len()))),
        (vec![0x05], serialize(&VarInt::from(tx.output.len()))),
        (vec![0xfb], serialize(&2u32)),
    ]);
    for (map, input) in inputs.iter_mut().zip(&tx.input) {
        map.extend([
            (vec![0x0e], serialize(&input.previous_output.txid)),
            (vec![0x0f], serialize(&input.previous_output.vout)),
            (vec![0x10], serialize(&input.sequence)),
        ]);
    }
    for (map, output) in outputs.iter_mut().zip(&tx.output) {
        map.extend([
            (vec![0x03], serialize(&output.value)),
            (vec![0x04], output.script_pubkey.to_bytes()),
        ]);
    }
    BASE64_STANDARD.encode(written(&maps))
}

#[cfg(test)]
mod tests {
    use bitcoin::Amount;

    use super::*;

    /// Test vectors of BIP 370, each with the txid of its transaction, or with why it is refused here. Not all of them:
    /// among those left out are the twelve of version 0 that also have a field of version 2, which rust-bitcoin takes.
    const VECTORS: &str = include_str!("testdata/bip370.tsv");

    #[test]
    fn the_test_vectors_of_bip_370_are_read_as_they_say() {
        let (mut taken, mut refused) = (0, 0);
        for line in VECTORS.lines() {
            let [expected, case, text] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
            let txid = read(text).map(|psbt| psbt.unsigned_tx.compute_txid().to_string());
            if ["invalid", "lock time"].contains(&expected) {
                refused += 1;
                assert_eq!(
                    txid,
                    Err(TxError::Registration("unreadable PSBT")),
                    "{case}"
                );
            } else {
                taken += 1;
                assert_eq!(txid.as_deref(), Ok(expected), "{case}");
            }
        }
        assert_eq!((taken, refused), (5, 15));
    }

    /// A PSBT of two inputs and two outputs, with one field of every map filled in.
    fn psbt() -> Psbt {
        let coin = |sats| TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; 34]),
        };
        let input = |vout, sequence| TxIn {
            previous_output: OutPoint {
                txid: coin_txid(),
                vout,
            },
            sequence: Sequence(sequence),
            ..TxIn::default()
        };
        let mut psbt = Psbt::from_unsigned_tx(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::from_consensus(500),
            input: vec![input(1, 0xffff_fffe), input(256, 7)],
            output: vec![coin(1), coin(u64::from(u32::MAX) + 1)],
        })
        .unwrap();
        for input in &mut psbt.inputs {
            input.witness_utxo = Some(coin(5));
            input.final_script_sig = Some(ScriptBuf::new());
        }
        for output in &mut psbt.outputs {
            output.witness_script = Some(ScriptBuf::from_bytes(vec![0x52]));
        }
        psbt
    }

    fn coin_txid() -> bitcoin::Txid {
        "0f0e0d0c0b0a09080706050403020100f0e0d0c0b0a090807060504030201000"
            .parse()
            .unwrap()
    }

    #[test]
    fn version_2_says_the_same_as_version_0() {
        let psbt = psbt();
        assert_eq!(read(&psbt.to_string()).as_ref(), Ok(&psbt));
        assert_eq!(
            read(&format!(" {}\n", version_2(&psbt))).as_ref(),
            Ok(&psbt)
        );
        // What BIP 370 lets a PSBT leave out: the lock time is 0 then, and the sequence number final.
        let mut maps = maps(&BASE64_STANDARD.decode(version_2(&psbt)).unwrap()).unwrap();
        maps[0].remove([0x03].as_slice()).unwrap();
        maps[1].remove([0x10].as_slice()).unwrap();
        let mut short = psbt.clone();
        short.unsigned_tx.lock_time = LockTime::ZERO;
        short.unsigned_tx.input[0].sequence = Sequence::MAX;
        assert_eq!(read(&BASE64_STANDARD.encode(written(&maps))), Ok(short));
    }

    #[test]
    fn a_version_2_that_does_not_add_up_is_refused() {
        let good = maps(&BASE64_STANDARD.decode(version_2(&psbt())).unwrap()).unwrap();
        let refused = |bytes: Vec<u8>| read(&BASE64_STANDARD.encode(bytes)).is_err();
        assert!(!refused(written(&good)));
        // One field of the map `at` holds `value`, or is not there.
        let changed = |at: usize, kind: u8, value: Option<Vec<u8>>| {
            let mut maps = good.clone();
            match value {
                Some(value) => maps[at].insert(vec![kind], value),
                None => maps[at].remove([kind].as_slice()),
            };
            written(&maps)
        };
        let needed = [
            (0, 0x02),
            (0, 0x04),
            (0, 0x05),
            (0, 0xfb),
            (1, 0x0e),
            (2, 0x0f),
            (3, 0x03),
            (4, 0x04),
        ];
        for (at, kind) in needed {
            assert!(refused(changed(at, kind, None)), "{at} {kind:#x}");
        }
        for (at, kind, value) in [
            // The transaction itself beside what describes it.
            (0, 0x00, serialize(&psbt().unsigned_tx)),
            // Another version.
            (0, 0xfb, serialize(&3u32)),
            // More or fewer inputs and outputs than there are.
            (0, 0x04, vec![0]),
            (0, 0x04, vec![1]),
            (0, 0x04, vec![5]),
            (0, 0x04, serialize(&VarInt(u64::MAX))),
            (0, 0x05, vec![1]),
            (0, 0x05, vec![3]),
            (0, 0x05, serialize(&VarInt(u64::MAX))),
            // Numbers that are too long or too short.
            (0, 0x02, vec![2; 5]),
            (0, 0x03, vec![0; 3]),
            (1, 0x0e, vec![1; 31]),
            (1, 0x0f, vec![0; 8]),
            (2, 0x10, vec![0; 5]),
            (3, 0x03, vec![0; 4]),
            // A lock time that an input asks for.
            (1, 0x11, serialize(&500_000_000u32)),
            (2, 0x12, serialize(&1u32)),
        ] {
            assert!(refused(changed(at, kind, Some(value))), "{at} {kind:#x}");
        }
        // No inputs at all. In the form that rust-bitcoin gives such a transaction, this one would pass for another.
        let mut maps = good.clone();
        maps.drain(1..4);
        maps[0].extend([(vec![0x04], vec![0]), (vec![0x05], vec![1])]);
        maps[1].extend([
            (vec![0x03], serialize(&(1u64 << 49))),
            (vec![0x04], Vec::new()),
        ]);
        assert!(refused(written(&maps)));
        // A field that is there twice, something behind the end, and an end that is missing.
        let bytes = written(&good);
        let field = [vec![1, 0xfb, 4], serialize(&2u32)].concat();
        let at = bytes.windows(field.len()).position(|w| w == field).unwrap();
        assert!(refused([&bytes[..at], &field, &bytes[at..]].concat()));
        assert!(refused([&bytes[..], &[0]].concat()));
        for end in 0..bytes.len() {
            assert!(refused(bytes[..end].to_vec()), "{end}");
        }
    }
}
